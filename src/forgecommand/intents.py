"""Authenticated controller intents (Stage 12A).

One ``IntentService`` is the single write door used by the CLI, the optional
Unix control socket, and the authenticated API listener.  Every request is an
*intent envelope*; the service runs one fixed pipeline and then calls the
existing controller method, whose own policy checks still apply:

    authenticate (done by the transport) -> scope -> schema validation
    -> idempotency inside BEGIN IMMEDIATE (same principal + key + digest replays,
       a different digest conflicts) -> expiry and precondition
    -> existing controller method -> correlated audit (``intent_id``).

Authority and trust rules:

* The principal is derived from the operating system (local uid / socket peer
  credentials) or from a bearer token that is stored only as a SHA-256 hash.
  Nothing in the request body can name a different principal.
* Approving changed work or publication needs a *human* principal; an
  automation principal is refused even with the scope.
* The envelope is never authority by itself: it cannot widen what the
  controller method allows, and SHADOW-mode publication stays manual.
"""
from __future__ import annotations

import contextlib
import contextvars
import fcntl
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import shlex
import stat
import threading
import time
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping
from urllib.parse import urlsplit

from . import __version__
from . import accounts as acc
from . import adapter_web as adapter_web_module
from . import check_catalog as check_catalog_module
from . import admin as admin_module
from . import credentials as cred
from . import project_add as project_add_module
from . import oidc as oidc_module
from . import operator_commands as oc
from . import attempt_binding, environment_app, environment_requests, project_holds, request_authority, task_refusals, ui_layouts, visibility, work_where
from .adapter_builtins import TOOL_KINDS as _TOOL_KINDS
from .cloud_access import ASSESSMENT_KEEPS_GOING, cloud_route_configured, local_planner_configured
from .database import CURRENT_INTENT_ID, Database
from .folder_import import is_folder_repository
from .machine_ca import MachineAuthorityError, check_machine_id
from .machines import load_machine_snapshot
from .errors import ConductorError
from .evidence import bounded_redacted
from .job_callbacks import CallbackUrlInvalid, split_url as split_callback_url
from .external_jobs import (CONTRACT_PARAMETER as JOB_CONTRACT_PARAMETER, CORRELATION_ID as JOB_CORRELATION_ID, JOB_ID, MAX_OBJECTIVE as JOB_MAX_OBJECTIVE, MAX_REASON as JOB_MAX_REASON,
                            ExternalJobs, JobRefused, contract_version_refusal)
from . import project_messages as project_messages_module
from . import skill_store as skill_store_module
from . import settings_import_intent
from .policy_admin import SET_CHECK_INTENT, SET_GATE_INTENT, SET_PROFILE_INTENT, PolicyChangeError, via_of
from .policy_store import PolicyStoreError
from . import step_up as step_up_module
from .project_messages import MessageInvalid, MessageNotFound, ProjectMessages, ProjectProjector
from .projects import ARCHIVED_WORDS, ID as WORK_PROJECT_ID, NOT_FOUND as WORK_PROJECT_NOT_FOUND, PREFERENCES, Preferences, WorkProjectError, WorkProjectNotFound, WorkProjects, member_id_of, new_id as new_work_project_id, subject_of
from .project_instructions import ProjectInstructions
from .decisions import CHOICES as DECISION_CHOICES, INSTRUCTION_OWNER_WORDS, DecisionError, Decisions, accepts_text
from .runtime_questions import MAX_REPLY_BYTES
from . import directory_grants as directory_grants_module
from .directory_grants import DirectoryGrantError, DirectoryGrants
from .writable_folders import WritableFolderError
from .plan_templates import NEW as PLAN_TEMPLATE_NEW, TEMPLATE_ID as PLAN_TEMPLATE_ID, PlanTemplateError, PlanTemplateInvalid, PlanTemplates, clean_reason, target_of, validate_spec
from .refusal_cut import cut_refusal
from .security import looks_secret, redact_text
from .registry_intents import REGISTRY_INTENTS, SCOPE as REGISTRY_SCOPE
from .settings_store import SettingsStore
from .scope import is_canonical_repo_path
from .states import TERMINAL_STATES, TaskState
from .ui_layouts import LayoutInvalid, LayoutStale, UiLayouts


def _first_planner_is_tool(run_service: Any) -> bool:
    """Whether the first usable planner is an agent command-line tool (it reads at most 16,384 characters).  Unknown counts as no."""
    try:
        for entry in run_service.router.entries():
            if entry.ready is not None and entry.ready(entry) is not None:
                continue
            return entry.kind in _TOOL_KINDS
    except Exception:  # noqa: BLE001 - an unreadable list shows the larger limit; the controller refuses a request too long for the planner itself
        return False
    return False

LOG = logging.getLogger("forgecommand")

SCHEMA_VERSION = "1.0"
MAX_INTENT_LIFETIME_SECONDS = 600
MAX_FUTURE_SKEW_SECONDS = 60
MAX_RESULT_BYTES = 60_000
DOCS_SYNC_TARGET = "documents"
DOCS_ADD_TARGET = "documents"
_DOCS_ADD_BODY: contextvars.ContextVar[bytes | None] = contextvars.ContextVar("docs_add_body", default=None)      # (FC-40.1d1: the uploaded text, handed to the executor beside the intent; it is never a parameter, a result or an audit row)
DOCS_RESULT_LOG_BYTES = 40_000     # (FC-40.1c3: the sync log in an intent result; a longer one is cut here, and the run keeps it whole)
MAX_ENVELOPE_BYTES = 262_144
ACTIVE_PROJECT_DAYS = 30   # the Work page's cloud control lists projects with work in the last 30 days (and any with cloud access still on)
MIN_TOKEN_LIFETIME_SECONDS = 60
MAX_TOKEN_LIFETIME_SECONDS = 366 * 86_400

SCOPES = ("read", "control:switch", "task:review", "task:cancel", "work:submit", "machine:abandon", "adapter:lifecycle", "publication:approve", "admin:tokens", "fleet:requalify", "jobs:assign", "machine:approve", "machine:restart-service", "job:submit", "hub:read", "docs:write")
# FC-21.1 (D-059): ``job:submit`` lets an automation principal start work inside a confirmed plan template.  It is issued to automation principals only (a person confirms a plan; automation does so only within the
# bounds a person confirmed once), so a human token is refused it and a person's own door (the local operator) does not hold it.
AUTOMATION_ONLY_SCOPES = frozenset({"job:submit", "hub:read"})
AUTOMATION_ONLY_WORDS = ("The job:submit scope is for an automation principal only: it lets a service start work inside a plan template that a person confirmed once, and a person confirms plans themselves. "
                         "Nothing was issued. Use --kind automation for a service, or give the person the scopes they need without it.")
DIRECTORY_OWNER_WORDS = ("Only the project's owner or an administrator can allow agents to read a directory, because it gives them files from outside the project. You can see the request; ask the owner to answer it.")

# FC-26 (D-074): ``hub:read`` lets a service on the same network read the counts-only activity summary (GET /api/v1/activity) and /health, and nothing else; it is for automation principals only.
HUB_READ_ONLY_WORDS = ("The hub:read scope is for an automation principal only: it lets a service read the counts-only activity summary and nothing else. "
                       "Nothing was issued. Use --kind automation for a service.")
HUB_ROUTES = frozenset({"/health", "/api/v1/activity"})      # the only routes a principal holding hub:read and not read may open
READ_CLASS_SCOPES = frozenset({"read", "hub:read"})          # scopes that never let anything be changed


def automation_only_words(scopes: Any) -> str:
    return AUTOMATION_ONLY_WORDS if "job:submit" in set(scopes) else HUB_READ_ONLY_WORDS


# D-022: what `forgecommand token issue --preset NAME` grants.  Scopes only; a preset never widens what an intent may do.
TOKEN_PRESETS = {
    "dashboard-read": ("read",),
    "hub-read": ("hub:read",),
    "dashboard-actions": ("read", "task:review", "task:cancel", "control:switch", "work:submit", "fleet:requalify", "jobs:assign", "machine:approve", "machine:restart-service", "docs:write"),
}
# PX-1b: what a signed-in person's session holds beyond the dashboard-actions preset: recording and verifying a publication they pushed by hand. Not in the preset, so a device token
# issued with it still cannot; the project level (approve) and the human-only rule are judged per intent, as before.
# PX-1f: and turning adapters on or off (adapter.enable, adapter.disable): a full session of an ADMINISTRATOR account only (judged per intent, ADAPTER_INTENTS), and enabling needs a step-up bound to the plan digest.
SESSION_EXTRA_SCOPES = frozenset({"publication:approve", "adapter:lifecycle"})
ADAPTER_INTENTS = frozenset({"adapter.enable", "adapter.disable", "adapter.restart"})
ADAPTER_STEP_UP_INTENTS = frozenset({"adapter.enable", "adapter.restart"})      # (both are confirmed with the purpose adapter.enable, bound to their own plan's digest)
# PX-1g: the local approval that scope also gates is open to a session only with a fresh step-up proof bound to the plan digest (IntentService._submit, _x_approve_local).
# A workstation, or a device token granted publication:approve at the workstation, needs none.
STEP_UP_INTENTS = frozenset({"admin.session.start", "skills.approve_command", "publication.approve_local", "environment.confirm", "adapter.enable", "adapter.restart", "plan.release_high_risk", "settings.import", "admin.policy.set_check", "admin.policy.set_gate", "admin.repos.set_profile", "task.finalize_candidate"})      # (a proof is never sent in a web address or a preview, and is masked in the stored request digest)
TOKEN_REAUTH = "none (token granted publication:approve at the workstation)"
ADAPTER_TOKEN_REAUTH = "none (token granted adapter:lifecycle at the workstation)"
PLAN_ID_TEXT = re.compile(r"[A-Za-z0-9._:-]{1,200}")
PLAN_RELEASE_ADMIN_WORDS = ("Only an administrator can release a high-risk plan that a plan template confirmed: sign in with an administrator account and start an admin session, "
                            "or use the workstation command line (forgecommand plan release-hold). Nothing was released.")
FINALIZE_TOKEN_REAUTH = "none (token granted task:review at the workstation)"      # PX-1i: what a device token's finalize of high-risk work records
# D-022: a token holder acting over the network is limited per principal; the operator's own local door is not.
ACTIONS_PER_MINUTE = 30
ACTION_WINDOW_SECONDS = 60.0
# A request that arrives over the network is bounded far below the local limit: no dashboard action needs more.
MAX_NETWORK_BODY_BYTES = 16_384
# Stage 17c (D-036): a request may be a whole implementation plan (100,000 characters) and a direction up to 20,000, so these two intents, and only these two, may carry a larger
# body.  Every other intent keeps the small limit above.  The server checks the intent type after reading, so a client cannot widen it by asking.
MAX_LARGE_BODY_BYTES = 524_288
CANCEL_REASON_MAX = 500      # FC-31.2: the longest reason a person gives when canceling a step
LARGE_BODY_INTENTS = frozenset({"work.submit", "objective.run", "objective.submit", "request.direction", "request.answer_agent", "project.instruction.queue", "decision.answer", "environment.draft", "environment.edit", "environment.confirm"})   # (FC-31.1: a queued message has the same 20,000-character limit as a direction; the larger body is all this grants.  FC-33.4: a written answer is up to 8,000 characters, which in a script that needs more than one byte a letter does not fit the smaller body)
# FC-22.2 (D-063): a person's saved arrangement of a page.  Presentation only (it never starts, changes or grants anything), so a sign-in that holds only the read scope may send them, like the
# self-service intents; the body of a layout may be up to 64 KiB, so a read-only sign-in is allowed that much for these two and no more for any other intent.
LAYOUT_INTENTS = frozenset({"ui.layout.save", "ui.layout.reset"})
LAYOUT_BODY_BYTES = ui_layouts.MAX_BYTES + 8_192
LAYOUT_PEOPLE_ONLY = "Saved layouts belong to a person's own page; an automation credential has none. Nothing was saved."
PRINCIPAL_KINDS = ("human", "automation")
LOCAL_PRINCIPAL_PREFIX = "local:uid:"
LOCAL_AUTH_METHODS = frozenset({"local", "socket"})
STEP_UP_NOT_IN_URL = ("A step-up proof is never sent in a web address or asked for in a preview. It goes only in the body of the approval itself, once. Nothing was approved.")
# FR-20: refused intents and failed authentications are audited at a bounded rate so they cannot flood the ledger.
REFUSAL_BURST = 10
REFUSAL_REFILL_SECONDS = 6.0
AUTH_FAILURE_INTERVAL_SECONDS = 60.0
AUTH_FAILURE_GLOBAL_PER_MINUTE = 60
MAX_TRACKED_PRINCIPALS = 1024

_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_PRINCIPAL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_WRITE_ID = re.compile(r"^write-[0-9a-f]{32}$")
FOLDER_TEXT_LIMIT, FOLDER_LEFT_SHOWN, FOLDER_LEFT_ITEM = 4000, 20, 300      # (FC-37.13d2b1: what a finished write or restore returns, so the stored result stays under MAX_RESULT_BYTES)
_TOKEN = re.compile(r"^fct1\.([0-9a-f]{16})\.([0-9a-f]{64})$")
_ENVELOPE_KEYS = {"schema_version", "intent_type", "target", "params", "idempotency_key", "issued_at", "expires_at", "precondition_digest"}
_REQUIRED_KEYS = _ENVELOPE_KEYS - {"precondition_digest"}


# ------------------------------------------------------------------ errors
_FOLDER_CHECK = threading.Lock()      # FC-37.13c2a: one folder check at a time, process-wide


class IntentError(ConductorError):
    """Base class; ``status`` and ``code`` let a transport answer without guessing."""

    status = 400
    code = "invalid_intent"


class IntentAuthenticationError(IntentError):
    status = 401
    code = "unauthenticated"


class IntentTimeout(IntentError):
    status = 408
    code = "request_timeout"


class IntentForbidden(IntentError):
    status = 403
    code = "forbidden"


class IntentInvalid(IntentError):
    status = 400
    code = "invalid_intent"


class IntentHostRefused(IntentInvalid):
    """The request's Host header names no address this listener serves (or is malformed): nothing was handled."""

    code = "invalid_host"


class IntentRequestInvalid(IntentInvalid):
    """The request itself could not be read as sent (its framing, content type or length, or a request line the HTTP server refused): nothing was handled."""

    code = "invalid_request"


class ConfirmationUsed(ConductorError):
    """PX-1g: a publication approval failed after its step-up proof was spent.  The message says so and what to do; ``reauth`` is the ``reauthenticated_by`` and ``step_up_id`` the failure records."""

    def __init__(self, message: str, reauth: Mapping[str, Any]) -> None:
        super().__init__(message)
        self.reauth = dict(reauth)


class IntentReasonNeeded(IntentInvalid):
    """A person was asked to say why (FC-31.2) and did not.  The text is plain words for the person; the API says ``reason_required``."""

    code = "reason_required"


class IntentConflict(IntentError):
    status = 409
    code = "conflict"


class IntentNotFound(IntentError):
    status = 404
    code = "not_found"


class IntentUnavailable(IntentError):
    """Something this request depends on (the identity provider) is not working right now.  Not the caller's fault, and not a failed guess."""

    status = 503
    code = "unavailable"


class IntentExpired(IntentError):
    status = 410
    code = "expired"


class IntentPreconditionFailed(IntentError):
    status = 412
    code = "precondition_failed"


class IntentAccountDisabled(IntentForbidden):
    """The device belongs to a disabled account (D-033).  Not a failed sign-in: the token is genuine, the person is blocked."""

    code = "account_disabled"


class IntentSessionEnded(IntentAuthenticationError):
    """A genuine password sign-in that has ended (sign-out, idle, expired, ended by someone).  Not a failed sign-in: the credential was right, the sign-in is over."""

    code = "session_ended"


class IntentCodeNeeded(IntentAuthenticationError):
    """The password was right and the account has an authenticator: the sign-in needs its 6-digit code.  Not counted as a failed attempt."""

    code = "authenticator_required"


class IntentTooLarge(IntentError):
    status = 413
    code = "too_large"


class IntentRateLimited(IntentError):
    """The caller asked more often than the limit allows (emergency sign-in, emergency link, PX1h-2c's add-plan read).  Not a failed guess; wait and ask again."""

    status = 429
    code = "rate_limited"

    def __init__(self, message: str = "", *, retry_after: int = 60) -> None:
        super().__init__(message)
        self.retry_after = max(1, int(retry_after))   # the real number of seconds to wait; it goes out as the Retry-After header


class IntentBusy(IntentError):
    """The controller's scheduling work holds the execution lock longer than an intent may wait (P6-02).  Nothing was done and nothing was recorded or queued; asking again later is safe."""

    status = 503
    code = "controller_busy"

    def __init__(self, message: str = "", *, retry_after: int = 5) -> None:
        super().__init__(message)
        self.retry_after = max(1, int(retry_after))   # goes out as the Retry-After header, like IntentRateLimited


EXECUTION_WAIT_SECONDS = 10.0   # how long an intent waits for the execution lock before it answers that the controller is busy (tests shorten it)
BUSY_FALLBACK_WORDS = "other work"


class BusyNote:
    """What the controller's maintenance tick is doing right now, in plain words (P6-02).  Set around a tick phase that holds the execution lock and cleared after it;
    read only to explain a busy answer.  It is not authority: nothing decides anything from it."""

    def __init__(self) -> None:
        self._guard = threading.Lock()
        self._words: str | None = None

    def get(self) -> str | None:
        with self._guard:
            return self._words

    @contextlib.contextmanager
    def doing(self, words: str) -> Iterator[None]:
        with self._guard:
            before, self._words = self._words, words
        try:
            yield
        finally:
            with self._guard:
                self._words = before


# --------------------------------------------------------------- principals
@dataclass(frozen=True)
class Principal:
    principal_id: str
    kind: str
    scopes: frozenset[str]
    auth_method: str  # local | socket | token
    token_id: str | None = None  # the token this request carried (sign-in activity counts visits per token); never the secret
    via: str = "token"  # token | session: a password sign-in (Stage 17a.4) acts exactly like a device; ``token_id`` is then ``ps-<session id>``, never a device token id

    @property
    def is_human(self) -> bool:
        return self.kind == "human"


def _state_directory_check(state_dir: Path, uid: int) -> None:
    try:
        info = os.stat(state_dir)
    except OSError as exc:
        raise IntentAuthenticationError(
            f"The controller state directory {state_dir} cannot be inspected, so the local operator cannot be confirmed. If the controller has never run here, start the controller once (`forgecommand serve`, or the controller service you set up) so it creates this folder; otherwise check --root and that you can read it."
        ) from exc
    if info.st_uid != uid:
        raise IntentAuthenticationError(
            f"You are uid {uid}, but the controller state directory {state_dir} is owned by uid {info.st_uid}. "
            "Controller commands are accepted only from the user that owns the state; run them as that user."
        )
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):      # a group member could swap the state as easily as any user could
        raise IntentAuthenticationError(
            f"Other users can write to the controller state folder {state_dir}, so this command cannot trust who you are. "
            f"The folder must be writable only by its owner: run `chmod go-w {state_dir}` and try again."
        )


def local_principal(state_dir: str | Path, *, auth_method: str = "local") -> Principal:
    """The operator behind this process: the effective uid, valid only if it owns the state directory."""
    uid = os.geteuid()
    _state_directory_check(Path(state_dir), uid)
    return Principal(f"{LOCAL_PRINCIPAL_PREFIX}{uid}", "human", frozenset(SCOPES) - AUTOMATION_ONLY_SCOPES, auth_method)


def ledger_actor(principal_id: str) -> str:
    """The principal in the stable-ID form that ledger ``actor`` columns accept (``local:uid:1000`` -> ``local-uid-1000``)."""
    return re.sub(r"[^A-Za-z0-9._-]", "-", principal_id)


def recorded_local_principal_id(state_dir: str | Path) -> str:
    """The principal a local write command records.  When ``state_dir`` exists, the uid must pass ``local_principal``'s ownership check.  When it
    does not exist yet (a fresh install), the id comes from the effective uid with no folder to check."""
    path = Path(state_dir)
    return local_principal(path).principal_id if path.exists() else f"{LOCAL_PRINCIPAL_PREFIX}{os.geteuid()}"


def recorded_local_actor(state_dir: str | Path) -> str:
    """``recorded_local_principal_id`` in the form ledger ``actor`` columns accept (``local-uid-1000``)."""
    return ledger_actor(recorded_local_principal_id(state_dir))


def peer_principal(peer_uid: int, state_dir: str | Path) -> Principal:
    """A Unix-socket peer: accepted only when its kernel-reported uid is this process's uid and owns the state."""
    if peer_uid != os.geteuid():
        raise IntentAuthenticationError("The control socket accepts only the user that runs the controller.")
    return local_principal(state_dir, auth_method="socket")


def _utc(value: datetime) -> datetime:
    return value.astimezone(UTC)


def _iso(value: datetime) -> str:
    return _utc(value).isoformat(timespec="seconds")


def _parse_time(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not 10 <= len(value) <= 40:
        raise IntentInvalid(f"{label} must be an ISO 8601 timestamp with a time zone, for example 2026-10-05T12:00:00Z.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise IntentInvalid(f"{label} must be an ISO 8601 timestamp with a time zone, for example 2026-10-05T12:00:00Z.") from exc
    if parsed.tzinfo is None:
        raise IntentInvalid(f"{label} needs a time zone (use Z for UTC).")
    return _utc(parsed)


def canonical_bytes(value: Any) -> bytes:
    """Canonical JSON (sorted keys, no spaces, no NaN) for digests; bounded by the caller."""
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise IntentInvalid("The request contains a value that cannot be encoded as JSON.") from exc


def digest_of(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def parse_duration(value: str) -> int:
    """``90s``, ``15m``, ``12h``, ``30d`` (or plain seconds) to whole seconds."""
    match = re.fullmatch(r"([0-9]{1,9})([smhd]?)", str(value).strip())
    if match is None:
        raise ConductorError("Use a duration such as 3600, 15m, 12h, or 30d.")
    return int(match.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86_400}[match.group(2)]


_TOKEN_LIST_SQL = """SELECT t.token_id,t.principal_id,p.principal_kind,t.scopes_json,t.issued_at,t.expires_at,t.issued_by,
                      (SELECT occurred_at FROM operator_token_events e WHERE e.token_id=t.token_id AND e.event_type='REVOKED') revoked_at,
                      (SELECT json_group_array(scope) FROM (SELECT g.scope FROM operator_token_scope_grants g WHERE g.token_id=t.token_id ORDER BY g.scope)) granted_json,
                      EXISTS(SELECT 1 FROM device_restrictions r WHERE r.principal_id=t.principal_id) restricted
               FROM operator_tokens t JOIN operator_principals p ON p.principal_id=t.principal_id ORDER BY t.issued_at,t.token_id"""


def _effective_scopes(scopes_json: str, granted_json: Any, restricted: bool = False) -> tuple[list[str], list[str]]:
    """(the scopes a token holds, the ones of them that were granted after it was issued).  A token's own scopes plus its append-only grants.

    A device restricted to reading (Stage 17a.2) holds only ``read`` whatever its tokens were issued with; the restriction is a row for the device, so
    taking it away gives the tokens back exactly the scopes they were issued (and granted) with."""
    base = json.loads(scopes_json)
    granted = sorted(set(json.loads(granted_json))) if granted_json else []
    held = sorted({*base, *granted})
    return ([scope for scope in held if scope == "read"] if restricted else held), granted


def _token_items(rows: Any, now: datetime) -> list[dict[str, Any]]:
    out = []
    for row in rows:
        expired = _parse_time(row["expires_at"], "expires_at") <= now
        restricted = bool(row["restricted"])
        scopes, granted = _effective_scopes(row["scopes_json"], row["granted_json"], restricted)
        own_scopes, _granted = _effective_scopes(row["scopes_json"], row["granted_json"])
        out.append({"token_id": row["token_id"], "principal_id": row["principal_id"], "principal_kind": row["principal_kind"],
                    "scopes": scopes, "granted_scopes": granted, "issued_at": row["issued_at"], "expires_at": row["expires_at"], "issued_by": row["issued_by"],
                    "revoked_at": row["revoked_at"], "status": "REVOKED" if row["revoked_at"] else "EXPIRED" if expired else "ACTIVE",
                    "restricted": restricted, "read_only": not (set(scopes) - READ_CLASS_SCOPES), "own_scopes": own_scopes})
    return out


def token_metadata(connection: Any, now: datetime) -> list[dict[str, Any]]:
    """The same secret-free token list from any read-only connection (operator state uses it; SELECT only)."""
    return _token_items(connection.execute(_TOKEN_LIST_SQL).fetchall(), now)


# ------------------------------------------------------------------- tokens
class OperatorTokens:
    """Bearer-token store.  Only SHA-256 hashes are persisted; a revocation is an appended event."""

    def __init__(self, database: Database, *, clock: Callable[[], datetime] | None = None) -> None:
        self.db = database
        self._clock = clock or (lambda: datetime.now(UTC))

    def issue(self, *, principal_id: str, kind: str, scopes: list[str] | tuple[str, ...], expires_in_seconds: int, actor: str) -> dict[str, Any]:
        if not isinstance(principal_id, str) or not _PRINCIPAL.fullmatch(principal_id) or principal_id.startswith("local:"):
            raise ConductorError("A principal name uses letters, digits, and . _ : @ - (up to 128 characters) and cannot start with 'local:', which is reserved for operating-system identities.")
        if acc.reserved_new_device_name(principal_id):
            raise ConductorError(acc.RESERVED_NEW_DEVICE_WORDS)
        if kind not in PRINCIPAL_KINDS:
            raise ConductorError("A principal is either 'human' or 'automation'.")
        unknown = sorted(set(scopes) - set(SCOPES))
        if not scopes or unknown:
            raise ConductorError(f"Give at least one scope from: {', '.join(SCOPES)}." + (f" Unknown: {', '.join(unknown)}." if unknown else ""))
        if kind == "human" and set(scopes) & AUTOMATION_ONLY_SCOPES:
            raise ConductorError(automation_only_words(set(scopes) & AUTOMATION_ONLY_SCOPES))
        if not MIN_TOKEN_LIFETIME_SECONDS <= expires_in_seconds <= MAX_TOKEN_LIFETIME_SECONDS:
            raise ConductorError("A token must last between 60 seconds and 366 days; choose a shorter or longer --expires-in.")
        token_id, secret = secrets.token_hex(8), secrets.token_hex(32)
        token = f"fct1.{token_id}.{secret}"
        now = self._clock()
        issued, expires = _iso(now), _iso(now + timedelta(seconds=expires_in_seconds))
        canonical_scopes = sorted(set(scopes))
        with self.db.transaction() as connection:
            existing = connection.execute("SELECT principal_kind FROM operator_principals WHERE principal_id=?", (principal_id,)).fetchone()
            if existing is None:
                connection.execute("INSERT INTO operator_principals(principal_id,principal_kind,created_at,created_by) VALUES(?,?,?,?)", (principal_id, kind, issued, actor))
            elif existing["principal_kind"] != kind:
                raise ConductorError(f"Principal {principal_id!r} already exists as a {existing['principal_kind']} principal; a principal's kind never changes. Use a new principal name.")
            connection.execute(
                "INSERT INTO operator_tokens(token_id,principal_id,token_sha256,scopes_json,issued_at,expires_at,issued_by) VALUES(?,?,?,?,?,?,?)",
                (token_id, principal_id, hashlib.sha256(token.encode()).hexdigest(), json.dumps(canonical_scopes), issued, expires, actor),
            )
            connection.execute("INSERT INTO operator_token_events(token_id,event_type,occurred_at,actor,reason) VALUES(?,?,?,?,?)", (token_id, "ISSUED", issued, actor, "token issued"))
            self.db.audit(
                connection, actor=actor, event_type="OPERATOR_TOKEN_ISSUED", reason="operator token issued",
                controller_version=__version__, policy_version="intent-pipeline-1",
                details={"token_id": token_id, "principal_id": principal_id, "principal_kind": kind, "scopes": canonical_scopes, "expires_at": expires},
            )
        return {"token": token, "token_id": token_id, "principal_id": principal_id, "principal_kind": kind, "scopes": canonical_scopes, "expires_at": expires,
                "note": "This is the only time the token is shown; it is stored only as a SHA-256 hash."}

    def revoke(self, token_id: str, *, actor: str, reason: str) -> dict[str, Any]:
        if not isinstance(token_id, str) or not re.fullmatch(r"[0-9a-f]{16}", token_id):
            raise ConductorError("A token id is 16 lowercase hex characters (see `forgecommand token list`).")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
            raise ConductorError("A revocation needs a reason of at most 500 characters.")
        with self.db.transaction() as connection:
            row = connection.execute("SELECT principal_id FROM operator_tokens WHERE token_id=?", (token_id,)).fetchone()
            if row is None:
                raise ConductorError(f"Token {token_id!r} is not known; nothing was revoked. Check `forgecommand token list`.")
            newly = self.revoke_in(connection, token_id, actor=actor, reason=reason)
        return {"token_id": token_id, "principal_id": row["principal_id"], "status": "REVOKED", "already_revoked": not newly}

    def revoke_in(self, connection: Any, token_id: str, *, actor: str, reason: str) -> bool:
        """Revoke one token inside the caller's transaction (an account removal revokes many in one change).  ``False`` when it was already revoked."""
        row = connection.execute("SELECT principal_id FROM operator_tokens WHERE token_id=?", (token_id,)).fetchone()
        if row is None:
            raise ConductorError(f"Token {token_id!r} is not known; nothing was revoked. Check `forgecommand token list`.")
        if connection.execute("SELECT 1 FROM operator_token_events WHERE token_id=? AND event_type='REVOKED'", (token_id,)).fetchone() is not None:
            return False
        now = _iso(self._clock())
        connection.execute("INSERT INTO operator_token_events(token_id,event_type,occurred_at,actor,reason) VALUES(?,?,?,?,?)", (token_id, "REVOKED", now, actor, str(reason).strip()))
        self.db.audit(
            connection, actor=actor, event_type="OPERATOR_TOKEN_REVOKED", reason=str(reason).strip(),
            controller_version=__version__, policy_version="intent-pipeline-1",
            details={"token_id": token_id, "principal_id": row["principal_id"]},
        )
        return True

    def replace(self, token_id: str, *, scopes: list[str] | tuple[str, ...], expires_in_seconds: int, actor: str, reason: str) -> dict[str, Any]:
        """Revoke one active token and issue a new one for the same device in a single transaction (re-issue).  The new token's secret is returned once."""
        unknown = sorted(set(scopes) - set(SCOPES))
        if not scopes or unknown:
            raise ConductorError(f"Give at least one scope from: {', '.join(SCOPES)}.")
        if not MIN_TOKEN_LIFETIME_SECONDS <= expires_in_seconds <= MAX_TOKEN_LIFETIME_SECONDS:
            raise ConductorError("A token must last between 60 seconds and 366 days.")
        new_id, secret = secrets.token_hex(8), secrets.token_hex(32)
        token = f"fct1.{new_id}.{secret}"
        now = self._clock()
        issued, expires = _iso(now), _iso(now + timedelta(seconds=expires_in_seconds))
        canonical = sorted(set(scopes))
        with self.db.transaction() as connection:
            row = connection.execute("SELECT t.principal_id,p.principal_kind FROM operator_tokens t JOIN operator_principals p ON p.principal_id=t.principal_id WHERE t.token_id=?", (token_id,)).fetchone()
            if row is None:
                raise ConductorError(f"Token {token_id!r} is not known; nothing was changed.")
            if row["principal_kind"] == "human" and set(scopes) & AUTOMATION_ONLY_SCOPES:
                raise ConductorError(automation_only_words(set(scopes) & AUTOMATION_ONLY_SCOPES).replace("Nothing was issued.", "Nothing was changed."))
            if not self.revoke_in(connection, token_id, actor=actor, reason=reason):
                raise ConductorError(f"Token {token_id!r} was already revoked, so it cannot be re-issued. Issue a new token for the device instead. Nothing was changed.")
            connection.execute("INSERT INTO operator_tokens(token_id,principal_id,token_sha256,scopes_json,issued_at,expires_at,issued_by) VALUES(?,?,?,?,?,?,?)",
                               (new_id, row["principal_id"], hashlib.sha256(token.encode()).hexdigest(), json.dumps(canonical), issued, expires, actor))
            connection.execute("INSERT INTO operator_token_events(token_id,event_type,occurred_at,actor,reason) VALUES(?,?,?,?,?)", (new_id, "ISSUED", issued, actor, "token re-issued"))
            self.db.audit(
                connection, actor=actor, event_type="OPERATOR_TOKEN_ISSUED", reason="operator token re-issued",
                controller_version=__version__, policy_version="intent-pipeline-1",
                details={"token_id": new_id, "principal_id": row["principal_id"], "principal_kind": row["principal_kind"], "scopes": canonical, "expires_at": expires,
                         "replaces_token_id": token_id},
            )
        return {"token": token, "token_id": new_id, "principal_id": row["principal_id"], "principal_kind": row["principal_kind"], "scopes": canonical, "expires_at": expires,
                "note": "This is the only time the token is shown; it is stored only as a SHA-256 hash."}

    def grant_scope(self, token_id: str, scope: str, *, actor: str, reason: str) -> dict[str, Any]:
        """Add one scope to an existing token (D-029) without issuing a new one.  Workstation only: the caller is the local operator.

        Refuses an unknown scope, an unknown, revoked or expired token, and an automation principal (a grant is for a person's device).
        Returns the scopes before and after.  The grant is append-only and audited; nothing is returned that could be used as a credential."""
        if not isinstance(token_id, str) or not re.fullmatch(r"[0-9a-f]{16}", token_id):
            raise ConductorError("A token id is 16 lowercase hex characters (see `forgecommand token list`).")
        if scope not in SCOPES:
            raise ConductorError(f"Unknown scope {str(scope)[:64]!r}. The scopes are: {', '.join(SCOPES)}. Nothing was granted.")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
            raise ConductorError("A grant needs a reason of at most 500 characters.")
        with self.db.transaction() as connection:
            rows = connection.execute(_TOKEN_LIST_SQL.replace("ORDER BY t.issued_at", "WHERE t.token_id=? ORDER BY t.issued_at"), (token_id,)).fetchall()
            if not rows:
                raise ConductorError(f"Token {token_id!r} is not known; nothing was granted. Check `forgecommand token list`.")
            item = _token_items(rows, self._clock())[0]
            if item["status"] != "ACTIVE":
                raise ConductorError(f"Token {token_id!r} is {item['status'].lower()}, so granting it a scope would change nothing. Issue a new token instead.")
            if item["principal_kind"] != "human":
                raise ConductorError(f"Token {token_id!r} belongs to an automation principal. A scope that lets a device act for a person is granted to a person's token only (use --kind human). Nothing was granted.")
            if scope in AUTOMATION_ONLY_SCOPES:
                raise ConductorError(automation_only_words({scope}).replace("Nothing was issued.", "Nothing was granted."))
            before = list(item["scopes"])
            if scope in before:
                return {"token_id": token_id, "principal_id": item["principal_id"], "scope": scope, "scopes_before": before, "scopes_after": before, "already_held": True}
            now = _iso(self._clock())
            connection.execute("INSERT INTO operator_token_scope_grants(token_id,scope,granted_at,granted_by,reason) VALUES(?,?,?,?,?)", (token_id, scope, now, actor, reason.strip()))
            after = sorted({*before, scope})
            self.db.audit(
                connection, actor=actor, event_type="OPERATOR_TOKEN_SCOPE_GRANTED", reason=reason.strip(), controller_version=__version__, policy_version="intent-pipeline-1",
                details={"token_id": token_id, "principal_id": item["principal_id"], "scope": scope, "scopes_before": before, "scopes_after": after},
            )
        return {"token_id": token_id, "principal_id": item["principal_id"], "scope": scope, "scopes_before": before, "scopes_after": after, "already_held": False}

    def list(self) -> list[dict[str, Any]]:
        """Token metadata only; the hash and the secret are never returned."""
        return _token_items(self.db.query(_TOKEN_LIST_SQL), self._clock())

    def has_active_token(self) -> bool:
        return any(item["status"] == "ACTIVE" for item in self.list())

    def sign_in_available(self) -> "SignInMethods":
        """Which ways to sign in can succeed now (P3-01); see ``sign_in_methods``.  Uses this store's clock."""
        return sign_in_methods(self.db, self._clock())

    def read_summary(self) -> dict[str, Any]:
        """Counts for the doctor: active tokens that can read, and the one that expires first.  No token id, hash, or secret."""
        active = [item for item in self.list() if item["status"] == "ACTIVE"]
        readers = [item for item in active if "read" in item["scopes"]]
        return {"active_tokens": len(active), "active_read_tokens": len(readers),
                "nearest_read_expiry": min((item["expires_at"] for item in readers), key=lambda value: _parse_time(value, "expires_at"), default=None)}

    def authenticate(self, authorization: str | None) -> Principal:
        """``Authorization: Bearer <token>`` to a principal; every failure is the same plain refusal."""
        refusal = IntentAuthenticationError("A valid access token is required (Authorization: Bearer <token>). The token may be wrong, expired, or revoked.")
        if not isinstance(authorization, str) or not authorization.startswith("Bearer ") or len(authorization) > 200:
            raise refusal
        token = authorization[len("Bearer "):].strip()
        match = _TOKEN.fullmatch(token)
        if match is None:
            raise refusal
        row = self.db.query(
            """SELECT t.token_sha256,t.scopes_json,t.expires_at,t.principal_id,p.principal_kind,
                      EXISTS(SELECT 1 FROM operator_token_events e WHERE e.token_id=t.token_id AND e.event_type='REVOKED') revoked,
                      (SELECT json_group_array(scope) FROM (SELECT g.scope FROM operator_token_scope_grants g WHERE g.token_id=t.token_id ORDER BY g.scope)) granted_json,
                      EXISTS(SELECT 1 FROM device_restrictions r WHERE r.principal_id=t.principal_id) restricted
               FROM operator_tokens t JOIN operator_principals p ON p.principal_id=t.principal_id WHERE t.token_id=?""",
            (match.group(1),),
        )
        stored = row[0]["token_sha256"] if row else "0" * 64
        # Always hash and compare, even for an unknown id, so timing does not reveal which ids exist.
        matches = hmac.compare_digest(stored.encode(), hashlib.sha256(token.encode()).hexdigest().encode())
        if not row or not matches or row[0]["revoked"] or _parse_time(row[0]["expires_at"], "expires_at") <= self._clock():
            raise refusal
        account = acc.account_of_principal(self.db, row[0]["principal_id"])
        if account is not None and account["state"] != "active":
            raise IntentAccountDisabled(
                f"The account {account['name']} is disabled, so this device is refused. Nothing was changed. "
                f"An administrator can enable the account again at the workstation: forgecommand account enable {oc._q(str(account['name']))}")
        return Principal(row[0]["principal_id"], row[0]["principal_kind"], frozenset(_effective_scopes(row[0]["scopes_json"], row[0]["granted_json"], bool(row[0]["restricted"]))[0]), "token",
                         match.group(1))


# ------------------------------------------------------------- sign-in availability (P3-01)
@dataclass(frozen=True)
class SignInMethods:
    """Which ways to sign in exist right now.  Each is True only when it was positively read; anything unreadable is False (fail closed)."""
    token: bool = False
    password: bool = False
    setup_code: bool = False
    provider: bool = False

    @property
    def any(self) -> bool:
        return self.token or self.password or self.setup_code or self.provider

    @property
    def non_token(self) -> bool:
        """Some way other than an access token exists (a person can sign in on the page)."""
        return self.password or self.setup_code or self.provider

    def names(self) -> list[str]:
        return [name for name, present in (("an active access token", self.token), ("an account with a password", self.password),
                                            ("an account with a setup code", self.setup_code), ("a sign-in provider", self.provider)) if present]


class ConnectionRows:
    """A ``query``-only view of one read-only connection, so ``sign_in_methods`` can read through the doctor's and the operator view's connections."""

    def __init__(self, connection: Any) -> None:
        self._connection = connection

    def query(self, sql: str, parameters: tuple = (), *, connection: Any = None) -> list[Any]:
        return self._connection.execute(sql, parameters).fetchall()


def sign_in_methods(db: Any, now: datetime | None = None) -> SignInMethods:
    """Read-only: whether any sign-in could succeed (an active token, an active account with a password or an unexpired setup code, a configured provider).

    Each part is read on its own and any failure to read it counts as "not available" and is logged plainly, so unknown state never opens the listener."""
    moment = _iso(now or datetime.now(UTC))
    found: dict[str, bool] = {}

    def probe(name: str, read: Callable[[], bool]) -> None:
        try:
            found[name] = bool(read())
        except Exception as exc:  # noqa: BLE001 - unknown is never "available"
            found[name] = False
            LOG.warning("sign-in availability: could not read %s (%s); it is treated as not available", name, type(exc).__name__)

    probe("token", lambda: any(item["status"] == "ACTIVE" for item in _token_items(db.query(_TOKEN_LIST_SQL), now or datetime.now(UTC))))
    probe("password", lambda: bool(db.query(
        "SELECT 1 FROM password_credentials p JOIN accounts a ON a.account_id=p.account_id WHERE a.state='active' "
        "AND NOT EXISTS(SELECT 1 FROM account_removals r WHERE r.account_id=a.account_id) LIMIT 1")))
    probe("setup_code", lambda: bool(db.query(
        "SELECT 1 FROM setup_codes c JOIN accounts a ON a.account_id=c.account_id WHERE a.state='active' AND c.expires_at>? "
        "AND NOT EXISTS(SELECT 1 FROM account_removals r WHERE r.account_id=a.account_id) LIMIT 1", (moment,))))

    def provider() -> bool:
        from .settings_store import SettingsStore
        record = SettingsStore(db).current()
        return bool(record.readable and record.oidc is not None)
    probe("provider", provider)
    return SignInMethods(token=found["token"], password=found["password"], setup_code=found["setup_code"], provider=found["provider"])


# ------------------------------------------------------------- listener record
API_LISTENER_RECORD = "api-listener.json"
_API_RECORD_LIMIT = 16_384


def write_api_listener_record(state_dir: str | Path, *, address: str, allowed_origins: tuple[str, ...], allowed_hosts: tuple[str, ...],
                              waiting: bool = False, tls: bool = False, tls_names: tuple[str, ...] = (), tls_problem: str | None = None, start_line: tuple[str, ...] = ()) -> None:
    """Record, for the doctor, that this process serves the authenticated listener.  Facts only: no token, no secret.  ``tls`` says the listener is (or, with ``tls_problem``, is meant to be)
    served over https with the controller's own web authority; ``tls_problem`` is the plain reason it is not serving.  ``start_line`` are the ``--api-allow-origin`` addresses, which no
    settings change removes (issues row 151: the setting's remove plan and the Admin card name them)."""
    directory = Path(state_dir)
    body = json.dumps({"schema_version": "1.0", "address": address, "allowed_origins": list(allowed_origins), "allowed_hosts": list(allowed_hosts), "start_line_origins": list(start_line),
                       "pid": os.getpid(), "started_at": _iso(datetime.now(UTC)), "waiting_for_first_key": bool(waiting) and not tls_problem,
                       "tls": bool(tls), "tls_names": list(tls_names)[:16], "tls_problem": (tls_problem or "")[:400] or None}, sort_keys=True).encode()
    temporary = directory / f".{API_LISTENER_RECORD}.{os.getpid()}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(body)
        os.replace(temporary, directory / API_LISTENER_RECORD)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise


LOOPBACK_RECORD = "loopback-listener.json"


def write_loopback_record(state_dir: str | Path, *, port: int) -> None:
    """Record the port this process's loopback listener answers on, so command-line texts can name the real address.  Facts only."""
    directory = Path(state_dir)
    temporary = directory / f".{LOOPBACK_RECORD}.{os.getpid()}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(json.dumps({"schema_version": "1.0", "port": int(port), "pid": os.getpid()}, sort_keys=True).encode())
        os.replace(temporary, directory / LOOPBACK_RECORD)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise


def clear_loopback_record(state_dir: str | Path) -> None:
    """Remove the record only if it is this process's own."""
    path = Path(state_dir) / LOOPBACK_RECORD
    with contextlib.suppress(OSError, ValueError):
        if json.loads(path.read_text(encoding="utf-8")).get("pid") == os.getpid():
            path.unlink()


def loopback_port(state_dir: str | Path) -> int | None:
    """The port a running controller recorded for its loopback listener, or None when none is running (the port is never guessed)."""
    try:
        record = json.loads((Path(state_dir) / LOOPBACK_RECORD).read_text(encoding="utf-8"))
        port, pid = record["port"], record["pid"]
        if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535 and isinstance(pid, int) and pid > 0:
            os.kill(pid, 0)
            return port
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return None


def emergency_address(state_dir: str | Path) -> str | None:
    """The address of the emergency administrator page on this workstation, from the port a running controller recorded (loopback only, always).
    With no running controller the port is unknown: None (the plain text then says where to find it; ``--json`` never carries a guessed address)."""
    port = loopback_port(state_dir)
    return None if port is None else f"http://127.0.0.1:{port}/admin"


def clear_api_listener_record(state_dir: str | Path) -> None:
    """Remove the record only if it is this process's own; a newer controller's record is never touched."""
    path = Path(state_dir) / API_LISTENER_RECORD
    with contextlib.suppress(OSError, ValueError):
        if json.loads(path.read_text(encoding="utf-8")).get("pid") == os.getpid():
            path.unlink()


def api_listener_status(state_dir: str | Path) -> dict[str, Any]:
    """Whether a running controller serves the authenticated listener (read-only; a dead process's record is reported as stale, not enabled)."""
    disabled: dict[str, Any] = {"enabled": False, "stale": False, "address": None, "allowed_origins": [], "allowed_hosts": [], "pid": None, "started_at": None,
                                "waiting_for_token": False, "tls": False, "tls_names": [], "tls_problem": None, "start_line_origins": []}
    path = Path(state_dir) / API_LISTENER_RECORD
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return disabled
    except OSError:
        return {**disabled, "stale": True}
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_size > _API_RECORD_LIMIT:
            return {**disabled, "stale": True}
        raw = os.read(descriptor, _API_RECORD_LIMIT + 1)
    finally:
        os.close(descriptor)
    try:
        record = json.loads(raw.decode("utf-8"))
        pid, address = record["pid"], record["address"]
        origins, hosts = record["allowed_origins"], record["allowed_hosts"]
        if (not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0 or not isinstance(address, str) or len(address) > 100
                or not isinstance(origins, list) or not isinstance(hosts, list)
                or any(not isinstance(item, str) or len(item) > 255 for item in (*origins, *hosts))):
            raise ValueError("record shape")
    except (UnicodeDecodeError, ValueError, KeyError, TypeError, AttributeError):
        return {**disabled, "stale": True}
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return {**disabled, "stale": True}
    except PermissionError:
        pass  # the process exists but is not ours to signal; the record is still the best evidence there is
    started, line = record.get("started_at"), record.get("start_line_origins")
    return {"enabled": True, "stale": False, "address": address, "allowed_origins": origins, "allowed_hosts": hosts, "pid": pid,
            "started_at": started if isinstance(started, str) else None, "waiting_for_token": (record.get("waiting_for_first_key") is True or record.get("waiting_for_token") is True),
            "tls": record.get("tls") is True, "tls_names": [item for item in record.get("tls_names", []) if isinstance(item, str) and len(item) <= 253][:16] if isinstance(record.get("tls_names"), list) else [],
            "tls_problem": record.get("tls_problem")[:400] if isinstance(record.get("tls_problem"), str) else None,
            "start_line_origins": [item for item in line if isinstance(item, str) and len(item) <= 255][:16] if isinstance(line, list) else []}


# ------------------------------------------------------------- param checks
def diff_page(text: str, *, offset: int, max_lines: int) -> dict[str, Any]:
    """One page of a diff for the review page.  Lines are Git's own (split on newline only, so a U+2028 or a form feed inside a line
    does not make a second line without its '+'); a line's final carriage return is dropped, and every other hidden or reordering
    character is shown as ``<U+XXXX>``, with ``hidden_characters`` true so the page can say so above the diff."""
    from .render import has_hidden, visible_marks
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    shown = [line[:-1] if line.endswith("\r") else line for line in lines[offset:offset + max_lines]]
    hidden = any(has_hidden(line) for line in shown)
    end = offset + len(shown)
    return {"diff": "\n".join(visible_marks(line) for line in shown), "hidden_characters": hidden, "lines_shown": len(shown), "lines_total": len(lines),
            "truncated": end < len(lines), "offset": offset, "next_offset": end if end < len(lines) else None}


# Bidirectional marks and overrides reorder how text is shown, so a request could read differently on screen from what it says.
_BIDI_CONTROLS = frozenset("؜‎‏‪‫‬‭‮⁦⁧⁨⁩")


def _refused_text_character(ch: str) -> bool:
    """A control character (C0 other than tab and new line, DEL, C1) or a bidirectional control, refused in request text."""
    code = ord(ch)
    return (code < 32 and ch not in "\n\t") or 0x7f <= code <= 0x9f or ch in _BIDI_CONTROLS


def _clean_text(params: Mapping[str, Any], key: str, *, required: bool, limit: int = 500) -> str | None:
    value = params.get(key)
    if value is None:
        if required:
            raise IntentInvalid(f"params.{key} is required.")
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > limit or any(_refused_text_character(ch) for ch in value):
        raise IntentInvalid(f"params.{key} must be non-empty text of at most {limit} characters, with no control or text-direction characters.")
    return value


def _job_contract_version(params: Mapping[str, Any]) -> None:
    """FC-21.3 (D-061): ``params.contract_version`` of a job intent is optional (default ``"1"``) and must be a version the controller speaks; anything else is refused before the rest is looked at."""
    if JOB_CONTRACT_PARAMETER in params:
        refusal = contract_version_refusal(params[JOB_CONTRACT_PARAMETER])
        if refusal is not None:
            raise IntentInvalid(refusal)


def _clean_attempt_id(params: dict[str, Any]) -> None:
    """params.attempt_id (FC-22.3): the execution instance a command was aimed at.  Optional; when present it is an attempt id of the form the attempts table holds."""
    value = params.get("attempt_id")
    if value is not None and (not isinstance(value, str) or not attempt_binding.ATTEMPT_ID.fullmatch(value)):
        raise IntentInvalid("params.attempt_id must be the id of the attempt you were looking at (it looks like attempt-0123abcd-...).")


def _only(params: Mapping[str, Any], allowed: set[str]) -> None:
    extra = sorted(set(params) - allowed)
    if extra:
        raise IntentInvalid(f"params has unsupported field(s): {', '.join(extra)}. Allowed: {', '.join(sorted(allowed)) or 'none'}.")


@dataclass(frozen=True)
class IntentSpec:
    scope: str
    human_only: bool
    validate: Callable[[str, dict[str, Any]], None]
    execute: Callable[[Principal, str, dict[str, Any]], dict[str, Any]]
    facts: Callable[[str, dict[str, Any]], dict[str, Any]]
    admin: bool = False   # an admin change (Stage 17a.2): needs a live admin session (or the workstation, or the emergency admin)
    prepare: Callable[[Principal, str, dict[str, Any]], None] | None = None   # slow work with no state of its own, done after authorization and before the execution lock is taken


# Stage 17a.4: a person's own account.  They act only on the signed-in person's own credentials (never on work), so any signed-in human principal may send them, a read-only one included (F-064).
SELF_SERVICE_INTENTS = frozenset({"account.password.change", "account.authenticator.begin", "account.authenticator.confirm", "account.authenticator.disable",
                                  "account.session.end", "account.sessions.end_others"})
# The intents the dashboard offers (D-022): everything else stays on the command line (and, once a page offers them, is listed here).
DASHBOARD_ACTIONS = frozenset({
    "task.approve", "task.reject", "task.retry", "task.cancel", "controller.pause", "controller.resume", "controller.drain", "controller.undrain",
    "controller.emergency_stop", "controller.clear_emergency_stop", "work.submit", "work.confirm", "work.discard",
    "request.switch_kind", "request.cancel", "request.direction", "request.answer_agent", "request.clear", "request.clear_finished", "request.restore", "request.allow_cloud", "request.plan_again", "request.revoke_cloud", "cloud.grant", "cloud.revoke", "fleet.requalify", "fleet.activate_requalified", "fleet.requalify_cancel",
    "fleet.prepare_change", "fleet.release_hold",      # FC-43e1: the Fleet section holds a model server before a change and cancels (the release still needs a matching observation)
    "task.retry_with_directions", "runtime.acknowledge_failure", "runtime.declare_ended", "jobs.assign", "jobs.qualify", "changeset.approve", "changeset.reject",
    "ui.layout.save", "ui.layout.reset",      # FC-22.2: the Agent Map saves where a person dragged the nodes
    "folder.write", "folder.restore",      # FC-37.13f1: the review page writes a step to the person's own folder and puts it back
    "task.hold", "task.release_hold", "changeset.stop",      # FC-22.3: Hold, Release and Stop the set on the Agent Map
    "task.finalize_candidate",      # PX-1i-2: the Work page / attention list offers "Finalize this result" for a changed result held at RESULT_PENDING
    "assessments.stop",      # FC-37.15r2: the Work page offers "Stop this run" on an assessment step
    "docs.sync",      # FC-40.1c4a: the Docs page offers Sync, which loads the documents directory
    "docs.add",      # FC-40.1d3b: the Docs page offers Upload, which sends one Markdown file through POST /api/v1/docs (an intent request cannot carry the text)
    "fleet.retry_activation",      # P10-06: the Admin page's Fleet card tries the activation again after a failed or interrupted requalification, from the recorded results
    "fleet.change_time_limits",      # FC-QT-ADMIN QTA-c: the Admin page's Fleet card changes the active Fleet's case time limits (a raise for fleet:requalify; a lower for an administrator only)
    "publication.attest", "publication.verify", "publication.approve_local",      # PX-1g-2: approve_local joins them (a session needs a fresh step-up bound to the plan, PX-1g-1). PX-1b: the review page takes a publication the person has pushed by hand through "I have run them" (attest, human only) and then verify
    "repository.pause", "repository.resume", "assessments.retry", "assessments.waive",      # PX-1a: the Work page offers Pause/Resume on the chosen repository (operators) and Try again / Set aside on a security assessment step that ended without a result
    "adapter.enable", "adapter.disable", "adapter.restart",      # PX-1f: listed (IntentService.session) for a full session of an administrator account only; a token or the workstation is not offered them
    "docs.remove",      # FC-40.1d3a: the Docs page offers Remove beside a loaded document its viewer authored (an administrator: any)
    "plan.release_high_risk",      # R23-HIGH-RISK-HOLD item 3b: the Agent Map offers an administrator the release of a plan a template confirmed at HIGH or CRITICAL risk (a live admin session and a step-up are asked for when it is sent)
})
POSITION_BOUND_INTENTS = frozenset({"assessments.retry", "assessments.waive", "assessments.stop"})      # the intents whose digest binds the step's position (and the only ones that take params.position)
POSITION_WORDS = "params.position is the number of the assessment step, 1 to 3, in the order the plan lists them (see them with: forgecommand assessments runs)."


def clean_position(value: Any) -> int:
    """The one check of an assessment step's number (1 to 3), used by the precondition read and by every act.  A whole number, not text and not a boolean."""
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 3:
        raise IntentInvalid(POSITION_WORDS + " Nothing was done.")
    return value


# FC-37.15r2 (S3): the intents whose ``prepare`` reaches the network.  Their ``PENDING`` row is reserved under the unique (principal, key) before ``prepare``, so only the request that reserved it sends.
NETWORK_PREPARE_INTENTS = REGISTRY_INTENTS | {"assessments.stop"}
# Stage 17a.4: the parameters of these intents are secrets (a password, an authenticator code).  They are never part of the request digest that is stored with the intent.
SECRET_PARAMS = frozenset({"current_password", "new_password", "password", "code", "value"})

SWITCH_INTENTS = {
    "controller.pause": ("paused", True), "controller.resume": ("paused", False),
    "controller.drain": ("workers_drain", True), "controller.undrain": ("workers_drain", False),
    "controller.emergency_stop": ("emergency_stop", True), "controller.clear_emergency_stop": ("emergency_stop", False),
}


class _RequestFiles:
    """The request files, as the work-project projector reads them (ids on disk, and one record at a time; an unreadable file is simply absent)."""

    def __init__(self, flow_provider: Callable[[], Any]) -> None:
        self._flow_provider = flow_provider

    def ids(self) -> list[str]:
        import os
        directory = self._flow_provider()._directory()
        try:
            return sorted(name[:-5] for name in os.listdir(directory) if name.endswith(".json") and re.fullmatch(r"rq-[0-9a-f]{16}", name[:-5]))
        except OSError:
            return []

    def load(self, request_id: str) -> dict[str, Any] | None:
        flow = self._flow_provider()
        try:
            return flow._read(flow._directory() / f"{request_id}.json")
        except ConductorError:
            return None


class IntentService:
    """The one write door.  ``controller_provider`` is called lazily; adapter intents never need a Controller."""

    def __init__(
        self, database: Database, *, root: str | Path, controller_provider: Callable[[], Any] | None = None,
        lifecycle_provider: Callable[[], Any] | None = None, execution_lock: threading.Lock | threading.RLock | None = None,
        clock: Callable[[], datetime] | None = None, transport_provider: Callable[[], str | None] | None = None,
        monotonic: Callable[[], float] | None = None, run_service_provider: Callable[[], Any] | None = None,
        start_thread: Callable[[Callable[[], None]], None] | None = None, answer_model_provider: Callable[[], Any] | None = None,
        holds_plans: bool = True, emergency_scrypt_n: int | None = None, password_scrypt_n: int | None = None,
        busy_note_provider: Callable[[], str | None] | None = None,
    ) -> None:
        self.origin_source: Callable[[], Any] | None = None   # NF3e2b: set by serve to the origin holder's request snapshot; until then the listener record answers
        self.origin_flags: Callable[[], Any] | None = None    # issues row 151: set by serve to the holder's start-line addresses; until then the listener record answers
        self._holds_plans = holds_plans  # False for a one-shot command: new plans are prepared and held only by the running controller
        self._monotonic = monotonic or time.monotonic
        self._run_service_provider = run_service_provider
        self._run_service_cache: Any = None
        self._adaptation_cache: Any = None
        self._start_thread = start_thread
        self._work_cache: Any = None
        self._answer_model_provider = answer_model_provider
        self._requests_cache: Any = None
        self._stopped_cache: Any = None
        self._requalifier_cache: Any = None
        self._action_times: dict[str, list[float]] = {}
        self.db = database
        self.root = Path(root)
        self._controller_provider = controller_provider
        self._lifecycle_provider = lifecycle_provider
        self._adapter_metadata_provider: Callable[[], Any] | None = None      # (a test seam for the two adapter reads; the default reads records and the allowlist only)
        self._lock = execution_lock
        self._busy_note_provider = busy_note_provider
        self._clock = clock or (lambda: datetime.now(UTC))
        self.accounts = acc.Accounts(database, clock=self._clock)   # people, devices and per-project sharing (D-033); changed from the workstation or by the share intents
        self.tracker = acc.SignInTracker(self._monotonic)           # sign-in visits and failing addresses (D-028 addendum); in memory
        self.token_store = OperatorTokens(database, clock=self._clock)
        self.credentials = cred.Credentials(database, clock=self._clock, **({} if password_scrypt_n is None else {"scrypt_n": password_scrypt_n}))   # passwords, setup codes, sessions, authenticators (D-035)
        self.oidc = oidc_module.OidcService(database, settings=SettingsStore(database, clock=self._clock), credentials=self.credentials, clock=self._clock, monotonic=self._monotonic)   # optional sign-in with an identity provider (Stage 17a.5)
        # Password sign-in (D-035) has its own trackers, whose waits are enforced *before* a password is evaluated (F-063): failures per address, per account name *and address*
        # (both sticky: a quiet spell lowers the wait one step at a time), and the account-wide window that holds every address, the failing ones included, only while three
        # attempts for the name failed within two minutes, so rotating addresses buys no extra guesses and a single wrong password never locks the owner out.  All fixed-size, so a flood of names or addresses can neither hide a streak nor stop the counting.
        self.password_tracker = acc.SignInTracker(self._monotonic, sticky=True)
        self.account_tracker = acc.SignInTracker(self._monotonic, sticky=True)
        self.account_window = acc.AccountWindow(self._monotonic)
        self.step_ups = step_up_module.StepUpProofs(self._now)       # FC-25.2: single-use proofs for approving a script; in memory, so a restart ends them all
        self.provider_tracker = acc.SignInTracker(self._monotonic, sticky=True)   # identity provider sign-ins that fail on the provider's side, kept apart so they never delay a password sign-in
        self._evaluating: set[str] = set()          # account names whose password is being checked right now: one at a time per account
        self._evaluating_lock = threading.Lock()
        self._assessment_stop = threading.local()   # FC-37.15e: the answer to the stop made before the execution lock, for the execute step of the same request
        self.emergency = admin_module.EmergencyAdmin(database, clock=self._clock, monotonic=self._monotonic, **({} if emergency_scrypt_n is None else {"scrypt_n": emergency_scrypt_n}))
        self.admin_sessions = admin_module.AdminSessions(database, self._monotonic, self._clock, validity=self._session_validity)   # in memory: a restart ends them all
        self._emergency_lock = threading.Lock()   # one emergency passphrase check at a time, so concurrent attempts cannot slip past the wait
        self.admin = admin_module.AdminService(database, clock=self._clock, accounts=self.accounts, tokens=self.token_store, sessions=self.admin_sessions,
                                               emergency=self.emergency, projects=self._project_ids, allowed_origins=self._listener_origins, credentials=self.credentials, oidc=self.oidc,
                                               start_line_origins=self._listener_start_line)
        self.admin.policies.step_ups = self.step_ups                  # R2 S1: the policy changes spend proofs on this one set, never on a caller-made record
        self.admin.share_rule = self._may_grant                       # the owner-up-to-own-level rule, for sharing a group's current members one by one
        self.admin.limits_info = self._limits_read_only
        self.admin.protected_profiles = self._protected_profiles
        self.project_add = project_add_module.ProjectAdd(db=self.db, controller=self._controller, viewer=self.viewer, principal=lambda: getattr(self._local, "principal", None),
                                                         connection=lambda: getattr(self._local, "precondition_connection", None))
        self.admin.current_principal = lambda: getattr(self._local, "principal", None)   # the principal a precondition is read for (admin.repos.add judges who asks before any Git runs)
        self.admin.machine_controller = self._controller               # revoking a machine and abandoning its work go through the Controller
        self.admin.requalifier_provider = lambda: self.requalifier       # R22-ADD-ROLES-ADMIN: adding roles starts the one requalify job for the new Fleet version
        self._external_jobs_cache: Any = None
        self.plan_templates = PlanTemplates(database, clock=self._clock)   # pre-approved plan templates for an automation principal (FC-21.1); changed only by the two intents below
        self.work_projects = WorkProjects(database, clock=self._clock)     # the conversation workspaces requests belong to (FC-30); changed only by work.submit, job.submit and the work_project.* intents
        self.instructions = ProjectInstructions(database, clock=self._clock)   # what a person asked to have done next in a work project (FC-30)
        self.decisions = Decisions(database, clock=self._clock)            # the questions waiting on a person, mirrored from where they live (FC-30)
        self.preferences = Preferences(database, clock=self._clock)        # a person's own settings (FC-30)
        self.directory_grants = DirectoryGrants(database, lambda: self._grant_roots(), self.decisions, clock=self._clock)   # the read-only directories agents of a work project may read (FC-32.2); roots only from controller.json
        self.ui_layouts = UiLayouts(database, clock=self._clock)           # a person's saved arrangement of the Agent Map (FC-22.2); presentation only, changed only by ui.layout.save and ui.layout.reset
        self.admin.package_store = self._skill_store                   # (the Admin page's skill checks are matched to the stored packages, FC-23.2)
        self.admin.job_routes = lambda: self._controller().job_routes()   # (the Models card says which jobs each connection is in use for, as the job lists decide it)
        self.skill_store = self._skill_store                           # a skill's package is checked against the skill store when the registry changes (FC-20.2)
        self._controller_cache: Any = None
        self._transport_provider = transport_provider
        self._refusal_buckets: dict[str, list[Any]] = {}
        self._auth_failures: dict[str, float] = {}
        self._auth_window: list[float] = []
        self._rate_lock = threading.Lock()
        self.specs = self._build_specs()
        self.credentials.session_ended.append(self._drop_session_uploads)      # (FC-UPLOAD-INTENT: a session's staged uploads go with it)

    # ---- providers
    def _controller(self) -> Any:
        if self._controller_cache is None:
            if self._controller_provider is None:
                from .controller import Controller
                self._controller_cache = Controller.from_root(self.root)
            else:
                self._controller_cache = self._controller_provider()
        return self._controller_cache

    def _skill_store(self) -> Any:
        """The skill store under this root's runtime directory, or ``None`` when the configuration cannot be read (a skill cannot then be added or changed: fail closed)."""
        try:
            from .config import Settings
            from .skill_store import SkillStore
            return SkillStore(Settings.from_root(self.root).runtime_dir)
        except (ConductorError, OSError, ValueError):
            return None

    def _lifecycle(self) -> Any:
        if self._lifecycle_provider is not None:
            return self._lifecycle_provider()
        from .adapter_allowlist import load_from_root
        from .adapter_lifecycle import AdapterLifecycle
        return AdapterLifecycle(self.db, load_from_root(self.root))

    def _adapter_metadata(self) -> Any:
        """PX-1f-2: the lifecycle the two adapter reads use: records, the allowlist file and module byte digests only.  It never imports, executes or instantiates adapter code (``_lifecycle`` does,
        and stays for ``adapter.enable`` and ``adapter.disable``)."""
        if self._adapter_metadata_provider is not None:
            return self._adapter_metadata_provider()
        from .adapter_read import MetadataAdapterLifecycle
        return MetadataAdapterLifecycle.from_root(self.db, self.root)

    def run_service(self) -> Any:
        """The one planner front door (``RunService``), shared with the command line; built once so a held planner record stays with its owner."""
        if self._run_service_cache is None:
            if self._run_service_provider is not None:
                self._run_service_cache = self._run_service_provider()
            else:
                from .run import RunService
                self._run_service_cache = RunService(self._controller())
        return self._run_service_cache

    def _work(self) -> Any:
        if self._work_cache is None:
            from .work_plans import WorkPlans
            self._work_cache = WorkPlans(controller_provider=self._controller, run_service_provider=self.run_service, clock=self._clock, start_thread=self._start_thread,
                                         authority_provider=self.authority, on_ready=lambda plan_id: self.external_jobs.on_plan_ready(plan_id))
        return self._work_cache

    @property
    def external_jobs(self) -> ExternalJobs:
        """The jobs of automation principals (FC-21.2), built once; its automatic confirmation is called back by the plans it watches."""
        if self._external_jobs_cache is None:
            self._external_jobs_cache = ExternalJobs(self.db, requests_provider=self._requests, work_plans_provider=self._work, controller_provider=self._controller,
                                                     execution=self._execution_blocking, clock=self._clock)
        return self._external_jobs_cache

    def run_callbacks(self) -> int:
        """Start a detection pass of the job events that call for a callback (bounded and throttled, on its own thread) and start the deliveries that are due, each on its own thread.  Called by the
        serving loop; never raises and never waits for a derivation or for the network, so a slow receiver cannot delay a request."""
        try:
            jobs = self.external_jobs
            jobs.callbacks.start_sweep(jobs.callback_status)
            return jobs.callbacks.pump()
        except Exception:  # noqa: BLE001 - a callback problem must never stop the controller loop
            LOG.warning("job callbacks could not be checked")
            return 0

    def stop_background(self, timeout: float = 3.0) -> list[str]:
        """At shutdown: the callbacks sweep and deliveries and the project projector start nothing further and are waited for (up to ``timeout`` seconds in all).  Returns the names of the threads that
        did not end in time.  It creates nothing: a part that was never used has nothing to stop."""
        deadline = time.monotonic() + timeout
        late: list[str] = []
        jobs = self.__dict__.get("_external_jobs_cache")
        if jobs is not None:
            callbacks = jobs.__dict__.get("callbacks")
            if callbacks is not None:
                late += callbacks.stop(max(0.0, deadline - time.monotonic()))
        projector = self.__dict__.get("_project_projector")
        if projector is not None and not projector.stop(max(0.0, deadline - time.monotonic())):
            late.append("forgecommand-project-projector")
        return late

    def recover_jobs(self) -> int:
        """Confirm, once, the ready plans of recent jobs that were not confirmed (a restart between planning and confirmation).  Called by the serving loop; never raises."""
        try:
            return self.external_jobs.sweep()
        except Exception:  # noqa: BLE001 - a job problem must never stop the controller loop
            LOG.warning("jobs waiting for confirmation could not be checked")
            return 0

    @property
    def work_plans(self) -> Any:
        return self._work()

    @property
    def job_intents(self) -> Any:
        """The operator's job intents (Stage 17b.1), built once."""
        cached = self.__dict__.get("_job_intents")
        if cached is None:
            from .job_intents import JobIntents
            cached = self.__dict__["_job_intents"] = JobIntents(self)
        return cached

    @property
    def registry_intents(self) -> Any:
        """The skill and tool-server registry intents and assignments (FC-20.2, FC-20.3), built once."""
        cached = self.__dict__.get("_registry_intents")
        if cached is None:
            from .registry_intents import RegistryIntents
            cached = self.__dict__["_registry_intents"] = RegistryIntents(self)
        return cached

    @property
    def requalifier(self) -> Any:
        """The Fleet requalification job (D-029): built once, shares the service's execution lock so its controller calls never run beside scheduling."""
        if self._requalifier_cache is None:
            from .fleet_requalify import FleetRequalifier
            self._requalifier_cache = FleetRequalifier(self._controller, gate=self._lock, clock=self._clock, start_thread=self._start_thread)
        return self._requalifier_cache

    def _requests(self) -> Any:
        """The request flow (D-023): sorting, answering, planning and following the person's requests.  Built once, like the plans it drives."""
        if self._requests_cache is None:
            from .answer_model import AnswerModel
            from .request_flow import RequestFlow
            model = self._answer_model_provider() if self._answer_model_provider is not None else AnswerModel(self._controller, clock=self._clock)
            self._requests_cache = RequestFlow(controller_provider=self._controller, work_plans=self._work, run_service_provider=self.run_service, model=model,
                                               clock=self._clock, start_thread=self._start_thread, authority_provider=self.authority, execution=self._execution_blocking,
                                               local_image_reading=self._local_image_reading)
        return self._requests_cache

    def _local_picture_readers(self) -> Any:
        """FC-32.4: the qualified local routes that read pictures, from the job lists (``JobRoutes.local_picture_readers``): the one answer the attachment hold, this service's check and the capability
        registry all use.  An allowlisted kind that takes images and carries ``local: true`` counts only when a connection of that kind is a usable non-cloud planner route.  Unknown is none."""
        from . import capability_registry
        from .job_routes import LocalPictureReaders, UNREADABLE_READER_WORDS
        try:
            kinds = [item["kind"] for item in capability_registry.adapter_kinds(self._lifecycle().loaded) if item["accepts_images"] and item["local"]]
        except Exception:  # noqa: BLE001 - an allowlist that cannot be read adds no kind
            kinds = []
        try:
            return self._controller().job_routes().local_picture_readers(kinds)
        except Exception:  # noqa: BLE001
            return LocalPictureReaders((), UNREADABLE_READER_WORDS)

    def _local_image_reading(self, pictures: int | None = None) -> bool:
        """FC-32.3, FC-32.4: does a usable, qualified local route read this request's images?  Decided from the job lists, never from the allowlist alone, and only when every one of the
        request's ``pictures`` fits the largest ``max_pictures`` of those routes (otherwise the cloud question is still asked and nothing is dropped unannounced).  Unknown is no."""
        return bool(self._local_picture_readers().takes(pictures))

    def _analysis_options(self) -> dict[str, Any]:
        """FC-32.3: whether cloud reading of attachments can be offered now (the settings state and whether a cloud route is configured), for the ``cloud_analysis`` decision."""
        state = str(getattr(self.admin.settings.current(), "state", "unreadable"))
        return {"cloud": state if state in ("on", "off", "locked") else "unreadable", "route": bool(state == "on" and cloud_route_configured(self._controller(), self.run_service()))}

    @property
    def requests(self) -> Any:
        return self._requests()

    @property
    def documents(self) -> Any:
        """The request documents (Stage 17c): uploads, downloads and the sweep share the request flow's one instance."""
        return self._requests().documents

    # ---- who may see and do what (D-033): the one rule is ``request_authority``
    def authority(self) -> request_authority.Authority:
        return request_authority.Authority(self.db, first_askers=lambda: self._requests().first_askers())

    def viewer(self, principal: Principal) -> request_authority.Viewer:
        """What this signed-in principal may see and do.  Built fresh for each request from the durable account facts."""
        return self.authority().viewer(principal.principal_id, is_local=principal.auth_method in LOCAL_AUTH_METHODS, is_human=principal.is_human)

    def reading(self, principal: Principal) -> visibility.Reading:
        """How much of the work the reader may see on the Status page and in the timeline; work it may not read is described without names."""
        viewer = self.viewer(principal)
        opened: dict[str, bool] = {}

        def request_ok(request_id: str) -> bool:
            # F-108: a request id goes on the Status page only for a reader who can open that request's review page (and only when the request still exists).
            if request_id not in opened:
                opened[request_id] = bool(not viewer.blocked and self._requests().can_open(request_id, viewer))
            return opened[request_id]
        threads: dict[str, bool] = {}

        def thread_ok(work_project_id: str) -> bool:
            # FC-33.2: a link into a work project's thread goes only to a reader of that project (a missing, deleted or unshared one reads the same: no link)
            if work_project_id not in threads:
                threads[work_project_id] = bool(not viewer.blocked and work_project_id in self.work_projects.readable_among(viewer, [work_project_id]))
            return threads[work_project_id]
        if viewer.sees_all:
            return visibility.Reading(True, viewer.admin_view, request_ok=request_ok, thread_ok=thread_ok, administrator=viewer.admin)
        resolver: list[Any] = []

        def task_ok(task_id: str | None, repository_id: str | None) -> bool:
            if viewer.blocked:
                return False
            if task_id is None:
                return viewer.can_read(repository_id, None) if repository_id else False
            if not resolver:
                resolver.append(self._requests().task_resolver())
            project, asker = resolver[0](str(task_id))
            return project is not None and viewer.can_read(project, asker)
        return visibility.Reading(False, viewer.admin_view, task_ok, lambda repository_id: bool(repository_id) and viewer.can_read(repository_id, None), request_ok, thread_ok, viewer.admin)

    @contextlib.contextmanager
    def _execution(self, on_busy: Callable[[IntentBusy], None] | None = None) -> Iterator[None]:
        """The execution lock for an intent (FR-07: held through execution).  The wait is bounded: past ``EXECUTION_WAIT_SECONDS`` nothing has been done and the caller is told the
        controller is busy.  There is no queue and no flag outside the lock.  A thread that already holds the lock (the lock is reentrant) is never refused."""
        lock = self._lock
        if lock is None:
            yield
            return
        if not lock.acquire(timeout=EXECUTION_WAIT_SECONDS):
            busy = IntentBusy(f"The controller is busy with {self._busy_words()}; nothing was done. Try again in a moment.")
            if on_busy is not None:
                on_busy(busy)
            raise busy
        try:
            yield
        finally:
            lock.release()

    @contextlib.contextmanager
    def _execution_blocking(self) -> Iterator[None]:
        """The execution lock for work that runs on the controller's own threads (decisions, queued instructions, job judgement): it waits for as long as it takes, as before P6-02."""
        if self._lock is None:
            yield
        else:
            with self._lock:
                yield

    def _busy_words(self) -> str:
        try:
            words = self._busy_note_provider() if self._busy_note_provider is not None else None
        except Exception:  # noqa: BLE001 - the note only explains; it never decides
            words = None
        return words or BUSY_FALLBACK_WORDS

    # ---- helpers
    def _now(self) -> datetime:
        return self._clock()

    def _configured_transport(self) -> str | None:
        """The configured worker transport, or ``None`` when it cannot be determined (which fails closed)."""
        try:
            if self._transport_provider is not None:
                return self._transport_provider()
            from .config import Settings
            return Settings.from_root(self.root).omp_execution_transport
        except (ConductorError, OSError, ValueError):
            return None

    def _refusal_allowed(self, principal_id: str) -> tuple[bool, bool]:
        """Token bucket per principal: ``(write_audit_row, first_suppressed)``."""
        now = self._monotonic()
        with self._rate_lock:
            if len(self._refusal_buckets) >= MAX_TRACKED_PRINCIPALS and principal_id not in self._refusal_buckets:
                self._refusal_buckets.clear()  # bounded memory; a flood from many names only resets the counters
            bucket = self._refusal_buckets.setdefault(principal_id, [float(REFUSAL_BURST), now, False])
            bucket[0] = min(float(REFUSAL_BURST), bucket[0] + (now - bucket[1]) / REFUSAL_REFILL_SECONDS)
            bucket[1] = now
            if bucket[0] >= 1.0:
                bucket[0] -= 1.0
                bucket[2] = False
                return True, False
            first = not bucket[2]
            bucket[2] = True
            return False, first

    def record_auth_failure(self, client: str, reason: str, *, event_type: str = "AUTHENTICATION_FAILED", extra: Mapping[str, Any] | None = None) -> bool:
        """Audit one failed authentication per client per minute (never the credential itself).  Never raises."""
        client = str(client)[:64]
        now = self._monotonic()
        slot = client if event_type == "AUTHENTICATION_FAILED" else f"{event_type}:{client}"
        try:
            with self._rate_lock:
                last = self._auth_failures.get(slot)
                if last is not None and now - last < AUTH_FAILURE_INTERVAL_SECONDS:
                    return False
                self._auth_window = [stamp for stamp in self._auth_window if now - stamp < 60.0]
                if len(self._auth_window) >= AUTH_FAILURE_GLOBAL_PER_MINUTE:
                    return False
                if len(self._auth_failures) >= MAX_TRACKED_PRINCIPALS:
                    self._auth_failures = {key: value for key, value in self._auth_failures.items() if now - value < AUTH_FAILURE_INTERVAL_SECONDS}
                    if len(self._auth_failures) >= MAX_TRACKED_PRINCIPALS:
                        return False
                self._auth_failures[slot] = now
                self._auth_window.append(now)
            with self.db.transaction() as connection:
                self.db.audit(
                    connection, actor=f"unauthenticated:{client}", event_type=event_type, reason=str(reason)[:200],
                    controller_version=__version__, policy_version="intent-pipeline-1",
                    details={"client": client, "refusal": "unauthenticated", **dict(extra or {})}, correlation={"outcome_class": "DENIED"},
                )
            return True
        except Exception:  # an audit problem must never change the response to the client
            LOG.warning("authentication failure could not be audited")
            return False

    def note_request(self, principal: Principal, source: str | None) -> None:
        """A signed-in device made a request.  The first one after 30 minutes without activity from its token is a *sign-in*: one audit row per visit, never one
        per request, naming the account (if the device is attached), the device, the address and the method.  Never raises and never changes the response."""
        if principal.auth_method != "token" or not principal.token_id or principal.via != "token":
            return   # (a password sign-in is recorded when it happens, with its method, not once per visit)
        try:
            if not self.tracker.new_visit(principal.token_id):
                return
            account = acc.account_of_principal(self.db, principal.principal_id)
            with self.db.transaction() as connection:
                self.db.audit(
                    connection, actor=principal.principal_id, event_type="SIGN_IN", reason="a device signed in", controller_version=__version__, policy_version="accounts-1",
                    details={"account_id": None if account is None else account["account_id"], "account_name": None if account is None else account["name"],
                             "device": principal.principal_id, "address": str(source or "unknown")[:100], "method": "token"},
                    correlation={"outcome_class": "SUCCEEDED"})
        except Exception:  # noqa: BLE001 - recording a visit must never change the response to the device
            LOG.warning("a sign-in could not be recorded")

    def auth_wait(self, client: str) -> int:
        """Seconds the address must still wait before another sign-in attempt (0 when it may try now)."""
        return self.tracker.waiting_seconds(str(client)[:64])

    def note_auth_failure(self, client: str, reason: str, *, credential_key: str | None = None) -> None:
        """A sign-in attempt failed: count it for this address.  The fifth within ten minutes starts a wait (longer each time the streak goes on) and is recorded
        as one line that names the address; the failure itself is audited as before.  Never raises."""
        client = str(client)[:64]
        outcome = self.tracker.failed(client, key=credential_key)
        self.record_auth_failure(client, reason)
        if outcome["first_wait"]:
            try:
                with self.db.transaction() as connection:
                    self.db.audit(connection, actor=f"unauthenticated:{client}", event_type="SIGN_IN_REPEATED_FAILURES",
                                  reason="sign-ins from one address kept failing, so it now waits between attempts", controller_version=__version__, policy_version="accounts-1",
                                  details={"client": client, "failures": outcome["failures"], "wait_seconds": outcome["wait_seconds"]}, correlation={"outcome_class": "DENIED"})
            except Exception:  # noqa: BLE001
                LOG.warning("repeated sign-in failures could not be recorded")

    # ---- the emergency admin's sign-in (the loopback listener calls these; the passphrase itself is only ever handed to ``EmergencyAdmin.sign_in``)
    EMERGENCY_CLIENT = "emergency sign-in"

    def emergency_wait(self) -> int:
        """Seconds a failed emergency sign-in still has to wait (F-058's progressive wait, kept apart from every network address)."""
        return self.tracker.waiting_seconds(self.EMERGENCY_CLIENT)

    def emergency_failed(self, passphrase: Any) -> None:
        """A wrong emergency passphrase: count it (the same wrong one again within a minute is one attempt), audit it without the passphrase.  Never raises."""
        try:
            key = hashlib.sha256(admin_module.normalise_passphrase(passphrase).encode()).hexdigest()[:16]
            outcome = self.tracker.failed(self.EMERGENCY_CLIENT, key=key)
            now = self._monotonic()
            with self._rate_lock:
                due = now - self._auth_failures.get(self.EMERGENCY_CLIENT, -1e9) >= AUTH_FAILURE_INTERVAL_SECONDS
                if due:
                    self._auth_failures[self.EMERGENCY_CLIENT] = now
            if due or outcome["first_wait"]:
                with self.db.transaction() as connection:
                    self.db.audit(connection, actor=admin_module.EMERGENCY_ACTOR, event_type="EMERGENCY_ADMIN_SIGN_IN_FAILED", reason="an emergency sign-in was refused because the passphrase was wrong",
                                  controller_version=__version__, policy_version=admin_module.POLICY,
                                  details={"client": "the workstation", "failures": outcome["failures"], "wait_seconds": outcome["wait_seconds"]}, correlation={"outcome_class": "DENIED"})
                    if outcome["first_wait"]:
                        self.db.audit(connection, actor=admin_module.EMERGENCY_ACTOR, event_type="SIGN_IN_REPEATED_FAILURES",
                                      reason="emergency sign-ins kept failing, so they now wait between attempts", controller_version=__version__, policy_version="accounts-1",
                                      details={"client": "the workstation (emergency sign-in)", "failures": outcome["failures"], "wait_seconds": outcome["wait_seconds"]},
                                      correlation={"outcome_class": "DENIED"})
        except Exception:  # noqa: BLE001 - a recording problem must never change the answer
            LOG.warning("a failed emergency sign-in could not be recorded")

    def emergency_sign_in(self, passphrase: Any, *, address: str) -> dict[str, Any]:
        """One emergency sign-in attempt.  The progressive wait is checked and the passphrase verified under one lock, so a burst of simultaneous attempts cannot
        all pass the wait.  The wait is a single bucket for the workstation (the workstation command line recovers if it is ever being abused)."""
        with self._emergency_lock:
            seconds = self.emergency_wait()
            if seconds:
                raise IntentRateLimited(f"Too many emergency sign-in attempts failed in a row, so it has to wait {seconds} second{'s' if seconds != 1 else ''} before trying again. "
                                        "Nothing is blocked for good. Check the passphrase you stored offline, then try again after the wait.")
            try:
                return self.emergency.sign_in(passphrase, address=address)
            except admin_module.PassphraseRejected as exc:
                self.emergency_failed(passphrase)
                raise IntentAuthenticationError(str(exc)) from None
            except admin_module.EmergencyUnavailable as exc:
                raise IntentForbidden(str(exc)) from None

    EMERGENCY_LINK_CLIENT = "emergency link"

    def emergency_link_redeem(self, link: Any, *, address: str) -> dict[str, Any]:
        """One attempt to spend a one-time emergency link (FC-EMERGENCY-EXEC).  Failures share one progressive wait for the whole controller (kept apart from the passphrase's and
        from every address, so a stranger cannot make the passphrase wait); every refusal says the same thing, and the link itself is never recorded or logged."""
        with self._emergency_lock:
            try:
                return self.emergency.redeem_link(link, address=address)
            except admin_module.EmergencyLinkRejected as exc:
                refused = exc
            # Only the answer to a refused attempt waits: the outstanding link (256 bits) is always redeemed above, so a stranger's junk cannot block recovery.
            owed = self.tracker.waiting_seconds(self.EMERGENCY_LINK_CLIENT)
            try:
                outcome = self.tracker.failed(self.EMERGENCY_LINK_CLIENT, key=hashlib.sha256(str(link).encode("utf-8", "replace")).hexdigest()[:16])
                if outcome["first_wait"]:
                    with self.db.transaction() as connection:
                        self.db.audit(connection, actor=admin_module.EMERGENCY_ACTOR, event_type="SIGN_IN_REPEATED_FAILURES", reason="emergency links kept being refused, so they now wait between attempts",
                                      controller_version=__version__, policy_version="accounts-1", details={"client": "emergency link", "failures": outcome["failures"], "wait_seconds": outcome["wait_seconds"]},
                                      correlation={"outcome_class": "DENIED"})
            except Exception:  # noqa: BLE001 - a recording problem must never change the answer
                LOG.warning("a refused emergency link could not be recorded")
            if owed:
                raise IntentRateLimited(f"Too many emergency link attempts failed in a row, so it has to wait {owed} second{'s' if owed != 1 else ''} before trying again. "
                                        "Nothing is blocked for good.")
            raise IntentAuthenticationError(str(refused)) from None

    def emergency_principal(self, secret: Any) -> Principal | None:
        """The emergency administrator behind a live session secret (touching the session), or ``None``."""
        key = self.emergency.live_key(secret)
        return None if key is None else Principal(admin_module.EMERGENCY_ACTOR, "human", frozenset({"read"}), "emergency", key)

    def sign_in_warnings(self) -> list[dict[str, Any]]:
        """The addresses (and, for password sign-in, the accounts) that keep failing to sign in, for the Status page (administrators only).

        An account is named only when it exists: a name that matches no account (often a password typed into the wrong box) is never shown."""
        out = self.tracker.warnings() + self.password_tracker.warnings() + self.provider_tracker.warnings()
        for item in self.account_tracker.warnings():
            name = str(item["address"])[len("account:"):].split("|", 1)[0]
            found = self.db.query("SELECT name FROM accounts WHERE name=?", (name,)) if name else []
            if found:
                out.append({**item, "address": f"the account {found[0]['name']}"})
        return sorted(out, key=lambda item: (-item["failures"], item["address"]))

    # ---- who is asking: a device token or a password sign-in (Stage 17a.4, D-035)
    REFUSED_CREDENTIAL = ("A valid access token or sign-in is required (Authorization: Bearer <token>). Sign in at /sign-in, or use an access token. "
                          "The credential may be wrong, expired, revoked or ended.")

    def authenticate(self, authorization: str | None) -> Principal:
        """``Authorization: Bearer <credential>`` to a principal: a device token (``fct1.``) or a password session (``fcs1.``), each checked by its own rules."""
        if isinstance(authorization, str) and authorization.startswith("Bearer fcs1."):
            return self.authenticate_session(authorization)
        return self.token_store.authenticate(authorization)

    def authenticate_session(self, authorization: str | None) -> Principal:
        try:
            info = self.credentials.authenticate(authorization)
        except cred.SessionInvalid as exc:
            if exc.kind == "unknown":
                raise IntentAuthenticationError(self.REFUSED_CREDENTIAL) from None
            if exc.kind == "disabled":
                raise IntentAccountDisabled(str(exc)) from None
            raise IntentSessionEnded(str(exc)) from None
        scopes = frozenset({"read"}) if info["restricted"] else frozenset(TOKEN_PRESETS["dashboard-actions"]) | SESSION_EXTRA_SCOPES   # the read-only restriction applies to a session as to any device
        return Principal(info["principal_id"], "human", scopes, "token", cred.SESSION_TOKEN_PREFIX + info["session_id"], "session")

    _SIGN_IN_FIELDS = frozenset({"name", "password", "code", "remember", "setup_code", "oidc"})

    @staticmethod
    def _account_key(name: str, client: str = "") -> str:
        """The key of one account name's failures from one address (the address's own growing wait for that account)."""
        return "account:" + name.casefold()[:64] + "|" + str(client)[:64]

    def _account_succeeded(self, name: Any, client: str) -> None:
        """A correct password or code for this account clears this address's failure count for it (never the address's own count, never other addresses').  Never raises."""
        try:
            if name:
                self.account_tracker.succeeded(self._account_key(str(name), client))
        except Exception:  # noqa: BLE001 - recording must never change the answer
            LOG.warning("a successful sign-in could not clear the account's failure count")

    def _address_wait(self, client: str) -> int:
        """Seconds this address owes before its next password attempt is even looked at (a peer on this machine that forwards nothing is exempt, as for tokens)."""
        return 0 if client in {"127.0.0.1", "::1", "unknown"} else self.password_tracker.waiting_seconds(client)

    def _account_wait(self, client: str, name: str) -> int:
        """Seconds this address owes for the account name, the longer of two: its own growing wait when it failed for the name itself, and the account-wide wait that holds
        every address (this one too) only while three attempts for the name failed within two minutes (so one wrong password never locks the owner out)."""
        return max(self.account_tracker.waiting_seconds(self._account_key(name, client)), self.account_window.waiting_seconds(name.casefold()[:64], client))

    def _client_waits(self, client: str, name: str | None) -> int:
        """Seconds the address or the account name owes (the larger), 0 when neither waits.  An unknown name is tracked exactly like a known one."""
        seconds = self._address_wait(client)
        if name:
            seconds = max(seconds, self._account_wait(client, name))
        return seconds

    @staticmethod
    def _wait_error(seconds: int, *, provider: bool = False) -> IntentRateLimited:
        if provider:
            return IntentRateLimited(f"Too many sign-ins from this address failed in a row, so none is checked for the next {seconds} second{'s' if seconds != 1 else ''}. "
                                     "Nothing is blocked for good: wait, then start the sign-in again from the sign-in page.", retry_after=seconds)
        return IntentRateLimited(f"Too many sign-in attempts failed in a row, so no attempt is checked for the next {seconds} second{'s' if seconds != 1 else ''}. "
                                 "Nothing is blocked for good: wait, then try again. The failed attempts may not have been yours: someone else may have tried this account name or this address, and your password is unchanged. If you are sure the password is right, waiting is all that is needed; if you have lost it, "
                                 "an administrator can give you a one-time setup code.", retry_after=seconds)

    @contextlib.contextmanager
    def _one_at_a_time(self, name: str) -> Iterator[None]:
        """One password check per account name (case folded) at a time: a second attempt for the same account while one is running is refused at once, without being checked,
        so parallel requests cannot multiply the guesses a wait allows (F-063).  The global scrypt slots stay as they are."""
        key = name.casefold()[:64]
        with self._evaluating_lock:
            busy = key in self._evaluating
            if not busy:
                self._evaluating.add(key)
        if busy:
            raise IntentRateLimited("Another sign-in attempt for this account is being checked right now, so this one was not. Wait a few seconds and try again.", retry_after=2)
        try:
            yield
        finally:
            with self._evaluating_lock:
                self._evaluating.discard(key)

    def _password_failed(self, client: str, name: str | None, exc: cred.WrongCredentials, credential_key: str, *, what: str = "a password sign-in was refused") -> IntentError:
        """Count one wrong attempt for the address and for the account name (an unknown name counts just the same, so the two cannot be told apart), audit it without any
        credential, and return the error to raise: the plain refusal, or, when this failure starts a wait, the wait.  An attempt that arrives *during* a wait is refused before
        it is checked and is not counted here, so a wait never grows into a lock.  Never raises."""
        try:
            by_address = self.password_tracker.failed(client, key=credential_key)
            nothing = {"first_wait": False, "failures": 0, "wait_seconds": 0}
            by_account = self.account_tracker.failed(self._account_key(name, client), key=credential_key) if name else nothing
            by_window = self.account_window.failed(name.casefold()[:64], client, key=credential_key) if name else nothing
            self.record_auth_failure(client, what, event_type="PASSWORD_SIGN_IN_FAILED", extra={"method": "password", **({"account_name": exc.account} if exc.account else {})})
            account = f"the account {exc.account}" if exc.account else None
            for outcome, who, applies in ((by_address, client, "this address"), (by_account, account, "this address, for this account"),
                                          (by_window, account, "every address, for this account, while the failures go on")):
                if outcome["first_wait"] and who:
                    with self.db.transaction() as connection:
                        self.db.audit(connection, actor=f"unauthenticated:{client}", event_type="SIGN_IN_REPEATED_FAILURES",
                                      reason="password sign-ins kept failing, so they now wait between attempts", controller_version=__version__, policy_version="accounts-1",
                                      details={"client": who, "failures": outcome["failures"], "wait_seconds": outcome["wait_seconds"], "method": "password", "applies_to": applies},
                                      correlation={"outcome_class": "DENIED"})
        except Exception:  # noqa: BLE001 - recording must never change the answer
            LOG.warning("a failed password sign-in could not be recorded")
        seconds = self._client_waits(client, name)
        if seconds:
            return self._wait_error(seconds)
        return IntentAuthenticationError(str(exc))

    def sign_in(self, data: Any, *, address: str, user_agent: Any = None) -> dict[str, Any]:
        """POST /api/v1/sign-in: a name and password (and authenticator code), or a one-time setup code and the password the person chooses.  Returns the session credential,
        once.  Wrong name and wrong password give the same answer in the same time.  Failures are counted per address and per account (an unknown name the same), and a wait
        is enforced **before** anything is checked (F-063): during the address's or the account's wait the attempt is refused with 429 and the real Retry-After, runs no scrypt and
        reveals nothing, and is not counted.  The setup-code path honours the address's wait only, so a person can always recover with a code.  One check per account at a time."""
        if not isinstance(data, dict) or not data or set(data) - self._SIGN_IN_FIELDS:
            raise IntentInvalid('Send {"name": ..., "password": ...} (and "code" when the account has an authenticator), or {"setup_code": ..., "password": ...}. "remember" is true or false.')
        if "oidc" in data:
            return self._sign_in_oidc(data, address=address, user_agent=user_agent)
        for key in ("name", "password", "code", "setup_code"):
            if key in data and (not isinstance(data[key], str) or len(data[key]) > 300):
                raise IntentInvalid(f"{key} must be text of at most 300 characters.")
        remember = data.get("remember", False)
        if not isinstance(remember, bool):
            raise IntentInvalid("remember must be true or false.")
        if remember and self.credentials.remember_days() == 0:
            raise IntentInvalid(cred.REMEMBER_NOT_OFFERED)
        client = str(address)[:64]
        setup = "setup_code" in data
        if "password" not in data or (setup and "name" in data) or (not setup and "name" not in data):
            raise IntentInvalid("Send a name and a password, or a setup code and the new password.")
        name = None if setup else str(data["name"]).strip()
        # (the dedupe key covers everything that was guessed, the authenticator code included, so every wrong code is a counted failure)
        key = hashlib.sha256("\0".join((str(data.get("name", "")), str(data.get("setup_code", "")), str(data["password"]), str(data.get("code", "")))).encode("utf-8", "replace")).hexdigest()[:16]
        with (contextlib.nullcontext() if setup else self._one_at_a_time(name or "")):
            seconds = self._address_wait(client) if setup else self._client_waits(client, name)
            if seconds:
                raise self._wait_error(seconds)
            try:
                if setup:
                    result = self.credentials.sign_in_with_setup_code(data["setup_code"], data["password"], data.get("code"), remember=remember, address=client, user_agent=user_agent)
                else:
                    result = self.credentials.sign_in(data["name"], data["password"], data.get("code"), remember=remember, address=client, user_agent=user_agent)
            except cred.WrongCredentials as exc:
                raise self._password_failed(client, name, exc, key, what="a setup code was refused" if setup else "a password sign-in was refused") from None
            except cred.CodeNeeded as exc:
                raise IntentCodeNeeded(str(exc)) from None
            except cred.SignInUnavailable as exc:
                if exc.kind == "key":
                    LOG.warning("an authenticator sign-in was refused: %s", exc.detail)   # the detail (with the file's path) stays in the log; the person gets the plain words
                raise (IntentRateLimited(str(exc), retry_after=5) if exc.kind == "busy" else IntentForbidden(str(exc))) from None
            except cred.CredentialError as exc:
                raise IntentInvalid(str(exc)) from None
            self._account_succeeded(name or (result.get("account") or {}).get("name"), client)
        return self._session_answer(result)

    @staticmethod
    def _session_answer(result: Mapping[str, Any]) -> dict[str, Any]:
        return {"schema_version": SCHEMA_VERSION, "session": result["session"], "expires_at": result["expires_at"], "idle_limit_seconds": result["idle_limit_seconds"],
                "remembered": result["remembered"], "method": result["method"], "account": result["account"], "device": result["device"],
                "message": f"Signed in as {result['account']['name']}."}

    # ---- sign-in with an identity provider (Stage 17a.5, D-028, D-035)
    def oidc_public(self) -> dict[str, Any]:
        """GET /api/v1/sign-in/oidc/start?check=true: whether the sign-in page shows the provider's button, and its label.  Nothing else about the provider."""
        return {"schema_version": SCHEMA_VERSION, **self.oidc.public(), "remember_days": self.credentials.remember_days()}

    def dashboard_origins(self, extra: Iterable[str] = ()) -> list[str]:
        """The dashboard addresses this controller serves (the listener's allowed origins, plus any the transport passes)."""
        return sorted({item.rstrip("/") for item in (*self._listener_origins(), *extra) if isinstance(item, str) and item})

    @staticmethod
    def choose_origin(allowed: list[str], hints: Iterable[str | None]) -> str | None:
        """The one rule for which dashboard address a provider returns people to: the address the request itself came from (its Origin, Referer or the page's own statement) when it is
        one of the allowed addresses; else the only allowed address; else none (the caller says so plainly)."""
        for hint in hints:
            if not isinstance(hint, str) or not hint:
                continue
            parts = urlsplit(hint.strip())
            origin = f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""
            if origin in allowed:
                return origin
        return allowed[0] if len(allowed) == 1 else None

    def oidc_start(self, address: str, hints: Iterable[str | None], binding: str | None, *, extra_origins: Iterable[str] = ()) -> dict[str, Any]:
        """GET /api/v1/sign-in/oidc/start: begin a sign-in and return the provider's authorization address for the browser to open (the state in it is this person's own).
        ``hints`` are the request's own statements of where the dashboard is (Origin, Referer, the page's header); ``binding`` is the random value the sign-in page keeps."""
        allowed = self.dashboard_origins(extra_origins)
        origin = self.choose_origin(allowed, hints)
        if origin is None:
            if not allowed:
                raise IntentUnavailable("This controller does not know the address people reach it at, so it cannot send the identity provider back to it. An administrator must start the listener with "
                                        "its dashboard address (--api-allow-origin).")
            raise IntentUnavailable("This controller serves the dashboard at more than one address and could not tell which one you are using. Open the sign-in page from your dashboard address "
                                    "and try again.")
        try:
            return {"schema_version": SCHEMA_VERSION, **self.oidc.start(address, origin, binding)}
        except oidc_module.OidcNotConfigured:
            raise IntentNotFound("Sign-in with an identity provider is not turned on.") from None
        except oidc_module.OidcInvalid as exc:
            raise IntentInvalid(str(exc)) from None
        except oidc_module.OidcThrottled as exc:
            raise IntentRateLimited(str(exc), retry_after=exc.retry_after) from None
        except oidc_module.OidcUnavailable as exc:
            LOG.warning("sign-in with the identity provider could not be started: %s", exc.detail)
            raise IntentUnavailable(str(exc)) from None

    _SHARED_TRACKER_KINDS = frozenset({"state", "malformed", "binding"})   # the refusals that say the callback itself was forged or garbled: they count with password failures

    def _provider_wait(self, client: str) -> int:
        """Seconds this address owes for failed provider sign-ins (a peer on this machine that forwards nothing is exempt, as for tokens)."""
        return 0 if client in {"127.0.0.1", "::1", "unknown"} else self.provider_tracker.waiting_seconds(client)

    def _oidc_failed(self, client: str, exc: oidc_module.OidcRefused, key: str) -> IntentError:
        """Audit one refused provider sign-in (no code, no state, no token) and, when it counts as a failed guess, count it; return the error to raise.  A garbled or forged callback
        counts with the address's password failures; a problem on the provider's side (a wrong code, a failed claim check) counts on a tracker of its own that never delays a password."""
        tracker = None if not exc.counted else (self.password_tracker if exc.kind in self._SHARED_TRACKER_KINDS else self.provider_tracker)
        try:
            if tracker is not None:
                outcome = tracker.failed(client, key=key)
                if outcome["first_wait"]:
                    with self.db.transaction() as connection:
                        self.db.audit(connection, actor=f"unauthenticated:{client}", event_type="SIGN_IN_REPEATED_FAILURES",
                                      reason="identity provider sign-ins kept failing, so they now wait between attempts", controller_version=__version__, policy_version="accounts-1",
                                      details={"client": client, "failures": outcome["failures"], "wait_seconds": outcome["wait_seconds"], "method": "oidc"},
                                      correlation={"outcome_class": "DENIED"})
            self.record_auth_failure(client, "a sign-in with the identity provider was refused", extra={"method": "oidc", "why": exc.kind, **({"account_name": exc.account} if exc.account else {})})
        except Exception:  # noqa: BLE001 - recording must never change the answer
            LOG.warning("a refused identity provider sign-in could not be recorded")
        if tracker is not None:
            seconds = max(self._address_wait(client), self._provider_wait(client))
            if seconds:
                return self._wait_error(seconds, provider=True)
        if exc.kind in {"disabled", "removed"}:
            return IntentAccountDisabled(str(exc))
        return IntentAuthenticationError(str(exc))

    def _sign_in_oidc(self, data: Mapping[str, Any], *, address: str, user_agent: Any) -> dict[str, Any]:
        """The second half of an identity provider sign-in: the ``code`` and ``state`` the provider returned in the browser, the ``binding`` the sign-in page kept in this tab, and the
        provider's ``iss`` when it sent one.  The address's wait is enforced before anything is looked at; a refusal is audited without the code or state; a refusal that is not a
        guess (the person is disabled, or in no allowed group) is never counted.  A provider sign-in is never remembered, so ``remember`` is accepted and ignored."""
        body = data.get("oidc")
        if (set(data) - {"oidc", "remember"} or not isinstance(body, dict) or not {"code", "state", "binding"} <= set(body) or set(body) - {"code", "state", "binding", "iss"}
                or not all(isinstance(value, str) for value in body.values()) or not 0 < len(body["code"]) <= 2000 or not 0 < len(body["state"]) <= 100
                or not 0 < len(body["binding"]) <= 100 or len(body.get("iss", "")) > 300):
            raise IntentInvalid('Send {"oidc": {"code": ..., "state": ..., "binding": ...}} (and "iss" when the identity provider sent one) with the values the identity provider and the sign-in page kept.')
        if not isinstance(data.get("remember", False), bool):
            raise IntentInvalid("remember must be true or false.")
        client = str(address)[:64]
        seconds = max(self._address_wait(client), self._provider_wait(client))
        if seconds:
            raise self._wait_error(seconds, provider=True)
        key = hashlib.sha256(str(body["state"]).encode("utf-8", "replace")).hexdigest()[:16]
        try:
            result = self.oidc.complete(body["code"], body["state"], address=client, user_agent=user_agent, binding=body["binding"], iss=body.get("iss"))
        except oidc_module.OidcNotConfigured:
            raise IntentNotFound("Sign-in with an identity provider is not turned on.") from None
        except oidc_module.OidcRefused as exc:
            if exc.kind in {"not_in_group", "disabled", "removed"}:
                self.admin_sessions.revalidate_all()
            raise self._oidc_failed(client, exc, key) from None
        except oidc_module.OidcThrottled as exc:
            raise IntentRateLimited(str(exc), retry_after=exc.retry_after) from None
        except oidc_module.OidcUnavailable as exc:
            LOG.warning("sign-in with the identity provider failed: %s", exc.detail)   # the detail (hosts, paths) stays in the log; the person gets the plain words
            raise IntentUnavailable(str(exc)) from None
        except cred.CredentialError as exc:
            raise IntentInvalid(str(exc)) from None
        return self._session_answer(result)

    def key_control(self, data: Any) -> dict[str, Any]:
        """One key operation for the workstation command line, done inside this running controller because it reads a systemd credential (only the service is given those) - Stage 17b.2.
        Reached only through the control socket by the operating-system user that owns the controller.  The answer holds the result the command prints, never a value."""
        from .key_store import StoredKeyError
        if not isinstance(data, dict) or data.get("action") not in {"add", "rotate", "test", "store-test"}:
            raise IntentInvalid("The key operation is not one this controller does.")
        keys = self.admin.keys
        actor = local_principal(Path(self.db.path).parent).principal_id if hasattr(self.db, "path") else f"{LOCAL_PRINCIPAL_PREFIX}{os.geteuid()}"
        try:
            if data["action"] == "add":
                return keys.add(str(data.get("name")), source=str(data.get("source")), hosts=data.get("hosts"), expires_on=data.get("expires_on"), source_ref=data.get("source_ref"),
                                value=data.get("value"), actor=actor, entered_via="command-line", presence="workstation", purpose=str(data.get("purpose") or "api"))
            if data["action"] == "rotate":
                return keys.rotate(str(data.get("name")), value=data.get("value"), hosts=data.get("hosts") or None, expires_on=data["expires_on"] if "expires_on" in data else "unchanged", actor=actor,
                                   entered_via="command-line", presence="workstation")
            if data["action"] == "test":
                return keys.test(str(data.get("name")), actor=actor)
            from .key_cli import store_test
            config = keys.settings.current().keys_openbao
            if not config:
                raise IntentInvalid("No key store is set up, so there is nothing to test.")
            return store_test(keys, config)
        except StoredKeyError as exc:
            raise IntentInvalid(str(exc)) from None

    def skill_adapt(self, principal: Principal, data: Any) -> dict[str, Any]:
        """One step of ``skill adapt`` (or ``skill draft``, FC-25, D-075: a candidate for a new skill, the same two steps) done inside this running controller (FC-24, D-073): ``prepare`` (plan the work, hold it, return the plan, the write scope and a digest; nothing is created) or ``commit``
        with that digest (start exactly that plan, once).  Reached only through the control socket, and only by a person at this machine (a local or socket principal that is human); never over the network and
        never by automation.  The planner is the one ``forgecommand run`` uses, limited to the single variant folder."""
        from .skill_adapt import Adaptation, AdaptRefused
        if principal.auth_method not in {"local", "socket"} or not principal.is_human:
            raise IntentForbidden("Only a person at this machine's own command line may ask an agent to adapt a skill or draft a new one, never a device, a web page or automation. Nothing was planned.")
        if self._adaptation_cache is None:
            self._adaptation_cache = Adaptation(self.db, self._controller, self.run_service)
        try:
            return self._adaptation_cache.run(data, actor=ledger_actor(principal.principal_id))
        except AdaptRefused as exc:
            raise IntentInvalid(str(exc)) from None
        except ConductorError as exc:
            raise IntentInvalid(str(exc)[:1000]) from None

    def sign_out(self, principal: Principal) -> dict[str, Any]:
        """POST /api/v1/sign-out: end the password sign-in this request carried.  A device token is not signed out (revoke it instead)."""
        if principal.via != "session" or not principal.token_id:
            raise IntentInvalid("This is an access token, not a password sign-in, so there is nothing to sign out of. To stop a token working, an administrator revokes it.")
        self.credentials.end_session(principal.token_id[len(cred.SESSION_TOKEN_PREFIX):], actor=principal.principal_id, reason="signed out")
        self.admin_sessions.end(principal.token_id, "the person signed out")
        self.step_ups.end_session(principal.token_id)      # (PX-1g: a confirmation earned in this sign-in is forgotten with it)
        return {"schema_version": SCHEMA_VERSION, "signed_out": True, "message": "You are signed out."}

    @staticmethod
    def _actor_label(principal: Principal, params: Mapping[str, Any]) -> str | None:
        """Validate the optional free-text ``actor`` label (the old ``--actor``); it is never the recorded identity."""
        label = params.get("actor")
        if label is None:
            return None
        if principal.auth_method == "token":
            if label != principal.principal_id:
                raise IntentInvalid("params.actor cannot differ from your token's principal; it is set from the token.")
            return None
        if not isinstance(label, str) or not label.strip() or len(label) > 128 or any(ord(ch) < 32 for ch in label):
            raise IntentInvalid("params.actor must be a short label.")
        return None if label == principal.principal_id else label

    @classmethod
    def _actor(cls, principal: Principal, params: Mapping[str, Any]) -> str:
        """The recorded actor is always the authenticated principal (FR-20).  A same-uid operator's free-text
        label is validated and kept only as separate audit detail (``actor_label``), never as the actor."""
        cls._actor_label(principal, params)
        return principal.principal_id

    @classmethod
    def _ledger_actor(cls, principal: Principal, params: Mapping[str, Any]) -> str:
        """The authenticated principal in the stable-ID form the publication ledger's actor columns accept (``local:uid:1000`` -> ``local-uid-1000``).

        The recorded actor is still the principal (FR-20); only its spelling changes, because a ``:`` is refused by the ledger."""
        return ledger_actor(cls._actor(principal, params))

    def _db_flag(self, key: str) -> bool:
        rows = self.db.query("SELECT value FROM controller_metadata WHERE key=?", (key,))
        return bool(rows and rows[0][0] == "true")

    # ---- specs
    def _build_specs(self) -> dict[str, IntentSpec]:
        specs: dict[str, IntentSpec] = {}
        for name in SWITCH_INTENTS:
            # Clearing an emergency stop restores dispatch authority, so it is a human decision (FR-08).
            specs[name] = IntentSpec("control:switch", name == "controller.clear_emergency_stop", self._v_switch(name), self._x_switch(name), self._f_switch)
        for name, paused in (("repository.pause", True), ("repository.resume", False)):
            specs[name] = IntentSpec("control:switch", False, self._v_repository, self._x_repository(paused), self._f_repository)
        for decision in ("approve", "reject", "retry"):
            specs[f"task.{decision}"] = IntentSpec("task:review", decision == "approve", self._v_task_approve if decision == "approve" else self._v_reason_only, self._x_review(decision), self._f_task)
        # Acknowledging a failed runtime changes no authority: it only stops an already-handled failure from keeping the
        # operator state at "needs action" (FR-33), so it takes the switch scope and is not human-only.
        specs["runtime.acknowledge_failure"] = IntentSpec("control:switch", False, self._v_acknowledge, self._x_acknowledge, self._f_runtime_failures)
        specs["task.cancel"] = IntentSpec("task:cancel", False, self._v_cancel, self._x_cancel, self._f_task)
        # P9-01 B: an administrator declares a local agent run ended when its supervisor died on this boot without recording proof.  A person's, an admin change (a live admin session on a device;
        # the workstation needs none), bound to the run's state and to what the controller found about its program.  Scope "read" like every admin change: the admin step-up, not a scope, is the gate.
        specs["runtime.declare_ended"] = IntentSpec("read", True, self._v_declare_ended, self._x_declare_ended, self._f_declare_ended, admin=True)
        # FC-22.3 (D-064): the dispatch hold.  Hold has the access and scope of cancel and is not human only (a person may hand it to automation that holds task:cancel); releasing is a
        # person's (a hold a person set is lifted only by a person) and is bound to the state shown.  "Stop the set" has the scope and level of cancel on EVERY member, is a person's, and
        # is bound to the list of steps the preview showed.  None of them starts, approves or merges anything.
        specs["task.hold"] = IntentSpec("task:cancel", False, self._v_hold, self._x_hold, self._f_task)
        specs["task.release_hold"] = IntentSpec("task:cancel", True, self._v_release_hold, self._x_release_hold, self._f_task)
        # ECO-D-242 (R23-HIGH-RISK-HOLD item 3): the one way to lift the hold a plan template's confirmation of a HIGH or CRITICAL plan puts on its tasks.  Human only, an administrator's (a live admin
        # session, or the workstation), a reason required, bound to the tasks held when it was looked at; a session also spends a step-up proof bound to that digest.
        specs["plan.release_high_risk"] = IntentSpec("task:cancel", True, self._v_release_high_risk, self._x_release_high_risk, self._f_release_high_risk, admin=True)
        # FC-37.13d2b1 (D-143): the first file write in SHADOW mode.  Writing the approved result into the person's own folder, and putting that write back, are a person's decision at the review level, bound to the
        # approval, the newest write and the newest event shown; the restore also names the write.  Neither runs a model or touches Git outside the managed repository.
        specs["folder.write"] = IntentSpec("task:review", True, self._v_folder_write, self._x_folder_write, self._f_folder_write)
        specs["folder.restore"] = IntentSpec("task:review", True, self._v_folder_restore, self._x_folder_restore, self._f_folder_write)
        specs["changeset.stop"] = IntentSpec("task:cancel", True, self._v_changeset_stop, self._x_changeset_stop, self._f_changeset_stop)
        # FC-27.2 (D-077): a security-assessment step that ended without a result holds the task out of integration when the policy profile's gate is on.  A person starts it again (a new idempotency key,
        # recorded) or sets it aside with a reason of 10 to 300 characters (the approve level on the task's project).  Both are a person's, bound to the newest event of the step shown, and neither is open to automation.
        specs["assessments.retry"] = IntentSpec("task:review", True, self._v_assessment_retry, self._x_assessment_retry, self._f_assessment_step)
        specs["assessments.waive"] = IntentSpec("task:review", True, self._v_assessment_waive, self._x_assessment_waive, self._f_assessment_step)
        # FC-37.15e (D-165): a person stops a remote assessment run that is under way: the one outward act here.  The request to the service is made in ``prepare`` (after authorization, outside the execution lock, as the
        # probe is), bound to the run's id and not to the newest event; ``execute`` sends nothing and says what the service answered.  The step itself is ended by the controller's next poll, never by this.
        specs["assessments.stop"] = IntentSpec("task:review", True, self._v_assessment_stop, self._x_assessment_stop, self._f_assessment_stop, prepare=self._p_assessment_stop)
        # Stage 17b.3b (D-041): one decision for the set of changes across a group's repositories.  Review scope like a single step's decision; both are a person's (the directions of a
        # rejection become advice for workers, exactly as for task.retry_with_directions), and both are bound to the digest of the exact set that was reviewed.
        specs["changeset.approve"] = IntentSpec("task:review", True, self._v_changeset_approve, self._x_changeset_approve, self._f_changeset)
        specs["changeset.reject"] = IntentSpec("task:review", True, self._v_changeset_reject, self._x_changeset_reject, self._f_changeset)
        # Stage 16g (D-031): a person's directions for stopped work.  Review scope like retry; human only, because the text becomes advice for a worker
        # or the planner; bound to the stopped state shown (cause, attempt and the newest event about the task).
        specs["task.retry_with_directions"] = IntentSpec("task:review", True, self._v_directions, self._x_retry_directions, self._f_stopped)
        specs["machine.abandon"] = IntentSpec("machine:abandon", False, self._v_reason_only, self._x_abandon, self._f_machine)
        # Stage 18a (D-044): an administrator or an operator decides on a machine that enrolled and is quarantined.  Human only; bound to the machine's state when it was looked at.
        specs["machine.approve"] = IntentSpec("machine:approve", True, self._v_machine_approve, self._x_machine_approve, self._f_machine_identity)
        specs["machine.refuse"] = IntentSpec("machine:approve", True, self._v_machine_refuse, self._x_machine_refuse, self._f_machine_identity)
        # FC-40.1c3 (point 9): a signed-in person loads the documents folder.  Human only and the docs:write scope (so a reader, a read-only device, an automation principal and a token issued before the scope
        # existed are refused before any file is read).  Whether the person is an administrator decides only the shipped and other people's documents, inside the sync.
        specs["docs.sync"] = IntentSpec("docs:write", True, self._v_docs_sync, self._x_docs_sync, self._f_docs_sync)
        # FC-40.1d1: a signed-in person uploads one Markdown document (POST /api/v1/docs).  The same scope and the same human-only rule; the text travels beside the intent, so the intent's parameters, result and audit rows
        # hold the path, the digest and the size only.
        specs["docs.add"] = IntentSpec("docs:write", True, self._v_docs_add, self._x_docs_add, self._f_docs_add)
        # FC-40.1d2: a signed-in person removes one document (its author, or an administrator).  Same scope, same human-only rule; the target is the document's name.
        specs["docs.remove"] = IntentSpec("docs:write", True, self._v_docs_remove, self._x_docs_remove, self._f_docs_remove)
        # Stage 18c (D-046): an administrator or an operator asks for a declared model service on a remote machine to be restarted.  Human only, previewed and confirmed, bound to where that service's
        # restart stood when it was looked at.  Nothing restarts without this.
        specs["machine.service.restart"] = IntentSpec("machine:restart-service", True, self._v_service_restart, self._x_service_restart, self._f_service_restart)
        specs["adapter.enable"] = IntentSpec("adapter:lifecycle", True, self._v_enable, self._x_enable, self._f_adapter)
        specs["adapter.disable"] = IntentSpec("adapter:lifecycle", False, self._v_reason_only, self._x_disable, self._f_adapter)
        specs["adapter.restart"] = IntentSpec("adapter:lifecycle", True, self._v_restart, self._x_restart, self._f_adapter)
        # PX-1i: a person finishes a changed SUCCESS ACP result the controller does not finalize by itself (HIGH/CRITICAL, every objective-submit plan) from the app: the same controller-owned
        # commit as `task finalize-candidate`, bound to the result and file list shown, a fresh step-up for HIGH/CRITICAL from a session.  Finalizing is not acceptance.
        specs["task.finalize_candidate"] = IntentSpec("task:review", True, self._v_finalize_candidate, self._x_finalize_candidate, self._f_finalize_candidate)
        specs["publication.approve_local"] = IntentSpec("publication:approve", True, self._v_approve_local, self._x_approve_local, self._f_approve_local)
        specs["publication.attest"] = IntentSpec("publication:approve", True, self._v_attest, self._x_attest, self._f_publication)
        specs["publication.verify"] = IntentSpec("publication:approve", False, self._v_verify, self._x_verify, self._f_publication)
        # D-022: plain-English work is planned, shown, and only then started by the same person.  Automation cannot do any of it.
        specs["work.submit"] = IntentSpec("work:submit", True, self._v_work_submit, self._x_work_submit, self._f_work_submit)
        specs["work.confirm"] = IntentSpec("work:submit", True, self._v_work_confirm, self._x_work_confirm, self._f_work_plan)
        specs["work.discard"] = IntentSpec("work:submit", True, self._v_work_discard, self._x_work_discard, self._f_work_plan)
        # M12 (HO-RUN-03): `forgecommand run` and `objective submit` at the workstation while the controller runs.  The command line cannot take the controller lock then, so it sends
        # the same call to the running controller through its control socket.  Workstation only (the folder named is read on the controller's own disk); the planner runs in the
        # prepare step, outside the execution lock that scheduling shares, and only the commit runs under it.
        specs["objective.run"] = IntentSpec("work:submit", True, self._v_objective_run, self._x_objective_run, self._f_objective, prepare=self._p_objective_run)
        specs["objective.submit"] = IntentSpec("work:submit", True, self._v_objective_submit, self._x_objective_submit, self._f_objective)
        # D-023: a request can be switched between question and work, or cancelled, until its plan is confirmed.  Same scope, human only.
        specs["request.switch_kind"] = IntentSpec("work:submit", True, self._v_request_switch, self._x_request_switch, self._f_request)
        specs["request.cancel"] = IntentSpec("work:submit", True, self._v_request_cancel, self._x_request_cancel, self._f_request)
        # Stage 17c (D-036): "Add direction" on work that is not finished.  Same scope and level as the other request actions, human only (the text becomes advice for the planner,
        # the workers and the reviewer), bound to the state the person saw.  It records a note and may stop the running step; it approves nothing and starts no plan.
        specs["request.direction"] = IntentSpec("work:submit", True, self._v_request_direction, self._x_request_direction, self._f_request_direction)
        specs["request.answer_agent"] = IntentSpec("work:submit", True, self._v_request_agent, self._x_request_agent, self._f_request_agent)
        # D-032: clear a finished request from "Your requests" (hidden, never deleted), clear all finished ones, or bring one back.  Same scope as the
        # other request actions (work:submit is what the dashboard-actions preset grants for requests; task:cancel is for tasks and automation holds it),
        # human only, bound to the exact state shown.  Any human principal with the scope may act on any request until accounts exist (Stage 17a).
        specs["request.clear"] = IntentSpec("work:submit", True, self._v_request_only, self._x_request_clear, self._f_request_clear)
        specs["request.clear_finished"] = IntentSpec("work:submit", True, self._v_clear_finished, self._x_request_clear_finished, self._f_request_clear_finished)
        specs["request.restore"] = IntentSpec("work:submit", True, self._v_request_only, self._x_request_restore, self._f_request_restore)
        # F-065: "Allow cloud access and plan again" for a request that could not be planned because its project has no cloud access.
        specs["request.plan_again"] = IntentSpec("work:submit", True, self._v_request_only, self._x_request_plan_again, self._f_request_plan_again)
        specs["request.allow_cloud"] = IntentSpec("work:submit", True, self._v_request_allow_cloud, self._x_request_allow_cloud, self._f_request_allow_cloud)
        # FC-29 (A-5): a person stops cloud use for one request.  Same scope and level as allowing it; bound to the request's newest cloud receipt.
        specs["request.revoke_cloud"] = IntentSpec("work:submit", True, self._v_request_only, self._x_request_revoke_cloud, self._f_request_revoke_cloud)
        # D-033: the owner of a project, or an administrator, shares it with an account at a level, or takes the access away.  Human only, with a precondition.
        # FC-M2P2-PX1h-2b-ii (ECO-D-075, H1): any active operator or admin account, on a signed-in session, adds an existing Git checkout inside an approved location.  Human only; no step-up; the
        # principal and the account are judged by project_add.principal_refusal (here and again when it is carried out), the plan is bound to the digest the person saw.
        specs["project.add"] = IntentSpec("work:submit", True, self.project_add.validate, self.project_add.execute, self.project_add.facts)
        specs["share.grant"] = IntentSpec("work:submit", True, self._v_share_grant, self._x_share_grant, self._f_share)
        specs["share.revoke"] = IntentSpec("work:submit", True, self._v_share_revoke, self._x_share_revoke, self._f_share)
        # D-029: requalify the active Fleet from the dashboard, activate the results a person saw, or stop/decline.  Human only, with a precondition.
        # Stage 17b.1 (D-028, D-038): an operator chooses which connections each job uses and qualifies an agent command-line tool for a job.  Human only; bound to the settings
        # version shown; never a program path.
        specs["jobs.assign"] = IntentSpec("jobs:assign", True, self.job_intents.validate_assign, self.job_intents.execute_assign, self.job_intents.facts_assign)
        specs["jobs.qualify"] = IntentSpec("jobs:assign", True, self.job_intents.validate_qualify, self.job_intents.execute_qualify, self.job_intents.facts_qualify)
        # FC-20.2 and FC-20.3 (D-051, D-052): the skill and tool-server registry and its assignments.  Not admin changes: a person may manage an item limited to a project they can edit, and an
        # administrator (with a session unless at the workstation) the rest (see _registry_refusal).  Human only, bound to the state the preview showed.
        # FC-20.5b: ``mcp.probe`` asks the connection's server which tools it lists.  Its network work is the one slow thing here, so it is done in ``prepare`` (after authorization, before the
        # execution lock), as the identity-provider test is; every other registry intent has none.
        for name in sorted(REGISTRY_INTENTS):
            specs[name] = IntentSpec(REGISTRY_SCOPE, True, self._registry_validate(name), self._registry_execute(name), self._registry_facts(name),
                                     prepare=self._registry_prepare(name) if name in ("mcp.probe", "assessments.probe") else None)
        # FC-21.1 (D-059): a person with the approve level confirms a pre-approved plan template for an automation principal, once, bound to the digest of what was shown; revoking one needs the same right
        # (or an administrator, or the workstation) and is not a decision that needs a digest.  Automation can do neither, even holding work:submit.  Nothing here starts work.
        specs["plan_template.set"] = IntentSpec("work:submit", True, self._v_plan_template_set, self._x_plan_template_set, self._f_plan_template_set)
        specs["plan_template.revoke"] = IntentSpec("work:submit", False, self._v_plan_template_revoke, self._x_plan_template_revoke, self._f_plan_template_revoke)
        # FC-21.2 (D-060): an automation principal starts bounded work inside a plan template a person confirmed (job.submit), and stops its own job (job.cancel).  Neither is human only: they are the
        # automation path, judged by the template at the moment they act.  Everything a person decides (confirming a plan outside the template, approving changed work) stays a person's.
        specs["job.submit"] = IntentSpec("job:submit", False, self._v_job_submit, self._x_job_submit, self._f_job)
        specs["job.cancel"] = IntentSpec("job:submit", False, self._v_job_cancel, self._x_job_cancel, self._f_job)
        # FC-22.2 (D-063): where a person put the nodes of a page.  Scope read and not human only: it changes only the person's own presentation (never work, settings or permission), so any signed-in
        # principal that is not blocked may save or reset its own layout, and no one else's (the owner is worked out from who is signed in, never named).  Audited like every intent.
        specs["ui.layout.save"] = IntentSpec("read", False, self._v_layout_save, self._x_layout_save, self._f_layout)
        specs["ui.layout.reset"] = IntentSpec("read", False, self._v_layout_reset, self._x_layout_reset, self._f_layout)
        # FC-30 (D-085): work projects.  A person's decisions about who may see and act in a conversation workspace and which repositories are recorded as linked to it.  Scope work:submit, human only,
        # bound to the state shown; the role in the project is judged by _authorize, and linking also needs the actor's own right to ask on that repository.  None of them starts work.
        for name, validate, execute, facts in (
                ("work_project.rename", self._v_wp_rename, self._x_wp_rename, self._f_wp_project), ("work_project.member_set", self._v_wp_member_set, self._x_wp_member_set, self._f_wp_project),
                ("work_project.member_remove", self._v_wp_member_remove, self._x_wp_member_remove, self._f_wp_project),
                ("work_project.repository_link", self._v_wp_repository, self._x_wp_repository_link, self._f_wp_project),
                ("work_project.repository_unlink", self._v_wp_repository, self._x_wp_repository_unlink, self._f_wp_project)):
            specs[name] = IntentSpec("work:submit", True, validate, execute, facts)
        # FC-31.2 (D-090): pause and resume a whole work project (a collaborator), end it and continue it (the owner).  Human only, bound to the project's state and newest pause event.  Pause is a ledger
        # (project_holds), independent of a person's hold on one task; End cancels the unfinished work through the existing cancel path, one result for each item, and withdraws the queued instructions.
        specs["work_project.pause"] = IntentSpec("work:submit", True, self._v_wp_pause, self._x_wp_pause, self._f_wp_project)
        specs["work_project.resume"] = IntentSpec("work:submit", True, self._v_wp_pause, self._x_wp_resume, self._f_wp_project)
        specs["work_project.end"] = IntentSpec("work:submit", True, self._v_wp_end, self._x_wp_end, self._f_wp_project)
        specs["work_project.continue"] = IntentSpec("work:submit", True, self._v_wp_continue, self._x_wp_continue, self._f_wp_project)
        # FC-32.1a (D-092): archive and unarchive, delete and recover a work project (the owner).  Human only, bound to the project's state.  Archive and delete need a project with no live work; delete needs the
        # project's current name typed; recover works until the purge date.  Nothing here purges: only `gc apply` does, for an administrator, after the date.
        specs["work_project.archive"] = IntentSpec("work:submit", True, self._v_wp_continue, self._x_wp_archive, self._f_wp_project)
        specs["work_project.unarchive"] = IntentSpec("work:submit", True, self._v_wp_continue, self._x_wp_unarchive, self._f_wp_project)
        specs["work_project.delete"] = IntentSpec("work:submit", True, self._v_wp_delete, self._x_wp_delete, self._f_wp_project)
        specs["work_project.recover"] = IntentSpec("work:submit", True, self._v_wp_continue, self._x_wp_recover, self._f_wp_project)
        # FC-32.2: read-only directory grants.  A member with edit level asks (the path is checked first and nothing is created for an invalid one); the owner (or an administrator, or the workstation) revokes.  Allowing is the
        # owner's answer to the directory_access decision (decision.answer).  Human only, bound to the project's state and its grants.
        specs["work_project.directory_request"] = IntentSpec("work:submit", True, self._v_wp_directory_request, self._x_wp_directory_request, self._f_wp_directory)
        specs["work_project.directory_revoke"] = IntentSpec("work:submit", True, self._v_wp_directory_revoke, self._x_wp_directory_revoke, self._f_wp_directory)
        specs["work_project.directory_copy_write_off"] = IntentSpec("work:submit", True, self._v_wp_copy_write_off, self._x_wp_copy_write_off, self._f_wp_directory)
        # FC-30 slice B: queue an instruction for later (collaborator), take it back (its author or the owner), answer a decision (the same actions as the existing intents, judged again), set a preference.
        specs["project.instruction.queue"] = IntentSpec("work:submit", True, self._v_instruction_queue, self._x_instruction_queue, self._f_wp_project)
        specs["project.instruction.withdraw"] = IntentSpec("work:submit", True, self._v_instruction_withdraw, self._x_instruction_withdraw, self._f_instruction)
        specs["decision.answer"] = IntentSpec("work:submit", True, self._v_decision_answer, self._x_decision_answer, self._f_decision)
        specs["preference.set"] = IntentSpec("read", False, self._v_preference_set, self._x_preference_set, self._f_preference)
        specs["fleet.requalify"] = IntentSpec("fleet:requalify", True, self._v_requalify, self._x_requalify, self._f_requalify)
        specs["fleet.change_time_limits"] = IntentSpec("fleet:requalify", True, self._v_time_limits, self._x_time_limits, self._f_time_limits)   # FC-QT-ADMIN A2.3: raise only
        specs["fleet.activate_requalified"] = IntentSpec("fleet:requalify", True, self._v_requalify_activate, self._x_requalify_activate, self._f_requalify_job)
        specs["fleet.retry_activation"] = IntentSpec("fleet:requalify", True, self._v_retry_activation, self._x_retry_activation, self._f_retry_activation)      # P10-06
        specs["fleet.requalify_cancel"] = IntentSpec("fleet:requalify", True, self._v_requalify_job, self._x_requalify_cancel, self._f_requalify_job)
        specs["fleet.release_hold"] = IntentSpec("fleet:requalify", True, self._v_endpoint_release, self._x_endpoint_release, self._f_endpoint_release)      # FC-43c1: lift the hold on a model server (FC-43e1: also a dashboard action)
        specs["fleet.prepare_change"] = IntentSpec("fleet:requalify", True, self._v_endpoint_release, self._x_endpoint_prepare, self._f_endpoint_prepare)      # FC-43e1: hold a model server before changing its model
        # D-028 (Stage 17a.2): the admin page.  Starting a session is a confirmed action of an administrator's full device; every other admin change needs the live
        # session (the workstation needs none; the emergency admin has its own).  All are human only and bound to the state their preview described.
        # Stage 17a.3 (D-027): which repositories may use cloud connections.  An administrator, the workstation, or an operator holding the approve level on each
        # repository named; human only, bound to the state the preview showed.  (Cloud connections and the lock are admin changes below.)
        specs["cloud.grant"] = IntentSpec("work:submit", True, self._v_cloud_access, self._x_cloud_grant, self._f_cloud_access)
        specs["cloud.revoke"] = IntentSpec("work:submit", True, self._v_cloud_access, self._x_cloud_revoke, self._f_cloud_access)
        # Stage 17a.4 (D-035): a person's own account.  The password, the authenticator and the person's sessions.  Human only, bound to the state shown; a password or code in
        # the params is never recorded (see SECRET_PARAMS).  Any signed-in person of an active account may use them, with any scope the sign-in holds.
        specs["account.password.change"] = IntentSpec("read", True, self._v_password_change, self._x_password_change, self._f_self_account)
        specs["account.authenticator.begin"] = IntentSpec("read", True, self._v_auth_password, self._x_auth_begin, self._f_self_account)
        specs["account.authenticator.confirm"] = IntentSpec("read", True, self._v_auth_confirm, self._x_auth_confirm, self._f_self_account)
        specs["account.authenticator.disable"] = IntentSpec("read", True, self._v_auth_password, self._x_auth_disable, self._f_self_account)
        specs["account.session.end"] = IntentSpec("read", True, self._v_session_end, self._x_session_end_own, self._f_self_sessions)
        specs["account.sessions.end_others"] = IntentSpec("read", True, self._v_sessions_others, self._x_sessions_others, self._f_self_sessions)
        specs["admin.session.start"] = IntentSpec("read", True, self._v_session, self._x_session_start, self._f_session)
        # FC-PX-9 W1 (D1, D3): an administrator drafts an environment from registered repository ids and edits the draft.  Both are admin changes (a live admin session; the emergency administrator and the
        # workstation are refused), change no environment state, and return the preview to the caller once (``once``); the record holds its id, digest and member count only.
        specs["environment.draft"] = IntentSpec("read", True, self._v_env_draft, self._x_env_draft, self._f_env_draft, admin=True)
        specs["environment.edit"] = IntentSpec("read", True, self._v_env_edit, self._x_env_edit, self._f_env_edit, admin=True)
        specs[settings_import_intent.INTENT] = IntentSpec("read", True, lambda t, p: settings_import_intent.validate(self, t, p), lambda pr, t, p: settings_import_intent.execute(self, pr, t, p),
                                                          lambda t, p: settings_import_intent.facts(self, t, p), admin=True)      # FC-UPLOAD-INTENT W2: an uploaded settings export, previewed and confirmed with a step-up proof
        specs["environment.confirm"] = IntentSpec("read", True, self._v_env_confirm, self._x_env_confirm, self._f_env_confirm, admin=True)
        specs["environment.execute"] = IntentSpec("read", True, self._v_env_execute, self._x_env_execute, self._f_env_execute, admin=True)
        specs["environment.advance"] = IntentSpec("read", True, self._v_env_advance, self._x_env_advance, self._f_env_advance, admin=True)
        specs["environment.withdraw"] = IntentSpec("read", True, self._v_env_advance, self._x_env_withdraw, self._f_env_advance, admin=True)      # ECO-D-236: the same execution id and reason as the request it takes back
        specs["admin.session.end"] = IntentSpec("read", True, self._v_session, self._x_session_end, self._f_session, admin=True)
        for name, change in self.admin.intents.items():
            specs[name] = IntentSpec("read", True, self._admin_validate(change), self._x_set_check if name == SET_CHECK_INTENT else self._x_set_gate if name == SET_GATE_INTENT else self._x_set_profile if name == SET_PROFILE_INTENT else self._admin_execute(change), self._admin_facts(change), admin=True, prepare=change.prepare)
        return specs

    def _limits_read_only(self) -> dict[str, Any]:
        """The limits the Admin page shows but does not change (Stage 17b.3a): the worker limit and the model server's slots, and each machine's concurrency."""
        found: dict[str, Any] = {}
        try:
            settings = self._controller().settings
            found.update({"worker_limit": int(settings.worker_limit), "inference_slots": int(settings.inference_slots)})
        except Exception:  # noqa: BLE001 - without a controller the page shows what it can
            pass
        try:
            from .machines import load_machine_snapshot
            machines: list[dict[str, Any]] = []
            with contextlib.closing(self.db.connect()) as connection:
                for row in connection.execute("SELECT DISTINCT machine_id FROM machine_manifest_imports ORDER BY machine_id LIMIT 50"):
                    snapshot = load_machine_snapshot(connection, str(row[0]))
                    if snapshot is not None:
                        machines.append({"machine_id": str(row[0]), "configured_concurrency": int(snapshot.machine.configured_concurrency)})
            found["machines"] = machines
        except Exception:  # noqa: BLE001
            pass
        return found

    def _protected_profiles(self) -> set[str]:
        try:
            return {str(self._controller().settings.workspace_policy_profile)}
        except Exception:  # noqa: BLE001
            return set()

    # ---- the admin page: wiring of AdminService into the one pipeline
    def _listener_origins(self) -> list[str]:
        """The dashboard addresses the running listener was started for (``--api-allow-origin``); empty when none is recorded."""
        source = self.origin_source
        if source is not None:
            return [str(item) for item in source()]      # the running listener's holder (one snapshot per request); the record below is only its diagnostic projection
        try:
            return [str(item) for item in api_listener_status(Path(self.db.path).parent).get("allowed_origins") or []]
        except Exception:  # noqa: BLE001 - an unreadable record means no address is allowed
            return []

    def _listener_start_line(self) -> list[str]:
        """The dashboard addresses on the running listener's start line (``--api-allow-origin``), which a settings change never removes; empty when none is known."""
        flags = self.origin_flags
        if flags is not None:
            return [str(item) for item in flags()]
        try:
            return [str(item) for item in api_listener_status(Path(self.db.path).parent).get("start_line_origins") or []]
        except Exception:  # noqa: BLE001 - an unreadable record means none is known
            return []

    def _project_ids(self) -> list[str]:
        return [str(row[0]) for row in self.db.query("SELECT repository_id FROM repositories ORDER BY repository_id")]

    def _registry_validate(self, name: str) -> Callable[[str, dict[str, Any]], None]:
        def validate(target: str, params: dict[str, Any]) -> None:
            try:
                self.registry_intents.validate(name, target, params)
            except admin_module.AdminInvalid as exc:
                raise IntentInvalid(str(exc)) from None
        return validate

    def _registry_prepare(self, name: str) -> Callable[[Principal, str, dict[str, Any]], None]:
        return lambda principal, target, params: self.registry_intents.prepare(name, principal, target, params)

    def _registry_facts(self, name: str) -> Callable[[str, dict[str, Any]], dict[str, Any]]:
        return lambda target, params: self.registry_intents.facts(name, target, params)

    def _registry_execute(self, name: str) -> Callable[[Principal, str, dict[str, Any]], dict[str, Any]]:
        def execute(principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
            message = self._registry_refusal(principal, name, target, params)      # (judged again under the execution lock, from the stored entry as it is now)
            if message is not None:
                raise admin_module.AdminError(message)
            facts = self._registry_actor(principal)
            if name == "skills.approve_command":
                facts.update(self._consume_step_up(principal, step_up_module.SKILLS, target, params, facts))      # (a network approval spends its proof first; nothing is approved without one)
            elif name == "skills.revoke_command":
                facts["reauthenticated_by"] = "local" if principal.auth_method in LOCAL_AUTH_METHODS else "none (revoking only takes away)"
            self.registry_intents.note_actor(facts)
            try:
                return self.registry_intents.execute(name, principal, target, params)
            finally:
                self.registry_intents.note_actor(None)
        return execute

    def _page_proof_unavailable(self, principal: Principal, account: Mapping[str, Any] | None) -> bool:
        """Whether this principal can never confirm a sensitive policy change on the Admin page with a step-up proof: the emergency administrator, an automation token, a device with no admin session,
        no account, or an account with neither a password nor an authenticator.  (The workstation and a DISABLED account are judged before this.)"""
        return (principal.auth_method == "emergency" or not principal.is_human or not principal.token_id or account is None
                or step_up_module.method_of(*step_up_module.factors_of(self.db, str(account["account_id"]))) is None or self.admin_sessions.get(principal.token_id) is None)

    def set_check_gate(self, principal: Principal, target: str | None, params: Any) -> str | None:
        """P8-04 b1b (Sol S2, S3): who may even ask to change the check catalog from the Admin page, judged in full, in one place, at preview, at confirm (before the lock and again inside it) and
        by the step-up.  The emergency administrator, an automation token, a device that has no admin session (or no account, or an account with neither a password nor an authenticator) get the
        workstation command, whatever else is wrong with the request; a DISABLED account keeps the generic disabled-account refusal; everyone else needs a live administrator session now.
        Returns the plain refusal or ``None``."""
        if principal.auth_method in LOCAL_AUTH_METHODS:
            return None
        account = acc.account_of_principal(self.db, principal.principal_id) if principal.is_human and principal.auth_method != "emergency" else None
        if account is not None and account.get("state") != "active":
            return self.admin_refusal(principal, need_session=True) or "This account is disabled, so nothing can be changed from this device. Nothing was changed."
        if self._page_proof_unavailable(principal, account):
            return self.admin.policies_words(target, params, principal)
        return self.admin_refusal(principal, need_session=True)

    def gate_change_gate(self, principal: Principal, intent_type: str, target: str | None, params: Any, *, need_session: bool = True) -> str | None:
        """R-b1b-R2 (Sol S1): the same one-place refusal for the two assessment-gate changes (``admin.policy.set_gate``, ``admin.repos.set_profile``), at preview, at confirm (before the lock and
        inside it).  A principal that can never confirm with a step-up proof (``_page_proof_unavailable``) gets the workstation command, with no plan details, when the change WEAKENS a gate (the
        plan's own judgement, ``PolicyAdmin.weakens_gate``); a tightening or a gate-neutral change is judged as any admin change.  Returns the plain refusal or ``None``."""
        if principal.auth_method in LOCAL_AUTH_METHODS or not isinstance(target, str):
            return self.admin_refusal(principal, need_session=need_session)
        account = acc.account_of_principal(self.db, principal.principal_id) if principal.is_human and principal.auth_method != "emergency" else None
        if (account is None or account.get("state") == "active") and self._page_proof_unavailable(principal, account) and self.admin.weakens_gate(intent_type, target, params, principal):
            return self.admin.gate_words(intent_type, principal)
        return self.admin_refusal(principal, need_session=need_session)

    def admin_intent_gate(self, principal: Principal, intent_type: str, target: str | None, params: Any, *, need_session: bool = True) -> str | None:
        """Who may ask for this admin change at all: the one-place refusal of the check catalog, the one of the gate changes, or the ordinary administrator check."""
        if intent_type == SET_CHECK_INTENT:
            return self.set_check_gate(principal, target, params)
        if intent_type in {SET_GATE_INTENT, SET_PROFILE_INTENT}:
            return self.gate_change_gate(principal, intent_type, target, params, need_session=need_session)
        return self.admin_refusal(principal, need_session=need_session)

    def _x_set_check(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """P8-04 b1b: ``admin.policy.set_check``.  Under the execution lock: judge who is asking again in full (Sol S2: the admin session and role as they are NOW, not as they were before the wait), the
        plan, the version and the program on disk now, which may have broken the rules since the preview.  The single-use step-up proof is spent by ``PolicyAdmin.apply`` itself, inside its transaction
        and only after its own final inspection (Sol S1, S4): it works out the target (this session, this account, this check id and this program, or ``remove``), so a proof is never spent when that
        inspection refuses and one earned for another check or program does not confirm this one.  The proof is not a request value ``apply`` can be handed.  A proof spent on a change that then
        fails is not refunded."""
        message = self.set_check_gate(principal, target, params) or self.admin.extra_refusal(SET_CHECK_INTENT, params, principal, target)
        if message is not None:
            raise admin_module.AdminError(message)
        local = principal.auth_method in LOCAL_AUTH_METHODS
        body = {key: value for key, value in params.items() if key != "step_up"}
        try:
            plan = self.admin.policies.plan("set_check", target, body, via=via_of(principal), catalog_proof=not local)      # (an unusable program, a stale based_on or a rule it breaks stops here, before a proof is spent)
        except (PolicyChangeError, PolicyStoreError) as exc:
            raise admin_module.AdminError(str(exc)) from None
        if plan.blocked is not None:
            raise admin_module.AdminError(plan.blocked if "Nothing was changed" in plan.blocked else plan.blocked + " Nothing was changed.")
        if local:
            return self.admin.apply_set_check(principal, target, body, None)
        account = self.viewer(principal).account
        if account is None:
            raise admin_module.AdminError(step_up_module.POLICY_NO_FACTOR)
        account_id = str(account["account_id"])
        spend = step_up_module.Spend(principal.token_id, account_id, params.get("step_up"))      # (the proof goes in raw; ``PolicyAdmin`` spends it itself)

        try:
            return self.admin.apply_set_check(principal, target, body, spend)
        except step_up_module.StepUpRefused as exc:
            self._audit_step_up(principal, "STEP_UP_REFUSED", "a step-up proof was refused when an approval was sent",
                                self._refused_proof_details({"purpose": step_up_module.POLICY_SET_CHECK, "target": spend.asked, "account_id": account_id}, exc), "DENIED")
            raise admin_module.AdminError(str(exc)) from None
        finally:
            if spend.spent is not None:
                self._audit_step_up(principal, "STEP_UP_USED", "a confirmation was used for this check catalog change attempt (the intent's outcome says whether it was made)",
                                    {"purpose": step_up_module.POLICY_SET_CHECK, "target": spend.spent.target, "account_id": account_id, "reauthenticated_by": spend.spent.method, "step_up_id": spend.spent.step_up_id}, "SUCCEEDED")

    @staticmethod
    def _refused_proof_details(details: dict[str, Any], exc: step_up_module.StepUpRefused) -> dict[str, Any]:
        """R-b1b-R2 (Sol S2): a live proof presented for another session, account, purpose or target is spent, and the refusal carries the real proof's id and method (from the controller's own
        record, never from the request), so the audit names the proof that was consumed."""
        if exc.step_up_id is not None:
            details["step_up_id"] = exc.step_up_id
        if exc.method is not None:
            details["reauthenticated_by"] = exc.method
        return details

    def _x_set_gate(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._x_gated("set_gate", SET_GATE_INTENT, step_up_module.POLICY_SET_GATE, principal, target, params)

    def _x_set_profile(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._x_gated("set_profile", SET_PROFILE_INTENT, step_up_module.POLICY_SET_PROFILE, principal, target, params)

    def _x_gated(self, op: str, intent: str, purpose: str, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """PX-6a: ``admin.policy.set_gate`` and ``admin.repos.set_profile`` (a repository or a group; Sol S1).  Under the execution lock: judge who is asking again in full (the admin session and role
        as they are NOW), then hand ``PolicyAdmin.apply`` a way to spend the session's single-use step-up proof.  ``apply`` plans on the policies as they are now and, only when the plan WEAKENS an
        assessment gate (off, or blocking only a more severe level, for any repository affected) and only after its own final inspection, spends the proof for the plan's digest, checking its purpose,
        session, account and target (Sol S3: that holds for every caller of ``apply``).  A tightening or a gate-neutral change needs none and spends none.  A proof spent on a change that then fails
        is not refunded."""
        message = (None if principal.auth_method in LOCAL_AUTH_METHODS else self.gate_change_gate(principal, intent, target, params)) or self.admin.extra_refusal(intent, params, principal, target)
        if message is not None:
            raise admin_module.AdminError(message)
        body = {key: value for key, value in params.items() if key != "step_up"}
        if principal.auth_method in LOCAL_AUTH_METHODS:
            return self.admin.apply_gated(principal, op, target, body, None)
        account = self.viewer(principal).account
        if account is None:
            return self.admin.apply_gated(principal, op, target, body, None)      # (a change that weakens a gate is then refused by ``apply`` for want of a proof; any other is made)
        account_id = str(account["account_id"])
        spend = step_up_module.Spend(principal.token_id, account_id, params.get("step_up"))      # (the proof goes in raw; ``PolicyAdmin`` spends it itself)

        try:
            return self.admin.apply_gated(principal, op, target, body, spend)
        except step_up_module.StepUpRefused as exc:
            self._audit_step_up(principal, "STEP_UP_REFUSED", "a step-up proof was refused when an assessment gate change was sent",
                                self._refused_proof_details({"purpose": purpose, "target": spend.asked, "account_id": account_id}, exc), "DENIED")
            raise admin_module.AdminError(str(exc)) from None
        finally:
            if spend.spent is not None:
                self._audit_step_up(principal, "STEP_UP_USED", "a confirmation was used for this assessment gate change attempt (the intent's outcome says whether it was made)",
                                    {"purpose": purpose, "target": spend.spent.target, "account_id": account_id, "reauthenticated_by": spend.spent.method, "step_up_id": spend.spent.step_up_id}, "SUCCEEDED")

    def _registry_actor(self, principal: Principal) -> dict[str, Any]:
        """Who is making a registry change, for the audit row of the settings change (FC-25.2): their role (``operator``, ``admin`` or ``local`` for the workstation) and account.  Never a secret."""
        if principal.auth_method in LOCAL_AUTH_METHODS:
            return {"actor_role": "local", "account_id": None}
        viewer = self.viewer(principal)
        return {"actor_role": "admin" if viewer.admin else "operator", "account_id": None if viewer.account is None else viewer.account["account_id"]}

    def _consume_step_up(self, principal: Principal, purpose: str, target: str, params: Mapping[str, Any], actor: Mapping[str, Any], *, carry_spent_proof: bool = False) -> dict[str, Any]:
        """The proof that approves one script or one publication plan, spent now (FC-25.2, D-086; PX-1g).  The workstation's own command line needs none (the operating-system account is the proof).
        Over the network the proof must be unused, unexpired and earned by this session and account for this purpose and this target; otherwise nothing is approved.  With ``carry_spent_proof`` a proof
        that was found and spent but belongs to something else (PX-1f-1, S2) fails as ``ConfirmationUsed`` carrying that proof's ``step_up_id`` and ``reauthenticated_by``, as a failure after use does."""
        if principal.auth_method in LOCAL_AUTH_METHODS:
            return {"reauthenticated_by": step_up_module.LOCAL, "step_up_id": None}
        try:
            proof = self.step_ups.consume(params.get("step_up"), session=principal.token_id, account_id=str(actor.get("account_id")), purpose=purpose, target=target)
        except step_up_module.StepUpRefused as exc:
            self._audit_step_up(principal, "STEP_UP_REFUSED", "a step-up proof was refused when an approval was sent", {"purpose": purpose, "target": target, "account_id": actor.get("account_id")}, "DENIED")
            if carry_spent_proof and exc.step_up_id is not None:
                raise ConfirmationUsed(str(exc), {"reauthenticated_by": exc.method, "step_up_id": exc.step_up_id}) from None
            raise admin_module.AdminError(str(exc)) from None
        return {"reauthenticated_by": proof.method, "step_up_id": proof.step_up_id}

    def _registry_refusal(self, principal: Principal, intent_type: str, target: str, params: Mapping[str, Any]) -> str | None:
        """The plain reason this principal may not make this registry change, or ``None`` (FC-20.3, ECO-D-006; FC-25.2, D-086).  Judged from the STORED item and the request, before and after the change:

        * an item that is installation-wide (deployment), or a connection that names a stored key (before or after the change), is any operator's: an active account of role operator or admin, or the
          workstation itself; where the item (before or after) is also limited to a project, the edit level on that project is needed as well, as it is for a project's own item;
        * an item limited to one project, with no key, is managed by whoever holds the edit level on that project.  An administrator account whose own rights (owner, or a grant of edit or more)
          cover every project the change touches is judged the same way, with no admin session (ECO-D-215; adopting also needs its own approve level on the task's project).  Any other
          administrator account passes only through its admin session, as for cloud access;
        * assigning or unassigning needs the right on the item;
        * the emergency administrator, a device that belongs to no account, an automation token and a disabled account may do none of it, and before the first account exists the old rule holds
          unchanged; an item that is not stored (other than an addition) is judged as an administrator's item, so a refusal says nothing of what exists;
        * the security-assessment connections, the enable override and a tool server's program stay with administrators (and the workstation).
"""
        if intent_type not in REGISTRY_INTENTS:
            return request_authority.not_shared("request")
        if principal.auth_method == "emergency":
            return ("The emergency administrator can make admin changes only and cannot change the skill or tool-server registry. Make the change from an operator's or administrator's device, or at the workstation (forgecommand skill or mcp)."
                    if not intent_type.startswith("assessments.") else
                    "The emergency administrator can make admin changes only and cannot change the security-assessment connections. Make the change from an administrator's device, or at the workstation.")
        if not principal.is_human:
            return ("Only a person can change the skill and tool-server registry, and this is an automation token. Nothing was done." if not intent_type.startswith("assessments.") else
                    "Only a person can change or check the security-assessment connections, and this is an automation token. Nothing was done.")
        viewer = self.viewer(principal)
        if viewer.blocked:
            return request_authority.refusal(viewer, what="request", level="edit")
        level, projects = self.registry_intents.needed_for(intent_type, target, params)
        if level == "operator" and viewer.legacy:
            level = "admin"          # (before the first account exists the old rule holds exactly as it was)
        if level == "admin":
            message = self.admin_refusal(principal, need_session=True)
            if message is not None:
                if intent_type == "skills.add_starter":
                    return "Turning on a starter skill gives it to agent tasks, so only an administrator can do it. Ask an administrator. " + message
                if "read_only_tools" in params:
                    return "Marking a tool as read-only is an administrator's statement about what the tool does, so only an administrator can do it. " + message
                return ("This skill or tool-server connection is not one an operator can change, so only an administrator can change it. " if not intent_type.startswith("assessments.") else
                        "A security-assessment connection names a stored key, so only an administrator can change or check it. ") + message
        elif level == "operator":
            message = self._operator_refusal(principal, viewer)
            if message is not None:
                return message
            if projects and principal.auth_method not in LOCAL_AUTH_METHODS and not viewer.admin:
                message = self._project_edit_refusal(viewer, projects)
                if message is not None:
                    return message
        else:
            # ECO-D-215: an administrator whose OWN rights (owner, or a grant of edit or more) cover EVERY project the change touches is judged like any editor, with no admin session.  An empty
            # list never counts.  Adopting also needs the administrator's own approve level on the task's project, so the administrator's standing cannot stand in for it.
            own = viewer.admin and bool(projects) and all(viewer.own_level(project) >= request_authority.EDIT for project in projects)
            if own and intent_type in {"skills.adopt_variant", "skills.adopt_candidate"}:
                task_id = params.get("task_id")
                rows = self.db.query("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,)) if isinstance(task_id, str) else []
                own = bool(rows) and viewer.own_level(str(rows[0][0])) >= request_authority.APPROVE
            if own:
                if not self._holds_more_than_read(principal):
                    return ("This device is read-only (its token can only read), so it cannot change the registry. Use a full device of your account, or ask an administrator to give this device a full token.")
            elif viewer.admin:
                message = self.admin_refusal(principal, need_session=True)      # (otherwise an administrator acts through the admin session, as for a repository's cloud access)
                if message is not None:
                    return message
            else:
                message = self._project_edit_refusal(viewer, projects)
                if message is not None:
                    return message
        if intent_type in {"skills.adopt_variant", "skills.adopt_candidate"}:
            message = self._variant_adopter_refusal(viewer, params, "a variant" if intent_type == "skills.adopt_variant" else "a candidate skill")
            if message is not None:
                return message
        return self.registry_intents.command_refusal(intent_type, params, principal)

    def _operator_refusal(self, principal: Principal, viewer: Any) -> str | None:
        """FC-25.2 (D-086): the plain reason this principal is not an operator for the installation-wide registry, or ``None``: the workstation, or a person whose device or sign-in belongs to an active
        account (role operator or admin).  A device that belongs to no account, and anyone before the first account exists, get the words the admin page gives."""
        if principal.auth_method in LOCAL_AUTH_METHODS:
            return None
        if viewer.registry_operator:
            if self._holds_more_than_read(principal):
                return None
            return ("This device is read-only (its token can only read), so it cannot change the registry. Use a full device of your account, or ask an administrator to give this device a full token.")
        message = self.admin_refusal(principal, need_session=False)
        return ("Changing a skill or tool-server connection for the whole installation needs a signed-in operator account, and this is not one. "
                + (message or "Sign in with an operator or administrator account, or make the change at the workstation. Nothing was done."))

    def _project_edit_refusal(self, viewer: Any, projects: Iterable[str]) -> str | None:
        denied = [project for project in projects if not viewer.can(project, None, "edit")]
        if not denied:
            return None
        if viewer.account is not None and not any(viewer.can_read(project, None) for project in denied):
            return request_authority.not_shared("project")
        return ("Changing a skill or tool-server connection that is limited to a project needs the edit level on that project, or an administrator, and you do not have that on "
                f"{', '.join(denied[:3])}. Ask the project's owner or an administrator to share it with you at the edit level, or to make the change.")

    def _variant_adopter_refusal(self, viewer: Any, params: Mapping[str, Any], what: str = "a variant") -> str | None:
        """FC-24 (D-073), FC-25 (D-075): adopting a variant, or promoting a candidate skill, is a decision about work somebody approved, so besides the rights of the skill the person needs at least the approve
        level on the task's project (an administrator account and the workstation hold it everywhere).  A task that does not exist, or a project the person cannot read, is refused as "not shared with you, or
        it does not exist"."""
        if viewer.acts_all:
            return None
        task_id = params.get("task_id") if isinstance(params, Mapping) else None
        rows = self.db.query("SELECT repository_id FROM tasks WHERE task_id=?", (task_id,)) if isinstance(task_id, str) else []
        if not rows:
            return request_authority.not_shared("project")
        project = str(rows[0][0])
        if viewer.can(project, None, "approve"):
            return None
        if viewer.account is not None and not viewer.can_read(project, None):
            return request_authority.not_shared("project")
        return (f"{'Adopting a variant' if what == 'a variant' else 'Promoting a candidate skill'} needs the approve level on the project of the task that wrote it ({project[:80]}), because it is a decision about work somebody approved, "
                f"and you do not have that level. Nothing was changed. Ask the project's owner or an administrator to share the project with you at the approve level, or to {'adopt the variant' if what == 'a variant' else 'promote it'}.")

    # ---- FC-21.2 (D-060): jobs of an automation principal
    def _v_job_submit(self, target: str, params: dict[str, Any]) -> None:
        from .documents import MAX_PER_REQUEST
        from .work_plans import RISKS
        _job_contract_version(params)       # (FC-21.3: refused before anything else)
        if target != "new":
            raise IntentInvalid("The target of job.submit is 'new': it starts a new job.")
        _only(params, {"template_id", "objective", "risk", "correlation_id", "document_ids", "callback_url", JOB_CONTRACT_PARAMETER})
        if not isinstance(params.get("template_id"), str) or not PLAN_TEMPLATE_ID.fullmatch(params["template_id"]):
            raise IntentInvalid("params.template_id must be the id of a plan template, such as pt-0123456789abcdef.")
        objective = _clean_text(params, "objective", required=True, limit=JOB_MAX_OBJECTIVE)
        if looks_secret(str(objective)):
            raise IntentInvalid("params.objective looks like it holds a secret (a key, token or password), so the job was not accepted and the value is not repeated here. Describe the work without it.")
        if params.get("risk") not in RISKS:
            raise IntentInvalid(f"params.risk must be one of: {', '.join(RISKS)}.")
        correlation = params.get("correlation_id")
        if correlation is not None and (not isinstance(correlation, str) or not JOB_CORRELATION_ID.fullmatch(correlation)):
            raise IntentInvalid("params.correlation_id must be 1 to 128 characters: letters, digits, and . _ : -")
        ids = params.get("document_ids")
        if ids is not None and (not isinstance(ids, list) or len(ids) > MAX_PER_REQUEST or any(not isinstance(item, str) or not re.fullmatch(r"doc-[0-9a-f]{16}", item) for item in ids)
                                or len(set(ids)) != len(ids)):
            raise IntentInvalid(f"params.document_ids must be a list of at most {MAX_PER_REQUEST} different document ids (they look like doc-0123456789abcdef), all uploaded by the submitting principal.")
        if "callback_url" in params:      # (FC-28: the shape only; whether this principal may use callbacks, and this host, is judged when the job is submitted. No message repeats the address.)
            try:
                split_callback_url(params["callback_url"])
            except CallbackUrlInvalid as exc:
                raise IntentInvalid(str(exc)) from None

    def _v_job_cancel(self, target: str, params: dict[str, Any]) -> None:
        _job_contract_version(params)       # (FC-21.3: refused before anything else)
        if not JOB_ID.fullmatch(target):
            raise IntentInvalid("The target of job.cancel is a job id such as job-0123456789abcdef.")
        _only(params, {"reason", JOB_CONTRACT_PARAMETER})
        _clean_text(params, "reason", required=False, limit=JOB_MAX_REASON)

    def _f_job(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return {"target": target}

    @staticmethod
    def _job_principal(principal: Principal) -> None:
        """Jobs are the automation path.  A person asks for work with work.submit and confirms the plan; the emergency administrator makes admin changes only."""
        if principal.is_human or principal.auth_method == "emergency" or principal.kind != "automation":
            raise JobRefused("Jobs are submitted by an automation principal. A person asks for work with work.submit and confirms its plan. Nothing was started.")

    def _x_job_submit(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        self._job_principal(principal)
        return self.external_jobs.submit(principal.principal_id, params, intent_id=CURRENT_INTENT_ID.get())

    def _x_job_cancel(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        self._job_principal(principal)
        return self.external_jobs.cancel(principal.principal_id, target, params.get("reason"))

    # ---- FC-30 (D-085): work projects
    @staticmethod
    def _wp_target(target: str) -> None:
        if not WORK_PROJECT_ID.fullmatch(target):
            raise IntentInvalid("The target of this intent is a project id such as pj-0123456789abcdef.")

    def _v_wp_rename(self, target: str, params: dict[str, Any]) -> None:
        self._wp_target(target)
        _only(params, {"name", "actor"})
        _clean_text(params, "name", required=True, limit=200)
        try:
            from .projects import clean_name
            clean_name(params["name"])
        except WorkProjectError as exc:
            raise IntentInvalid(str(exc)) from None

    def _v_wp_member_set(self, target: str, params: dict[str, Any]) -> None:
        self._wp_target(target)
        _only(params, {"member_id", "role", "actor"})      # (member_id is an account name or id, or a principal id; the name is looked up exactly, FC-32.1a)
        _clean_text(params, "member_id", required=True, limit=200)
        if params.get("role") not in {"viewer", "collaborator"}:
            raise IntentInvalid("params.role must be viewer or collaborator (a project has one owner).")

    def _v_wp_member_remove(self, target: str, params: dict[str, Any]) -> None:
        self._wp_target(target)
        _only(params, {"member_id", "actor"})
        _clean_text(params, "member_id", required=True, limit=200)

    def _v_wp_repository(self, target: str, params: dict[str, Any]) -> None:
        self._wp_target(target)
        _only(params, {"repository_id", "actor"})
        _clean_text(params, "repository_id", required=True, limit=200)

    def _f_wp_project(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """What every work project intent is bound to: the project's state and name and how far its member and repository histories have gone (a precondition read names the target only, so the
        facts never depend on the parameters)."""
        return self.work_projects.facts(target)

    def _x_wp_rename(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.work_projects.rename(target, params["name"], principal.principal_id)

    def _x_wp_member_set(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.work_projects.set_member(target, params["member_id"], params["role"], principal.principal_id)

    def _x_wp_member_remove(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.work_projects.remove_member(target, params["member_id"], principal.principal_id)

    def _x_wp_repository_link(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        viewer = self.viewer(principal)
        if not viewer.may_ask(params["repository_id"]):      # judged again as it runs: a project role never adds access to a repository
            raise WorkProjectError(request_authority.ask_refusal(viewer, params["repository_id"]))
        return self.work_projects.link_repository(target, params["repository_id"], principal.principal_id)

    def _x_wp_repository_unlink(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.work_projects.unlink_repository(target, params["repository_id"], principal.principal_id)

    # ---- FC-31.2: pause, resume, end and continue a work project
    @staticmethod
    def _wp_reason(params: Mapping[str, Any], *, required: bool) -> str:
        try:
            return WorkProjects.clean_reason(params.get("reason"), required=required)
        except WorkProjectError as exc:
            raise IntentInvalid(str(exc)) from None

    def _v_wp_pause(self, target: str, params: dict[str, Any]) -> None:
        self._wp_target(target)
        _only(params, {"reason", "actor"})
        self._wp_reason(params, required=False)

    def _v_wp_end(self, target: str, params: dict[str, Any]) -> None:
        self._wp_target(target)
        _only(params, {"reason", "actor"})
        self._wp_reason(params, required=True)

    def _v_wp_continue(self, target: str, params: dict[str, Any]) -> None:
        self._wp_target(target)
        _only(params, {"actor"})

    def _x_wp_pause(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.work_projects.pause(target, params.get("reason"), principal.principal_id)

    def _x_wp_resume(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.work_projects.resume(target, params.get("reason"), principal.principal_id)

    def _x_wp_continue(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.work_projects.continue_project(target, principal.principal_id)

    # ---- FC-32.2: directory grants
    def _grant_roots(self) -> tuple[str, ...]:
        """The folders the host allows for sharing (controller.json); unreadable settings mean none, so nothing can be requested or granted."""
        try:
            return tuple(self._controller().settings.directory_grant_roots)
        except Exception:      # noqa: BLE001 - fail closed
            return ()

    def _writable_folders(self) -> tuple[Any, ...]:
        """The folders where a person may receive work (controller.json writable_folders, FC-37.13a).  Unlike the readable roots, an unreadable setting is not turned into 'none': it raises, so the capability read says so."""
        return tuple(self._controller().settings.writable_folders)

    def _v_wp_directory_request(self, target: str, params: dict[str, Any]) -> None:
        self._wp_target(target)
        _only(params, {"path", "why", "actor"})
        path = params.get("path")
        if not isinstance(path, str) or not path.strip() or len(path) > directory_grants_module.MAX_PATH_BYTES:
            raise IntentInvalid("params.path must be the absolute path of the directory to read, such as /srv/example/data.")
        _clean_text(params, "why", required=False, limit=directory_grants_module.MAX_WHY)

    def _x_wp_directory_request(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        account = acc.account_of_principal(self.db, principal.principal_id)
        who = str(account["name"]) if account else "A person"
        return self.directory_grants.request(target, params["path"], params.get("why"), who, origin="person", actor=ledger_actor(principal.principal_id))

    def _v_wp_directory_revoke(self, target: str, params: dict[str, Any]) -> None:
        self._wp_target(target)
        _only(params, {"grant_id", "reason", "actor"})
        if not isinstance(params.get("grant_id"), str) or directory_grants_module.GRANT_ID.fullmatch(params["grant_id"]) is None:
            raise IntentInvalid("params.grant_id must be a directory grant id such as dg-0123456789abcdef.")
        _clean_text(params, "reason", required=False, limit=directory_grants_module.MAX_REASON)

    def _x_wp_directory_revoke(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        found = self.directory_grants.get(params["grant_id"])
        owner = self.db.query("SELECT work_project_id FROM project_path_grants WHERE grant_id=?", (params["grant_id"],))
        if found is None or not owner or str(owner[0][0]) != target:      # (a grant of another project reads the same as a missing one)
            raise DirectoryGrantError("That directory grant is not part of this project. Nothing was changed.")
        return self.directory_grants.revoke(params["grant_id"], str(params.get("reason") or ""), principal.principal_id)

    def _f_wp_directory(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """What a directory request or revoke is bound to: the project's state and the live grants it has (a revoke names one of them; a precondition read names the target only, so the facts never depend on the
        parameters).  The roots are part of it, so a request prepared before the host changed its roots is stale."""
        rows = self.db.query("SELECT grant_id FROM project_path_grants WHERE work_project_id=? AND revoked_at IS NULL ORDER BY grant_id", (target,)) if WORK_PROJECT_ID.fullmatch(target or "") else []
        facts = {**self.work_projects.facts(target), "live_grants": [str(row[0]) for row in rows],
                 "roots": hashlib.sha256(json.dumps(sorted(self._grant_roots())).encode("utf-8")).hexdigest()[:16]}
        return facts

    def work_project_grants(self, principal: Principal, work_project_id: str, query: Mapping[str, str]) -> dict[str, Any]:
        """GET /api/v1/work-projects/<id>/grants (FC-32.2): the directories agents of the project may read (live, in mount order) and the revoked ones.  Members only, like every read here; reading
        only.  A path is shown to a member of the project, who is also told how many roots the host allows (never the roots)."""
        self._wp_query(query, set())
        self._readable_work_project(principal, work_project_id)
        listed = self.directory_grants.list_for(work_project_id)
        from . import folder_snapshot
        try:      # RC-F2b (contract item 8): each grant lists the copies of it that may still be on a machine
            with self.directory_grants.db.transaction(immediate=False) as connection:
                open_copies = [item for item in folder_snapshot.copies_for(connection) if item["state"] in ("SENT", "UNCONFIRMED", "WRITTEN_OFF")]
        except Exception:  # noqa: BLE001 - the list is shown without them
            open_copies = []
        names: dict[str, str] = {}
        for group in ("live", "revoked"):
            for grant in listed.get(group, []):
                grant["copies"] = [{"machine": item["machine_id"], "machine_name": names.setdefault(item["machine_id"], self._machine_display_name(item["machine_id"])), "job_id": item["job_id"],
                                    "manifest_digest": item["manifest_digest"], "state": item["state"], "files": item["files"], "bytes": item["bytes"], "storage": item["storage"],
                                    "storage_expected": item["storage_expected"], "storage_differs": item["storage_differs"],
                                    "present": bool(item.get("present")), "reported_state": item.get("reported_state")} for item in open_copies if item["grant_id"] == grant["grant_id"]]
        return {"schema_version": SCHEMA_VERSION, **listed}

    def _machine_display_name(self, machine_id: str) -> str:
        """The name the machine's manifest gives it, or the machine's ID when no name can be read (a name that cannot be read never hides the copy)."""
        try:
            with self.db.transaction(immediate=False) as connection:
                snapshot = load_machine_snapshot(connection, machine_id)
            name = str(snapshot.machine.display_name or "") if snapshot is not None else ""
        except Exception:  # noqa: BLE001 - the list is shown with the ID
            name = ""
        return name or machine_id

    def _v_wp_copy_write_off(self, target: str, params: dict[str, Any]) -> None:
        """RC-F2d (contract items 9 and 10): the copy is named the way the machine's own card names it, and the reason is required, with the admin write-off's length limit."""
        from .folder_copy_removal import DIGEST, JOB_ID, MAX_REASON
        self._wp_target(target)
        _only(params, {"grant_id", "machine_id", "job_id", "manifest_digest", "reason", "actor"})
        if not isinstance(params.get("grant_id"), str) or directory_grants_module.GRANT_ID.fullmatch(params["grant_id"]) is None:
            raise IntentInvalid("params.grant_id must be a directory grant id such as dg-0123456789abcdef.")
        try:
            check_machine_id(params.get("machine_id"))
        except MachineAuthorityError as exc:
            raise IntentInvalid(f"params.machine_id is not a machine ID: {exc}") from None
        if not isinstance(params.get("job_id"), str) or JOB_ID.fullmatch(params["job_id"]) is None:
            raise IntentInvalid("params.job_id is the copy's job id, as the directory list gives it.")
        if not isinstance(params.get("manifest_digest"), str) or DIGEST.fullmatch(params["manifest_digest"]) is None:
            raise IntentInvalid("params.manifest_digest is the copy's digest (64 lower-case hex characters), as the directory list gives it.")
        _clean_text(params, "reason", required=True, limit=MAX_REASON)

    def _x_wp_copy_write_off(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Writes off one copy of a folder this project shares.  The grant must belong to this project (another project's grant reads the same as a missing one).  ``write_off_copy`` then
        lets through only the person who allowed the folder (``granted_by`` is the principal that answered Allow, so the principal itself is the actor) or an administrator, judged here
        from the principal's real standing (the workstation or an active administrator account), never assumed."""
        from . import folder_snapshot
        owner = self.db.query("SELECT work_project_id FROM project_path_grants WHERE grant_id=?", (params["grant_id"],))
        if not owner or str(owner[0][0]) != target:
            raise DirectoryGrantError("That directory grant is not part of this project. Nothing was changed.")
        key = {name: str(params[name]) for name in ("grant_id", "job_id", "machine_id", "manifest_digest")}
        done = folder_snapshot.write_off_copy(self.db, key, actor=principal.principal_id, is_admin=bool(self.viewer(principal).admin), reason=str(params["reason"]))
        if not done:
            raise DirectoryGrantError("That copy cannot be written off now: it is already removed or written off, or this controller never sent it. Nothing was changed.")
        return {"grant_id": key["grant_id"], "machine_id": key["machine_id"], "job_id": key["job_id"], "manifest_digest": key["manifest_digest"], "state": "written_off",
                "words": "The copy was written off. The reason is in the audit trail."}

    # ---- FC-32.1a: archive, unarchive, delete and recover a work project
    def _v_wp_delete(self, target: str, params: dict[str, Any]) -> None:
        self._wp_target(target)
        _only(params, {"confirm_name", "actor"})
        _clean_text(params, "confirm_name", required=True, limit=200)

    def _wp_outside_work(self, target: str) -> dict[str, int]:
        """What lives outside the project's own tables and so must be counted by the caller (under the execution lock, like End): its requests that have not ended and its steps (tasks of its requests'
        plans) that have not ended.  A request file that cannot be read is not live work (nothing can run from it), as for End."""
        from .request_flow import _TERMINAL
        from . import task_holds
        request_ids = [str(row[0]) for row in self.db.query("SELECT request_id FROM work_project_requests WHERE work_project_id=? ORDER BY linked_at, request_id", (target,))]
        requests = sum(1 for state in self._request_states(request_ids).values() if state is not None and state not in _TERMINAL)
        steps = sum(1 for row in self.db.query(
            "SELECT DISTINCT t.task_id,t.state FROM work_project_requests wr JOIN request_plan_links l ON l.request_id=wr.request_id JOIN plan_nodes pn ON pn.plan_id=l.objective_plan_id "
            "JOIN tasks t ON t.task_id=pn.task_id WHERE wr.work_project_id=?", (target,)) if str(row["state"]) not in task_holds.ENDED_STATES)
        return {"requests": requests, "steps": steps}

    def _settle_questions(self, target: str, actor: str, verb: str) -> Callable[[Any], list[str]]:
        """FC-32.1e: for archive and delete of a project that has ALREADY ended: the questions still waiting on a person are closed (``SUPERSEDED``) in the transaction that archives or deletes it, with the
        words "The project was archived after it ended" ("deleted").  Nothing is chosen, allowed, answered or sent."""
        past = "archived" if verb == "archive" else "deleted"
        return lambda connection: self.decisions.supersede_for_project(connection, target, actor, f"The project was {past} after it ended", cause=f"work_project.{verb}")

    def _x_wp_archive(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.work_projects.archive(target, principal.principal_id, self._wp_outside_work(target), self._settle_questions(target, principal.principal_id, "archive"))

    def _x_wp_unarchive(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.work_projects.unarchive(target, principal.principal_id)

    def _x_wp_delete(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.work_projects.delete(target, params["confirm_name"], principal.principal_id, self._wp_outside_work(target), self._settle_questions(target, principal.principal_id, "delete"))

    def _x_wp_recover(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.work_projects.recover(target, principal.principal_id)

    _END_ITEMS_SHOWN = 200

    def _x_wp_end(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """End a work project: cancel every task and request of it that has not ended, through the cancel path every cancel takes (``cancel_task`` / ``request.cancel``: leases, remote attempts and
        partial work are handled there, and nothing is deleted), then set ENDED, withdraw the queued instructions and write the thread message.  One intent, one result for each item (like
        ``changeset.stop``).  Each item is judged by the repository rules for the person (a role in a work project only narrows them).  An item that could not be stopped is listed with its reason and
        the project is NOT ended: the stops that happened stay (a canceled step is never brought back), nothing is hidden, and ending again stops the rest."""
        from .request_flow import _TERMINAL
        reason = self._wp_reason(params, required=True)
        self.work_projects.require_endable(target)
        controller, viewer = self._controller(), self.viewer(principal)
        actor, kind, name = principal.principal_id, "person" if principal.is_human else "automation", viewer.account.get("name") if viewer.account else None
        why = f"The work project was ended: {reason}"[:300]
        outcomes: list[dict[str, Any]] = []
        request_ids = [str(row[0]) for row in self.db.query("SELECT request_id FROM work_project_requests WHERE work_project_id=? ORDER BY linked_at, request_id", (target,))]
        for request_id, state in self._request_states(request_ids).items():
            if state is None or state in _TERMINAL:
                continue
            try:
                done = self._requests().cancel(principal.principal_id, principal.auth_method in LOCAL_AUTH_METHODS, request_id, why, human=principal.is_human)
                outcomes.append({"kind": "request", "id": request_id, "outcome": "STOPPED", "state": str(done.get("state"))})
            except ConductorError as exc:
                if "already confirmed" in str(exc) or "cancel its tasks" in str(exc).lower():
                    continue      # (its work is tasks, and they are stopped below)
                outcomes.append({"kind": "request", "id": request_id, "outcome": "NOT_STOPPED", "reason": str(bounded_redacted(str(exc), maximum_string=300))})
        tasks = self.db.query(
            "SELECT DISTINCT t.task_id,t.state,t.created_at FROM work_project_requests wr JOIN request_plan_links l ON l.request_id=wr.request_id JOIN plan_nodes pn ON pn.plan_id=l.objective_plan_id "
            "JOIN tasks t ON t.task_id=pn.task_id WHERE wr.work_project_id=? ORDER BY t.created_at,t.task_id", (target,))
        from . import task_holds
        for row in tasks:
            task_id = str(row["task_id"])
            if str(row["state"]) in task_holds.ENDED_STATES:
                continue
            try:
                what, project, asker = self._target_work("task.cancel", task_id, {})
                if not viewer.can(project, asker, "edit"):
                    outcomes.append({"kind": "task", "id": task_id, "outcome": "NOT_STOPPED", "reason": request_authority.refusal(viewer, what=what, level="edit", project=project) if viewer.can_read(project, asker)
                                     else request_authority.not_shared(what)})
                    continue
                done = controller.cancel_task(task_id, actor=actor, reason=why, actor_kind=kind, actor_name=name)
                outcomes.append({"kind": "task", "id": task_id, "outcome": "STOPPED", "state": str(done.get("state"))})
            except ConductorError as exc:
                outcomes.append({"kind": "task", "id": task_id, "outcome": "NOT_STOPPED", "reason": str(bounded_redacted(str(exc), maximum_string=300))})
            except Exception:  # noqa: BLE001 - one item's trouble must not leave the others unattempted
                LOG.exception("stopping task %s of work project %s failed unexpectedly", task_id, target)
                outcomes.append({"kind": "task", "id": task_id, "outcome": "NOT_STOPPED", "reason": "The controller could not stop this step; see its log and look at the step."})
        listed = {item["id"] for item in outcomes if item["kind"] == "request" and item["outcome"] == "NOT_STOPPED"}
        for request_id, state in self._request_states(request_ids).items():      # the requests are read again now that the tasks are stopped: one that still has not ended is not "done", so the project is not ended over it
            if state is not None and state not in _TERMINAL and request_id not in listed:
                outcomes.append({"kind": "request", "id": request_id, "outcome": "NOT_STOPPED",
                                 "reason": f"This request is still {state.replace('_', ' ').lower()}, so it has not ended. Open it and cancel or finish it, then end the work project again."})
        failed = [item for item in outcomes if item["outcome"] == "NOT_STOPPED"]
        stopped = [item for item in outcomes if item["outcome"] == "STOPPED"]
        shown = outcomes[: self._END_ITEMS_SHOWN]
        base = {"work_project_id": target, "stopped": len(stopped), "could_not_stop": len(failed), "outcomes": shown, "outcomes_truncated": len(outcomes) > len(shown)}
        if failed:
            return {**base, "ended": False, "complete": False,
                    "message": (f"{len(stopped)} of {len(outcomes)} items were stopped and {len(failed)} could not be stopped, so the work project was not ended. Each item is listed with its reason; "
                                "the work already produced is kept. Look at those items, then end the work project again to stop the rest.")}
        with self.db.transaction() as connection:
            withdrawn = self.instructions.withdraw_all_for_end(connection, target, actor)
            closed = self.decisions.supersede_for_project(connection, target, actor, f"The project was ended: {reason}")      # (FC-32.1e: the questions waiting on a person no longer wait; nothing is allowed, answered or sent)
            self.work_projects.finish_end(connection, target, reason, actor, {"stopped": len(stopped), "queued_instructions_withdrawn": len(withdrawn), "decisions_superseded": len(closed),
                                                                           "items": [{"kind": item["kind"], "id": item["id"], "outcome": item["outcome"]} for item in outcomes[:self._END_ITEMS_SHOWN]]})
        extra = ([f"{len(withdrawn)} queued {'instruction was' if len(withdrawn) == 1 else 'instructions were'} withdrawn"] if withdrawn else []) \
            + ([f"{len(closed)} {'question' if len(closed) == 1 else 'questions'} waiting for an answer {'was' if len(closed) == 1 else 'were'} closed"] if closed else [])
        head = (f"The work project is ended. {len(stopped)} unfinished {'item was' if len(stopped) == 1 else 'items were'} stopped" if stopped else "The work project is ended. Nothing unfinished was left to stop")
        return {**base, "ended": True, "complete": True, "queued_instructions_withdrawn": len(withdrawn), "decisions_superseded": len(closed),
                "message": head + "".join(f", and {item}" if at == len(extra) - 1 else f", {item}" for at, item in enumerate(extra)) + ". The work already produced is kept. You can continue the work project later."}

    # ---- FC-30 slice B: instructions, decisions, preferences
    @staticmethod
    def _id_target(target: str, prefix: str, example: str, what: str) -> None:
        if not re.fullmatch(prefix + r"-[0-9a-f]{16}", target):
            raise IntentInvalid(f"The target of this intent is {what} such as {example}.")

    def _v_instruction_queue(self, target: str, params: dict[str, Any]) -> None:
        self._wp_target(target)
        _only(params, {"text", "actor", "document_ids", "send_anyway"})
        _clean_text(params, "text", required=True, limit=project_messages_module.MAX_ENTRY_CHARS)
        self._v_document_ids(params)      # (FC-32.3: the person's own uploads, held with the instruction)
        try:
            from .project_instructions import clean_text
            clean_text(params["text"])
        except WorkProjectError as exc:
            raise IntentInvalid(str(exc)) from None

    def _x_instruction_queue(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        viewer = self.viewer(principal)
        ids, anyway = list(params.get("document_ids") or []), list(params.get("send_anyway") or [])
        if ids:
            from .documents import DocumentRefused
            try:
                self._requests().documents.check_attachable(principal.principal_id, ids, anyway)      # the same refusals a direction gives, in the same words, before anything is queued
            except DocumentRefused as exc:
                raise WorkProjectError(f"{exc} Nothing was queued.") from None
        return self.instructions.queue(target, params["text"], author_id=member_id_of(viewer), principal_id=principal.principal_id,
                                       is_local=principal.auth_method in LOCAL_AUTH_METHODS, actor=principal.principal_id, document_ids=ids, send_anyway=anyway)

    def _v_instruction_withdraw(self, target: str, params: dict[str, Any]) -> None:
        self._id_target(target, "in", "in-0123456789abcdef", "an instruction id")
        _only(params, {"actor"})

    def _f_instruction(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.instructions.facts(target)

    def _x_instruction_withdraw(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        refused = self._instruction_refusal(principal, target)      # (judged again as it runs)
        if refused is not None:
            raise WorkProjectError(refused[1])
        return self.instructions.withdraw(target, principal.principal_id)

    def _instruction_refusal(self, principal: Principal, instruction_id: str) -> tuple[str, str] | None:
        """The author may withdraw their own instruction while still a member; the project's owner (or an administrator) may withdraw any."""
        viewer = self.viewer(principal)
        if viewer.blocked:
            return "forbidden", request_authority.refusal(viewer, what="request", level="read")
        found = self.instructions.get(instruction_id)
        standing = self.work_projects.standing(viewer, str(found["work_project_id"])) if found is not None else None
        if found is None or standing is None or not standing.readable:
            return "not_found", WORK_PROJECT_NOT_FOUND
        if str(found["author_id"]) == member_id_of(viewer) or standing.level >= request_authority.LEVEL_RANK["approve"]:
            return None
        return "forbidden", "Only the person who queued this instruction, or the project's owner, can withdraw it. Ask one of them. Nothing was changed."

    def _v_decision_answer(self, target: str, params: dict[str, Any]) -> None:
        self._id_target(target, "dc", "dc-0123456789abcdef", "a decision id")
        _only(params, {"choice", "text", "actor", "grant_name", "remote_ok", "require_memory"})
        if params.get("choice") not in DECISION_CHOICES:
            raise IntentInvalid("params.choice must be recommended, alternative or other.")
        # R54: a person's Allow on a directory request may name the folder and allow remote use; the source is judged when the answer runs, the shape here
        if any(key in params for key in ("grant_name", "remote_ok", "require_memory")) and params["choice"] != "recommended":
            raise IntentInvalid("params.grant_name, params.remote_ok and params.require_memory go only with Allow on a directory request.")
        if "grant_name" in params and not isinstance(params["grant_name"], str):
            raise IntentInvalid("params.grant_name must be text of 1 to 60 characters.")
        for key in ("remote_ok", "require_memory"):
            if key in params and not isinstance(params[key], bool):
                raise IntentInvalid(f"params.{key} must be true or false.")
        if params["choice"] == "other":
            _clean_text(params, "text", required=True, limit=8000)
            if looks_secret(params["text"]):
                raise IntentInvalid("Your answer looks like it contains a password, key or token, so it was not sent and nothing was stored. Take the secret out and describe it in words instead, then answer again.")
        elif params.get("text") is not None:
            raise IntentInvalid("params.text goes only with choice other (an answer in your own words).")

    def _f_decision(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """What an answer is bound to: the decision's state and the state of what it waits on (a plan's status and digest, the request's state, the question's state)."""
        found = self.decisions.get(target)
        if found is None:
            return {"decision_id": target, "state": None}
        facts: dict[str, Any] = {"decision_id": target, "state": found["state"]}
        try:
            if found["source"] == "plan_confirmation":
                facts["source_state"] = self._work().facts(found["source_ref"])
            elif found["source"] == "clarification":
                facts["source_state"] = self._requests().facts(found["source_ref"].split(":")[0])
            elif found["source"] == "agent_question":
                rows = self.db.query("SELECT state FROM runtime_questions WHERE question_id=?", (found["source_ref"],))
                facts["source_state"] = str(rows[0][0]) if rows else None
            elif found["source"] == "cloud_analysis":      # FC-32.3: the request's cloud receipts and the settings state (the lock and the connections), so an answer given on a stale card is a 412
                facts["source_state"] = self._requests().allow_cloud_facts(found["source_ref"])
            elif found["source"] == "directory_access":
                facts["source_state"] = {"roots": hashlib.sha256(json.dumps(sorted(self._grant_roots())).encode("utf-8")).hexdigest()[:16],
                                         "live_grants": [str(row[0]) for row in self.db.query("SELECT grant_id FROM project_path_grants WHERE work_project_id=? AND revoked_at IS NULL ORDER BY grant_id", (found["work_project_id"],))]}
            elif found["source"] == "instruction_refused":      # P12-04b: the instructions still waiting, so a card read before one was queued or withdrawn is a 412
                facts["source_state"] = {"queued": [item["instruction_id"] for item in self.instructions.queued_for(str(found["work_project_id"]))]}
        except ConductorError:
            facts["source_state"] = None
        return facts

    def _decision_action(self, found: dict[str, Any], choice: str, text: str | None) -> tuple[str, str, dict[str, Any]]:
        """The existing intent a decision's answer runs: ``(intent type, target, params)``."""
        source, ref = found["source"], found["source_ref"]
        if source == "cloud_analysis" and choice in ("recommended", "alternative"):      # FC-32.3: both answers are judged by what ``request.allow_cloud`` needs; the alternative then runs ``continue_without_analysis``
            if not found.get(choice):
                raise DecisionError("This question has no such option. Nothing was changed.")
            try:
                folder = bool(self._requests()._load(ref).get("folder_path"))
            except ConductorError:
                folder = False      # (a request that is gone fails where it is judged and where it runs, as before)
            if folder and choice == "alternative":      # FC-37.13c2c: cloud for a folder needs the digest of its check, which this card cannot send, so it offers only this answer
                return "request.continue_without_analysis", ref, {}
            return "request.allow_cloud", ref, {}
        if choice in ("recommended", "alternative"):
            option = found.get(choice)
            if not option or source != "plan_confirmation":
                raise DecisionError("This question has no such option. Answer in your own words (choice other). Nothing was changed.")
            if option["action"] == "work.discard":
                return "work.discard", ref, {}
            digest = self._work().facts(ref).get("plan_digest")
            if not digest:
                raise DecisionError("The plan is no longer waiting for a confirmation, so nothing was confirmed. Look at the project's thread for what happened.")
            return "work.confirm", ref, {"plan_digest": digest}
        if not accepts_text(source, found["allows_text"]):      # FC-33.4: a closed list of sources, beside the stored flag; any other (cloud use, a directory, a source this version does not know) is answered on its card only
            raise DecisionError("This question is answered with one of its options on its card, not in your own words. Nothing was changed.")
        if not text:
            raise DecisionError("This question is answered in your own words. Nothing was changed.")
        if source == "agent_question":
            if len(text.encode("utf-8")) > MAX_REPLY_BYTES:      # (the reply is held to bytes, the answer to characters: say so before anything runs)
                raise DecisionError(f"This answer is longer than {MAX_REPLY_BYTES:,} bytes, which is the most an agent is sent (letters outside the English alphabet take more than one byte each). Shorten it. Nothing was changed.")
            rows = self.db.query("SELECT q.task_id,l.request_id FROM runtime_questions q JOIN plan_nodes pn ON pn.task_id=q.task_id JOIN request_plan_links l ON l.objective_plan_id=pn.plan_id WHERE q.question_id=?", (ref,))
            if not rows:
                raise DecisionError("The agent's question is no longer known, so nothing was sent. Nothing was changed.")
            return "request.answer_agent", str(rows[0]["request_id"]), {"question_id": ref, "task_id": str(rows[0]["task_id"]), "answer": text}
        request_id = str(self._work().get(ref).get("request_id")) if source == "plan_confirmation" else ref.split(":")[0]
        return "request.direction", request_id, {"direction": text}

    def _earlier_written_answers(self, decision_id: str) -> tuple[dict[str, Any] | None, str | None]:
        """FC-33.4 (R1, R7): what earlier ``decision.answer`` tries of this decision left behind, as ``(ran, undecided)``.

        ``ran`` is the first direction that ran: it has a decision (a planner or controller decided what to do with it) and does not carry the marker "recorded, but the clarification could not be
        submitted"; the answer is then only recorded, with those words and the person who sent them.  ``undecided`` is the id of the first direction with no decision at all: a failure that is not a
        ``ConductorError`` (in ``_answer_clarification`` or while re-planning) leaves it so, and it is not known to have reached the planner, so it does not count as run; the action runs again and
        ``RequestFlow.direct`` carries that same direction out when it is safe.  The current intent is not looked at."""
        from .request_flow import CLARIFICATION_UNSUBMITTED, DIRECTION_NOT_USED_REASON
        not_run = {" ".join(CLARIFICATION_UNSUBMITTED.split()), " ".join(DIRECTION_NOT_USED_REASON.split())}      # (FC-33.4a: a direction the planner never received did not run, whichever way it ended)
        rows = self.db.query("SELECT json_extract(a.details_json,'$.direction_id') AS direction_id, i.principal_id AS principal_id FROM audit_events a JOIN controller_intents i ON i.intent_id=a.intent_id "
                             "WHERE a.event_type='REQUEST_DIRECTION_ADDED' AND i.intent_type='decision.answer' AND i.target=? AND i.intent_id<>? ORDER BY a.audit_id", (decision_id, CURRENT_INTENT_ID.get() or ""))
        undecided: str | None = None
        for row in rows:
            try:
                direction = self._requests().directions.get(str(row["direction_id"]))
            except ConductorError:
                continue
            if direction["decision"] is None:
                undecided = undecided or str(direction["direction_id"])
            elif not (direction["decision"] == "next_step" and direction["decided_by"] == "controller" and direction["reason"] in not_run):
                return {"note": str(direction["note"]), "principal_id": str(row["principal_id"])}, undecided
        return None, undecided

    def _decision_refusal(self, principal: Principal, decision_id: str, params: Mapping[str, Any]) -> tuple[str, str] | None:
        """The role in the decision's project AND the authority the action it would run needs today (the same INTENT_ACCESS entry as that intent)."""
        viewer = self.viewer(principal)
        if viewer.blocked:
            return "forbidden", request_authority.refusal(viewer, what="request", level="read")
        found = self.decisions.get(decision_id)
        standing = self.work_projects.standing(viewer, str(found["work_project_id"])) if found is not None else None
        if found is None or standing is None or not standing.readable:
            return "not_found", WORK_PROJECT_NOT_FOUND
        if standing.level < request_authority.LEVEL_RANK["edit"]:
            return "forbidden", f"Your role in this project ({standing.role or 'administrator'}) does not allow that. It needs a collaborator or the owner. Ask the owner to change your role."
        if found["source"] == "directory_access":      # FC-32.2: letting agents read a directory is the owner's decision (or an administrator's, or the workstation's), never a collaborator's
            if standing.level < request_authority.LEVEL_RANK["approve"]:
                return "forbidden", DIRECTORY_OWNER_WORDS
            return None
        if found["source"] == "instruction_refused":      # P12-04b: Continue needs the collaborator role (checked above); Withdraw needs the right to withdraw every waiting instruction (their author, or the owner)
            if found["state"] == "PENDING" and params.get("choice") == "alternative" and standing.level < request_authority.LEVEL_RANK["approve"]:
                mine = member_id_of(viewer)
                if any(item["author_id"] != mine for item in self.instructions.queued_for(str(found["work_project_id"]))):
                    return "forbidden", INSTRUCTION_OWNER_WORDS
            return None
        if found["state"] != "PENDING":
            return None      # (an answer to a settled question is a replay, a stale precondition or a plain failure of the executor; the actions it would have run are not judged)
        try:
            name, target, uparams = self._decision_action(found, str(params.get("choice")), params.get("text"))
            need = "edit" if name == "request.continue_without_analysis" else request_authority.INTENT_ACCESS[name][1]      # (FC-37.13c2c: a folder's alternative is judged by the edit level on the request, named here)
            what, project, asker = self._target_work(name, target, uparams)
        except DecisionError:
            return None      # (the option is not there or the source moved on: the precondition (412) or the executor (a plain failure) says so, and nothing runs)
        except ConductorError:
            return "forbidden", "What this question was about is no longer known, so it cannot be answered. Nothing was changed."
        if need is not None and not viewer.can(project, asker, need):
            return "forbidden", request_authority.refusal(viewer, what=what, level=need, project=project)
        if found["source"] == "cloud_analysis" and name == "request.continue_without_analysis":      # FC-37.13c2c: and rule 2 for the one answering, in its own words (nothing has moved yet)
            try:
                self._requests().judge_held_folder(target, principal.principal_id, principal.auth_method in LOCAL_AUTH_METHODS, principal.is_human)
            except WritableFolderError as exc:
                return "forbidden", str(exc)
            except ConductorError:
                return "forbidden", "What this question was about is no longer known, so it cannot be answered. Nothing was changed."
        return None

    def _x_decision_answer(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        refused = self._decision_refusal(principal, target, params)      # (judged again as it runs, under the execution lock)
        if refused is not None:
            raise WorkProjectError(refused[1])
        found = self.decisions.get(target)
        archived = self.db.query("SELECT 1 FROM work_projects WHERE work_project_id=? AND state='ARCHIVED'", (found["work_project_id"],)) if found is not None else None
        if archived:
            raise WorkProjectError(f"{ARCHIVED_WORDS} Nothing was changed.")
        if found is None or found["state"] != "PENDING":
            raise DecisionError("This question was already answered or closed another way, so nothing was applied. Look at the project's thread for what happened.")
        if found["source"] != "directory_access" and any(key in params for key in ("grant_name", "remote_ok", "require_memory")):
            raise DecisionError("A folder name and remote use go only with Allow on a directory request. Nothing was changed.")
        if found["source"] == "directory_access":      # FC-32.2: allow = the grant row and this answer in one transaction (DirectoryGrants.approve); decline = the answer only
            if params["choice"] == "other":
                raise DecisionError("This question is answered with Allow or Do not allow. Nothing was changed.")
            done = self.directory_grants.approve(target, params["choice"], principal.principal_id, name=params.get("grant_name"), remote_ok=bool(params.get("remote_ok", False)),
                                                 require_memory=bool(params.get("require_memory", False)))
            return {**done, "applied": "directory.allow" if params["choice"] == "recommended" else "directory.decline"}
        if found["source"] == "instruction_refused":      # P12-04b: Continue only lifts the hold (it ends when this answer is recorded); Withdraw withdraws every waiting instruction in the same transaction as the answer
            if params["choice"] == "other":
                raise DecisionError("This question is answered with Continue or Withdraw. Nothing was changed.")
            with self.db.transaction() as connection:
                if params["choice"] == "alternative":
                    self.instructions.withdraw_waiting(connection, str(found["work_project_id"]), principal.principal_id)
                done = self.decisions.apply(target, params["choice"], None, principal.principal_id, connection=connection)
            return {**done, "applied": "instruction.continue" if params["choice"] == "recommended" else "instruction.withdraw_waiting"}
        name, action_target, action_params = self._decision_action(found, params["choice"], params.get("text"))
        undecided: str | None = None
        if params["choice"] == "other" and found["source"] in ("clarification", "plan_confirmation"):
            earlier, undecided = self._earlier_written_answers(target)
            if earlier is not None:      # FC-33.4 (R1): this question's words already ran as a direction (the first try failed between the action and its record): settle it with those words, run nothing again
                done = self.decisions.apply(target, "other", earlier["note"], earlier["principal_id"])
                if params["text"].strip() != earlier["note"]:
                    raise DecisionError("Your earlier answer was already applied and this question is closed, so these new words were not used. Nothing else was changed. "
                                        "Send them as a new instruction or a direction if they still matter.")
                return {**done, "applied": name}
        if found["source"] == "cloud_analysis" and params["choice"] == "alternative":      # FC-32.3: plan with the parsed text only; nothing is sent to the cloud
            self._requests().continue_without_analysis(principal.principal_id, principal.auth_method in LOCAL_AUTH_METHODS, action_target, human=principal.is_human)
            done = self.decisions.apply(target, params["choice"], None, principal.principal_id)
            return {**done, "applied": "request.continue_without_analysis"}
        spec = self.specs[name]
        try:
            spec.validate(action_target, action_params)
        except IntentInvalid as exc:
            raise DecisionError(str(exc)) from None
        from .request_flow import PLAN_ANSWER, RESUME_DIRECTION
        plan_words = found["source"] == "plan_confirmation" and name == "request.direction"      # Issue 224: the words answer the plan question itself
        held_corrected = False
        if plan_words:
            with contextlib.suppress(ConductorError):
                held_corrected = isinstance(self._requests()._load(action_target).get("previous"), dict)
        resume = RESUME_DIRECTION.set(undecided if name == "request.direction" else None)
        answering = PLAN_ANSWER.set(plan_words)
        try:
            result = spec.execute(principal, action_target, action_params)      # the same internal function the existing intent runs; when it fails, nothing below is written
        finally:
            PLAN_ANSWER.reset(answering)
            RESUME_DIRECTION.reset(resume)
        if plan_words and held_corrected and isinstance(result, Mapping) and result.get("decision") == "next_step":
            raise DecisionError(f"Your words were kept as a direction, but a new plan could not be prepared: {str(result.get('reason') or 'no reason was given').rstrip('.')}. "
                                "The plan question is still open: confirm it, discard it or plan again.")
        done = self.decisions.apply(target, params["choice"], params.get("text"), principal.principal_id)
        return {**done, "applied": name}

    def _v_preference_set(self, target: str, params: dict[str, Any]) -> None:
        if target not in PREFERENCES:
            raise IntentInvalid(f"The target of this intent is a preference: {', '.join(sorted(PREFERENCES))}.")
        _only(params, {"value", "actor"})
        if params.get("value") not in PREFERENCES[target][1]:
            raise IntentInvalid(f"params.value must be {' or '.join(PREFERENCES[target][1])}.")

    def _f_preference(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        principal = getattr(self._local, "principal", None)
        return {"key": target} if principal is None else self.preferences.facts(member_id_of(self.viewer(principal)), target)

    def _x_preference_set(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.preferences.set(member_id_of(self.viewer(principal)), target, params["value"], principal.principal_id)

    def _find_instruction_request(self, row: Mapping[str, Any]) -> str | None:
        """The request an earlier start of this instruction already made (its file carries the instruction id), if the process stopped before ``STARTED`` was recorded.  Looks at the project's recent requests
        and at request files not yet linked to any project."""
        files = _RequestFiles(self._requests)
        known = [str(r[0]) for r in self.db.query("SELECT request_id FROM work_project_requests WHERE work_project_id=? ORDER BY linked_at DESC, request_id DESC LIMIT 50", (row["work_project_id"],))]
        linked = {str(r[0]) for r in self.db.query("SELECT request_id FROM work_project_requests")}
        for request_id in known + [item for item in files.ids() if item not in linked][:200]:
            record = files.load(request_id)
            if record is not None and record.get("instruction_id") == row["instruction_id"] and record.get("work_project_id") == row["work_project_id"]:
                try:
                    self.work_projects.register_submitted(request_id, str(row["work_project_id"]), str(record.get("text") or ""), member_id_of(self.authority().viewer(str(row["principal_id"]), is_local=bool(row["is_local"]), is_human=True)), str(row["principal_id"]))
                except Exception:  # noqa: BLE001 - the linker repairs it
                    LOG.warning("request %s could not be linked to its work project now; the linker will do it", request_id)
                return request_id
        return None

    def _start_instruction(self, row: Mapping[str, Any]) -> tuple:
        """Start the next queued instruction as a new request in its project, through the path ``work.submit`` takes, judged again now: the project must be active, the person must still have the
        collaborator role and the right to ask on the repository.  Returns ``("started", request_id)``, ``("withdrawn", reason_code, words)``, ``("skipped",)`` (the work project is paused) or
        ``("deferred", words)`` (a passing error, such as a locked database or a full disk: the instruction stays queued and the runner tries again later, P12-04); it never raises.  A refusal the
        controller gave on purpose (a ``ConductorError`` or a lost role) is final and withdraws the instruction."""
        try:
            with self._execution_blocking():
                project = self.work_projects.get(str(row["work_project_id"]))
                if project is None or project["state"] != "ACTIVE":
                    return "withdrawn", "project_inactive", "The project is not active."
                with self.db.transaction(immediate=False) as connection:
                    if project_holds.is_paused(connection, str(row["work_project_id"])):      # FC-31.2: judged again under the execution lock, so a pause that landed just now still wins
                        return ("skipped",)
                viewer = self.authority().viewer(str(row["principal_id"]), is_local=bool(row["is_local"]), is_human=True)
                try:
                    self.work_projects.require(viewer, str(row["work_project_id"]), "edit")
                except WorkProjectError as exc:
                    return "withdrawn", "access_lost", str(exc)
                linked = self.work_projects.current_repositories(str(row["work_project_id"]))
                repository = linked[0] if len(linked) == 1 else None
                message = self._submit_refusal(viewer, {"repository_id": repository, "kind": None})
                if message is not None:
                    return "withdrawn", "access_lost", message
                text = str(row["text"])
                held, anyway = self.instructions.documents_to_attach(str(row["instruction_id"]))      # (FC-32.3: the files the instruction held go to its request, which judges them again)
                result = self._requests().submit(str(row["principal_id"]), text, repository, "MEDIUM", kind=None, is_local=bool(row["is_local"]), human=True, work_project_id=str(row["work_project_id"]),
                                                 instruction_id=str(row["instruction_id"]), **({"document_ids": held, "send_anyway": anyway, "held_documents": True} if held else {}))
                request_id = str(result["request_id"])
                try:
                    self.work_projects.register_submitted(request_id, str(row["work_project_id"]), text, member_id_of(viewer), str(row["principal_id"]))
                except Exception:  # noqa: BLE001 - the linker repairs a missing row from the request file
                    LOG.warning("request %s could not be linked to its work project now; the linker will do it", request_id)
                return "started", request_id
        except ConductorError as exc:
            return "withdrawn", "refused", str(exc)
        except Exception as exc:  # noqa: BLE001 - one instruction must not stop the sweep; a passing error defers it (the runner retries with a back-off and withdraws it after a few tries)
            LOG.warning("a queued instruction could not be started now (%s); it stays queued", type(exc).__name__)
            return "deferred", "The controller hit a temporary error."

    def _plan_status(self, plan_id: str) -> str | None:
        try:
            return self._work().facts(plan_id).get("status")
        except ConductorError:
            return None

    def _projector_parts(self) -> list[Callable[[], dict[str, int]]]:
        return [lambda: self.instructions.run(self._start_instruction, self._request_states, self._find_instruction_request),
                lambda: self.decisions.mirror(_RequestFiles(self._requests), self._plan_status, self._execution_blocking, self._analysis_options)]

    def work_project_instructions(self, principal: Principal, work_project_id: str, query: Mapping[str, str]) -> dict[str, Any]:
        """GET /api/v1/work-projects/<id>/instructions: the project's instructions in order with their state."""
        self._wp_query(query, set())
        self._readable_work_project(principal, work_project_id)
        return {"schema_version": SCHEMA_VERSION, "work_project_id": work_project_id, "instructions": self.instructions.list_for(work_project_id)}

    def decisions_view(self, principal: Principal, query: Mapping[str, str]) -> dict[str, Any]:
        """GET /api/v1/decisions?state=&work_project_id=&limit=&offset=: the reader's decisions across their projects (the central list), newest first."""
        self._wp_query(query, {"state", "work_project_id", "limit", "offset"})
        viewer = self.viewer(principal)
        if viewer.blocked:
            raise IntentForbidden(request_authority.refusal(viewer, what="request", level="read"))
        if query.get("work_project_id") is not None and not WORK_PROJECT_ID.fullmatch(query["work_project_id"]):
            raise IntentInvalid("work_project_id is a project id such as pj-0123456789abcdef.")
        member = member_id_of(viewer)

        def allowed(connection: Any) -> list[str] | None:
            if viewer.sees_all:
                return None
            return [str(row[0]) for row in connection.execute("SELECT m.work_project_id FROM work_project_members m JOIN work_projects p ON p.work_project_id=m.work_project_id WHERE m.member_id=? AND p.state<>'DELETED'", (member,))]
        try:
            found = self.decisions.list_for(allowed, query.get("state"), query.get("work_project_id"), query.get("limit"), query.get("offset"))
        except MessageInvalid as exc:
            raise IntentInvalid(str(exc)) from None
        for item in found["decisions"]:      # R54: the name the owner's Allow form starts with (the grant's default name for the requested folder)
            if item["source"] == "directory_access" and item["state"] == "PENDING" and isinstance(item.get("recommended"), dict):
                item["default_name"] = self.directory_grants.suggested_name(item["work_project_id"], item["recommended"].get("path"))
        if query.get("work_project_id") is not None:      # FC-33.4: for a project's own list, whether THIS reader may answer each open question in words (the same judgment the answer gets), so the message box can say why it cannot
            for item in found["decisions"]:
                if item["state"] == "PENDING" and item["typed_answer"]:
                    try:
                        refused = self._decision_refusal(principal, item["decision_id"], {"choice": "other", "text": "x"})
                    except Exception:  # noqa: BLE001 - unknown means not offered; the answer itself is judged again when it is sent
                        refused = ("forbidden", "The controller could not tell whether you may answer this in words, so it is not offered here. Answer on the question's card.")
                    item["text_answer"] = {"allowed": refused is None, "why": None if refused is None else refused[1]}
        return {"schema_version": SCHEMA_VERSION, **found}

    def preferences_view(self, principal: Principal, query: Mapping[str, str]) -> dict[str, Any]:
        """GET /api/v1/preferences: the reader's own preferences with the defaults filled in."""
        self._wp_query(query, set())
        viewer = self.viewer(principal)
        if viewer.blocked:
            raise IntentForbidden(request_authority.refusal(viewer, what="request", level="read"))
        return {"schema_version": SCHEMA_VERSION, **self.preferences.read(member_id_of(viewer))}

    def _work_project_refusal(self, principal: Principal, work_project_id: str, level: str) -> tuple[str, str] | None:
        """``(code, words)`` when this principal may not do ``level`` things in the work project, else ``None``.  A project that does not exist and one the principal is not a member of read the same."""
        viewer = self.viewer(principal)
        if viewer.blocked:
            return "forbidden", request_authority.refusal(viewer, what="request", level="read")
        try:
            self.work_projects.require(viewer, work_project_id, level)
        except WorkProjectNotFound as exc:
            return "not_found", str(exc)
        except WorkProjectError as exc:
            return "forbidden", str(exc)
        return None

    def _readable_work_project(self, principal: Principal, work_project_id: str) -> request_authority.Viewer:
        """The viewer, after checking that it may read this work project: a missing project and one the reader is not a member of both raise the same not-found."""
        viewer = self.viewer(principal)
        if viewer.blocked:
            raise IntentForbidden(request_authority.refusal(viewer, what="request", level="read"))
        if not WORK_PROJECT_ID.fullmatch(work_project_id) or not self.work_projects.standing(viewer, work_project_id).readable:
            raise IntentNotFound("That project is not known to you.")
        found = self.work_projects.get(work_project_id)
        if found is None or found["state"] == "DELETED":      # FC-32.1a: a deleted project is read by no one (not its owner, not an administrator): it is only listed (?state=deleted) and recovered
            raise IntentNotFound("That project is not known to you.")
        return viewer

    def _request_states(self, request_ids: list[str]) -> dict[str, str | None]:
        """The state of each request (derived like the Requests list, but without repairing anything: a read never writes); ``None`` for a request file that cannot be read."""
        flow, states = self._requests(), {}
        for request_id in request_ids:
            try:
                states[request_id] = str(flow._view(flow._load(request_id), None, full_text=False)["state"])
            except ConductorError:
                states[request_id] = None
        return states

    @staticmethod
    def _wp_query(query: Mapping[str, str], allowed: set[str]) -> None:
        if set(query) - allowed:
            raise IntentInvalid(f"This read takes only: {', '.join(sorted(allowed))}.")

    def work_projects_view(self, principal: Principal, query: Mapping[str, str]) -> dict[str, Any]:
        """GET /api/v1/work-projects: the reader's work projects, newest first."""
        self._wp_query(query, {"limit", "offset", "state"})
        viewer = self.viewer(principal)
        if viewer.blocked:
            raise IntentForbidden(request_authority.refusal(viewer, what="request", level="read"))
        try:
            return {"schema_version": SCHEMA_VERSION, **self.work_projects.list_for(viewer, query.get("limit"), query.get("offset"), query.get("state"))}
        except (MessageInvalid, WorkProjectError) as exc:
            raise IntentInvalid(str(exc)) from None

    def work_project_view(self, principal: Principal, work_project_id: str) -> dict[str, Any]:
        """GET /api/v1/work-projects/<id>: one project with its members, repositories and requests."""
        viewer = self._readable_work_project(principal, work_project_id)
        try:
            shown = self.work_projects.show(viewer, work_project_id, self._request_states)
        except WorkProjectNotFound as exc:
            raise IntentNotFound(str(exc)) from None
        return {"schema_version": SCHEMA_VERSION, "work_project": {**shown, "shadow_pending": self._shadow_pending(work_project_id, shown.get("repositories") or [])}}

    def _shadow_pending(self, work_project_id: str, repository_ids: list[str]) -> dict[str, Any] | None:
        """FC-SHADOW-FOLLOWUP 11q-3a: what a request in this project would build on (``project_line.pending_summary``): ``None`` outside SHADOW mode; an unreadable state is ``unknown``, never zero."""
        from . import project_line
        controller = self._controller()
        if controller.settings.rollout_mode != "SHADOW":
            return None
        try:
            repositories = [controller.registry.get(repository_id) for repository_id in repository_ids]
            with self.db.transaction(immediate=False) as connection:
                return project_line.pending_summary(connection, controller.git, repositories, work_project_id, shadow=True)
        except Exception:  # noqa: BLE001 - an unreadable registry or database is "unknown", never "nothing"
            return {"state": "unknown", "count": None, "titles": [], "line": project_line.UNKNOWN_PENDING_WORDS}

    def work_project_messages(self, principal: Principal, work_project_id: str, query: Mapping[str, str]) -> dict[str, Any]:
        """GET /api/v1/work-projects/<id>/messages?after=|before=|around=&limit=: a page of the thread, ascending.  ``around`` (a message id) excludes the other two; it is for members only, like every
        read here, and a message of another project reads as not found."""
        self._wp_query(query, {"after", "before", "around", "limit"})
        self._readable_work_project(principal, work_project_id)
        try:
            page = ProjectMessages(self.db).page(work_project_id, after=query.get("after"), before=query.get("before"), limit=query.get("limit"), around=query.get("around"))
            if isinstance(page.get("messages"), list):
                page = {**page, "messages": work_where.for_reader(page["messages"], bool(self.viewer(principal).admin))}
            return {"schema_version": SCHEMA_VERSION, "work_project_id": work_project_id, **page}
        except MessageInvalid as exc:
            raise IntentInvalid(str(exc)) from None
        except MessageNotFound as exc:
            raise IntentNotFound(str(exc)) from None

    def work_project_search(self, principal: Principal, work_project_id: str, query: Mapping[str, str]) -> dict[str, Any]:
        """GET /api/v1/work-projects/<id>/messages/search?q=&limit=: the newest messages that contain the text."""
        self._wp_query(query, {"q", "limit"})
        self._readable_work_project(principal, work_project_id)
        try:
            found = ProjectMessages(self.db).search(work_project_id, query.get("q"), query.get("limit"))
            if isinstance(found.get("messages"), list):
                found = {**found, "messages": work_where.for_reader(found["messages"], bool(self.viewer(principal).admin))}
            return {"schema_version": SCHEMA_VERSION, "work_project_id": work_project_id, **found}
        except MessageInvalid as exc:
            raise IntentInvalid(str(exc)) from None

    def work_project_activity(self, principal: Principal, work_project_id: str, query: Mapping[str, str]) -> dict[str, Any]:
        """GET /api/v1/work-projects/<id>/activity[?detail=1] (FC-31.3, D-091): the agents working on the project's tasks, as this reader may see them (``project_activity``).  For members only, like every
        read here; a task the reader may not read is counted, never described.  A read snapshot: nothing is written, repaired or started."""
        from . import project_activity
        self._wp_query(query, {"detail"})
        self._readable_work_project(principal, work_project_id)
        try:
            detail = project_activity.parse_options(query)
        except ValueError as exc:
            raise IntentInvalid(str(exc)) from None
        return project_activity.build(self.db, work_project_id, self.reading(principal), detail=detail)

    def capabilities_deployment(self, principal: Principal) -> dict[str, Any]:
        """GET /api/v1/capabilities/deployment (FC-31.3, D-091): the capability registry C9 (``capability_registry``): what this deployment can do with files, images and skills, in words and data.  Any
        signed-in reader but a blocked one; a reader who is not an administrator sees no skill or connection that belongs to a project the reader may not read.  No query options; reading only: no
        model is called, no address contacted and nothing written."""
        from . import capability_registry
        viewer = self.viewer(principal)
        if viewer.blocked:
            raise IntentForbidden(request_authority.refusal(viewer, what="request", level="read"))
        everything = principal.auth_method in LOCAL_AUTH_METHODS or viewer.admin
        refusal = None if (principal.is_human and "work:submit" in principal.scopes) else capability_registry.UPLOAD_REFUSED_WORDS["credentials"]      # (the rule ``require_upload`` applies to a person)
        return capability_registry.build(record=self.admin.settings.current, loaded=lambda: self._lifecycle().loaded,
                                         route_configured=lambda: cloud_route_configured(self._controller(), self.run_service()),
                                         can_read=None if everything else (lambda project: viewer.can_read(project, None)), show_kinds=everything,
                                         directory_roots=self._grant_roots, upload_refusal=refusal, local_readers=self._local_picture_readers,
                                         writable_folders=self._writable_folders, writable_account=None if viewer.account is None else viewer.account.get("account_id"), writable_local=bool(viewer.is_local))

    def project_add_plan(self, principal: Principal, query: dict[str, str]) -> dict[str, Any]:
        """GET /api/v1/projects/add-plan?path=&credential_profile=&project_id= (PX1h-2c): the plan ``project.add`` checks, read only.  Judged and counted like the intent (project_add.read_plan)."""
        return self.project_add.plan_read(principal, query)

    def folder_check(self, principal: Principal, query: dict[str, str]) -> dict[str, Any]:
        """GET /api/v1/folders/check?path=<absolute path> (FC-37.13c2a, D-134): what importing the person's own folder would take, read only.  A person's sign-in with work:submit only (never automation); rule 2
        and the refusals of a plan are judged as for work.submit; one check at a time on this controller.  Nothing is imported, stored, audited or logged by name."""
        from . import folder_import
        from .work_plans import SCRATCH_DIRECTORY, _private_directory, plans_root
        if not (principal.is_human and "work:submit" in principal.scopes):
            raise IntentForbidden("Only a person signed in with permission to send work (the 'work:submit' scope) can check a folder, never an automated sign-in, because it is one person's own folder. Nothing was read.")
        if set(query) != {"path"}:
            raise IntentInvalid("Check a folder with ?path=<the absolute path of your folder>, and no other option.")
        folder = self._clean_folder_path(query["path"])
        viewer = self.viewer(principal)
        if not _FOLDER_CHECK.acquire(blocking=False):
            raise IntentUnavailable("Another folder check is running on this controller. Wait a moment, then check again. Nothing was read.")
        try:
            controller = self._controller()
            _private_directory(plans_root(controller.settings), create=True)      # (the plans' own folder is private; a check that came first must not leave it open to others, which would refuse the next plan)
            return folder_import.check_folder(controller, folder, controller.settings.writable_folders, viewer, scratch_root=plans_root(controller.settings) / SCRATCH_DIRECTORY)
        finally:
            _FOLDER_CHECK.release()

    @property
    def project_projector(self) -> ProjectProjector:
        cached = self.__dict__.get("_project_projector")
        if cached is None:
            cached = self.__dict__["_project_projector"] = ProjectProjector(self.db, _RequestFiles(self._requests), self._clock, extra_parts=self._projector_parts)
        return cached

    def run_projector(self) -> None:
        """Start a pass of the work-project projector when one is due (at most every five seconds, on its own thread).  Called by the serving loop; never raises and never waits."""
        try:
            self.project_projector.start_sweep()
        except Exception:  # noqa: BLE001 - a projection problem must never stop the controller loop
            LOG.warning("work project messages could not be projected")

    # ---- FC-22.2 (D-063): saved layouts of the Agent Map (FC-32.1b: and a person's sidebar folders)
    @staticmethod
    def _layout_target(target: str) -> None:
        if target not in ui_layouts.PAGES:
            raise IntentInvalid(f"The target of a layout change is the page: {', '.join(ui_layouts.PAGES)}.")

    def _v_layout_save(self, target: str, params: dict[str, Any]) -> None:
        self._layout_target(target)
        folders = target == ui_layouts.PAGE_FOLDERS
        _only(params, {"folders", "expected_version", "projects_open"} if folders else {"project", "positions", "expected_version"})
        try:
            ui_layouts.clean_project(params.get("project"))
            if ("folders" if folders else "positions") not in params or "expected_version" not in params:
                raise LayoutInvalid("A save needs " + ("folders" if folders else "positions") + " and expected_version (the version you last read; 0 when nothing is saved yet).")
            if folders:
                ui_layouts.clean_folders(params["folders"])
                if "projects_open" in params:
                    ui_layouts.clean_projects_open(params["projects_open"])      # (FC-32.1d: true or false, or left out)
            else:
                ui_layouts.clean_positions(params["positions"])
            ui_layouts.clean_expected_version(params["expected_version"])
        except LayoutInvalid as exc:
            raise IntentInvalid(str(exc)) from None

    def _v_layout_reset(self, target: str, params: dict[str, Any]) -> None:
        self._layout_target(target)
        _only(params, set() if target == ui_layouts.PAGE_FOLDERS else {"project"})
        try:
            ui_layouts.clean_project(params.get("project"))
        except LayoutInvalid as exc:
            raise IntentInvalid(str(exc)) from None

    def _f_layout(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return {"target": target, "project": params.get("project") or None}

    def _layout_owner(self, principal: Principal) -> str:
        """Whose layout this is: the person's account, else the signed-in principal.  Always worked out here, never taken from a request."""
        return ui_layouts.owner_of(principal.principal_id, self.viewer(principal).account)

    def _layout_project_refusal(self, principal: Principal, project: str) -> str | None:
        """The agent map's own rule for a project: one the reader may not read is "not known", exactly like one that does not exist (so a layout never confirms a project)."""
        if not project:
            return None
        reading = self.reading(principal)
        if (reading.sees_all or reading.project_ok(project)) and self.db.query("SELECT 1 FROM repositories WHERE repository_id=?", (project,)):
            return None
        return "That project is not known to you."

    def _layout_stale(self, principal: Principal, env: Mapping[str, Any]) -> IntentConflict | None:
        """A save based on an older version than the stored one is refused (409), before anything is written; judged again inside the save itself."""
        params, page = env["params"], env["target"]
        project, expected = ui_layouts.clean_project(params.get("project")), params["expected_version"]
        current = self.ui_layouts.current_version(self._layout_owner(principal), project, page)
        if current != expected:
            words = ui_layouts.FOLDER_STALE_WORDS if page == ui_layouts.PAGE_FOLDERS else ui_layouts.STALE_WORDS
            return IntentConflict(f"{words} (The saved layout is at version {current}; your save was based on version {expected}.)")
        return None

    def _folder_readable(self, principal: Principal) -> Callable[[list[str]], set[str]]:
        """Which of the work project ids a person's folders name this person may read now (the folders grant nothing and confirm nothing)."""
        viewer = self.viewer(principal)
        return lambda ids: self.work_projects.readable_among(viewer, ids)

    def _x_layout_save(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        try:
            if target == ui_layouts.PAGE_FOLDERS:
                return self.ui_layouts.save_folders(self._layout_owner(principal), params["folders"], params["expected_version"], actor=principal.principal_id, readable=self._folder_readable(principal),
                                                    archived=self.work_projects.archived_among, projects_open=params.get("projects_open"))
            return self.ui_layouts.save(self._layout_owner(principal), ui_layouts.clean_project(params.get("project")), target, params["positions"], params["expected_version"], actor=principal.principal_id)
        except (LayoutStale, LayoutInvalid) as exc:
            raise ConductorError(str(exc)) from None

    def _x_layout_reset(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.ui_layouts.reset(self._layout_owner(principal), ui_layouts.clean_project(params.get("project")), target, actor=principal.principal_id)

    def ui_layout(self, principal: Principal, query: Mapping[str, str]) -> dict[str, Any]:
        """GET /api/v1/ui-layouts?page=agent-map&project= (FC-22.2): the reader's own saved layout and its version, or an empty layout at version 0.  The owner is the signed-in person; a project
        the reader may not read is "not known".  ``page=sidebar-folders`` (FC-32.1b) answers the reader's own folders, without any project the reader cannot read now."""
        if not principal.is_human or principal.auth_method == "emergency":
            raise IntentForbidden(LAYOUT_PEOPLE_ONLY)
        viewer = self.viewer(principal)
        if viewer.blocked:
            raise IntentForbidden(request_authority.refusal(viewer, what="request", level="read"))
        unknown = sorted(set(query) - {"page", "project"})
        if unknown or "page" not in query:
            raise IntentInvalid("Ask for a layout with ?page=agent-map and, optionally, &project=<repository id> (leave it empty for all projects).")
        try:
            page = ui_layouts.clean_page(query["page"])
            project = ui_layouts.clean_project(query.get("project"))
        except LayoutInvalid as exc:
            raise IntentInvalid(str(exc)) from exc
        if page == ui_layouts.PAGE_FOLDERS:
            if project:
                raise IntentInvalid("A person's folders are not kept for one repository: ask for ?page=sidebar-folders without a project.")
            return self.ui_layouts.read_folders(ui_layouts.owner_of(principal.principal_id, viewer.account), self._folder_readable(principal))
        refusal = self._layout_project_refusal(principal, project)
        if refusal is not None:
            raise IntentNotFound(refusal)
        return self.ui_layouts.read(ui_layouts.owner_of(principal.principal_id, viewer.account), project, page)

    # ---- FC-21.1 (D-059): pre-approved plan templates for an automation principal
    @staticmethod
    def _plan_template_target(intent_type: str, target: str) -> None:
        if intent_type == "plan_template.set":
            if target != PLAN_TEMPLATE_NEW and not PLAN_TEMPLATE_ID.fullmatch(target):
                raise IntentInvalid("The target of plan_template.set is 'new' (a new template) or the id of the template to change, such as pt-0123456789abcdef.")
        elif not PLAN_TEMPLATE_ID.fullmatch(target):
            raise IntentInvalid("The target of plan_template.revoke is the id of the template, such as pt-0123456789abcdef.")

    def _plan_template_spec(self, params: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(params.get("spec"), dict):
            raise IntentInvalid("params.spec must be the template specification (an object with principal_id, target, risk_ceiling, write_scope, required_checks, max_tier, max_tasks, expires_at and description).")
        try:
            return validate_spec(params["spec"], self._now())
        except PlanTemplateInvalid as exc:
            raise IntentInvalid(str(exc)) from None

    def _v_plan_template_set(self, target: str, params: dict[str, Any]) -> None:
        self._plan_template_target("plan_template.set", target)
        _only(params, {"spec", "actor"})
        self._plan_template_spec(params)

    def _v_plan_template_revoke(self, target: str, params: dict[str, Any]) -> None:
        self._plan_template_target("plan_template.revoke", target)
        _only(params, {"reason", "actor"})
        try:
            clean_reason(params.get("reason"))
        except PlanTemplateInvalid as exc:
            raise IntentInvalid(str(exc)) from None

    def _f_plan_template_set(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        self._plan_template_target("plan_template.set", target)
        return self.plan_templates.facts(target, self._plan_template_spec(params))

    def _f_plan_template_revoke(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        self._plan_template_target("plan_template.revoke", target)
        return self.plan_templates.revoke_facts(target)

    def _x_plan_template_set(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        message = self._plan_template_refusal(principal, "plan_template.set", target, params)      # (judged again under the execution lock, from the stored template as it is now)
        if message is not None:
            raise PlanTemplateError(message)
        spec = self._plan_template_spec(params)
        viewer = self.viewer(principal)
        account_id = None if viewer.account is None else str(viewer.account["account_id"])
        done = self.plan_templates.set(target, spec, principal_id=principal.principal_id, account_id=account_id, intent_id=CURRENT_INTENT_ID.get())
        return {**done, "message": f"Plan template {done['template_id']} version {done['version']} is confirmed for {done['principal_id']}. It stays in force until {done['expires_at']}, or until it is revoked."}

    def _x_plan_template_revoke(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        message = self._plan_template_refusal(principal, "plan_template.revoke", target, params)
        if message is not None:
            raise PlanTemplateError(message)
        return self.plan_templates.revoke(target, params["reason"], actor=principal.principal_id, intent_id=CURRENT_INTENT_ID.get())

    def _plan_template_refusal(self, principal: Principal, intent_type: str, target: str, params: Mapping[str, Any]) -> str | None:
        """The plain reason this principal may not set or revoke this plan template, or ``None`` (FC-21.1, D-059).  A template is a grant of authority, so both need the approve level:

        * a person only: automation cannot confirm or undo a template, even holding ``work:submit``; the emergency administrator makes admin changes only; a disabled account does nothing;
        * ``plan_template.set``: approve on the repository, or on every member of the group, the request names, and also on the previous version's target when the target changes;
        * ``plan_template.revoke``: approve on the STORED template's target (every member of its group as it was confirmed);
        * an administrator account and the workstation hold approve everywhere (the rest of the checks, such as a missing target, are the store's plain words);
        * a target that does not exist, or that the person cannot read, is refused as "not shared with you, or it does not exist", so a refusal says nothing of what exists."""
        if intent_type not in {"plan_template.set", "plan_template.revoke"}:
            return request_authority.not_shared("request")
        if principal.auth_method == "emergency":
            return "The emergency administrator can make admin changes only and cannot confirm or revoke a plan template. Do it from a person's device, or at the workstation (forgecommand plan-template)."
        if not principal.is_human:
            return ("Only a person can confirm or revoke a plan template, and this is an automation token. A template is the one decision a person makes so that automation can submit bounded work; "
                    "automation cannot make or undo it. Nothing was done. Ask a person with the approve level on the project.")
        viewer = self.viewer(principal)
        if viewer.blocked:
            return request_authority.refusal(viewer, what="plan template", level="approve")
        if viewer.acts_all:
            return None
        needed: set[str] = set()
        if intent_type == "plan_template.set":
            try:
                kind, target_id = target_of(self._plan_template_spec(params))
            except IntentInvalid:
                return None          # (an unacceptable request is refused by its own validation, in its own words)
            needed.update(self.plan_templates.members_of(kind, target_id))
            previous = None if target == PLAN_TEMPLATE_NEW else self.plan_templates.latest(target)
            if target != PLAN_TEMPLATE_NEW and previous is None:
                return request_authority.not_shared("plan template")
            if previous is not None and (str(previous["target_kind"]), str(previous["target_id"])) != (kind, target_id):
                needed.update(json.loads(str(previous["member_ids_json"])))
        else:
            previous = self.plan_templates.latest(target)
            if previous is None:
                return request_authority.not_shared("plan template")
            needed.update(json.loads(str(previous["member_ids_json"])))
        if not needed:
            return request_authority.not_shared("project")
        group = request_authority.GroupProject(tuple(sorted(needed)))
        lacking = viewer.lacking(group, request_authority.APPROVE)
        if not lacking:
            return None
        if viewer.account is not None and not any(viewer.can_read(member, None) for member in lacking):
            return request_authority.not_shared("project")
        if len(needed) == 1:
            return request_authority.refusal(viewer, what="plan template", level="approve", project=next(iter(needed)))
        return request_authority.group_refusal(viewer, what="plan template", level="approve", members=sorted(needed))

    def _plan_template_preview(self, principal: Principal | None, intent_type: str, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """What a person is shown before confirming (or revoking) a plan template: in words, with the digest of the state it was judged against."""
        spec = self._spec(intent_type)
        spec.validate(target, params)
        if principal is not None:
            if principal.is_human and spec.scope not in principal.scopes:
                raise IntentForbidden("This sign-in cannot confirm or revoke plan templates. A person signed in on a device with the full set of actions can.")
            message = self._plan_template_refusal(principal, intent_type, target, params)
            if message is not None:
                raise IntentForbidden(message)
        reading = self.precondition(intent_type, target, params, principal=principal)
        described = (self.plan_templates.preview_set(target, self._plan_template_spec(params)) if intent_type == "plan_template.set"
                     else self.plan_templates.preview_revoke(target, params.get("reason")))
        return {"schema_version": SCHEMA_VERSION, "intent_type": intent_type, "target": target, "precondition_digest": reading["precondition_digest"], "preview": described}

    @staticmethod
    def _admin_validate(change: admin_module.AdminIntent) -> Callable[[str, dict[str, Any]], None]:
        def validate(target: str, params: dict[str, Any]) -> None:
            try:
                change.validate(target, params)
            except admin_module.AdminInvalid as exc:
                raise IntentInvalid(str(exc)) from None
        return validate

    @staticmethod
    def _admin_facts(change: admin_module.AdminIntent) -> Callable[[str, dict[str, Any]], dict[str, Any]]:
        return change.facts

    @staticmethod
    def _admin_execute(change: admin_module.AdminIntent) -> Callable[[Principal, str, dict[str, Any]], dict[str, Any]]:
        return change.execute

    def _v_session(self, target: str, params: dict[str, Any]) -> None:
        if target != "session":
            raise IntentInvalid("The target of this intent is 'session'.")
        _only(params, {"actor", "step_up"})      # M6-AUTH: step_up only on admin.session.start (admin.session.end shares this check and refuses it in its own executor)

    def _f_session(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        principal = getattr(self._local, "principal", None)
        live = principal is not None and self.admin_sessions.peek(principal.token_id)   # a pure read: facts are computed inside the pipeline's transaction
        return {"session_active": live, "device": None if principal is None else principal.principal_id}

    # ---- environments in the app (FC-PX-9 W1)
    @staticmethod
    def _env_valid(check: Callable[[str, Mapping[str, Any]], None], target: str, params: dict[str, Any]) -> None:
        try:
            check(target, params)
        except environment_app.EnvironmentInputError as exc:
            raise IntentInvalid(str(exc)) from None

    def _v_env_draft(self, target: str, params: dict[str, Any]) -> None:
        self._env_valid(environment_app.validate_draft, target, params)

    def _v_env_edit(self, target: str, params: dict[str, Any]) -> None:
        self._env_valid(environment_app.validate_edit, target, params)

    @staticmethod
    def _f_env_draft(target: str, params: dict[str, Any]) -> dict[str, Any]:
        return {"drafts_from": "registered repository ids"}      # (independent of the request, so a page can ask for the digest without sending the ids; drafting changes nothing to bind to)

    @staticmethod
    def _f_env_edit(target: str, params: dict[str, Any]) -> dict[str, Any]:
        return {"preview_id": target[:128]}      # (the preview itself is never part of the facts: it is large and holds checkout paths)

    def _v_env_confirm(self, target: str, params: dict[str, Any]) -> None:
        self._env_valid(environment_requests.validate_confirm, target, params)

    def _v_env_execute(self, target: str, params: dict[str, Any]) -> None:
        self._env_valid(environment_requests.validate_execute, target, params)

    def _v_env_advance(self, target: str, params: dict[str, Any]) -> None:
        self._env_valid(environment_requests.validate_advance, target, params)

    @staticmethod
    def _f_env_confirm(target: str, params: dict[str, Any]) -> dict[str, Any]:
        return {"preview_digest": target[:64]}      # (the preview body is never part of the facts)

    @staticmethod
    def _f_env_execute(target: str, params: dict[str, Any]) -> dict[str, Any]:
        return {"saga_id": target[:128]}

    @staticmethod
    def _f_env_advance(target: str, params: dict[str, Any]) -> dict[str, Any]:
        return {"execution_id": target[:80]}

    def _env_account(self, principal: Principal) -> str | None:
        viewer = self.viewer(principal)
        account = viewer.account
        return None if account is None else str(account["account_id"])

    def _x_env_confirm(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """O5: the step-up proof (purpose environment.confirm, target the 64-character preview digest) is spent first, before any checkout is read."""
        actor = self._ledger_actor(principal, params)
        account_id = self._env_account(principal)
        if account_id is None:
            raise IntentForbidden("This device does not belong to a person's account, so it cannot confirm an environment. Sign in with your account. Nothing was confirmed.")
        self._consume_step_up(principal, step_up_module.ENVIRONMENT_CONFIRM, target, params, {"account_id": account_id})
        return environment_requests.confirm(self._controller(), params, actor=actor)

    def _x_env_execute(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:  # noqa: ARG002 - the dispatcher's signature; the saga id is in params and validated equal to the target
        return environment_requests.execute(self._controller(), params, actor=self._ledger_actor(principal, params))

    def _x_env_advance(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:  # noqa: ARG002 - the dispatcher's signature; the execution id is in params and validated equal to the target
        return environment_requests.advance_request(self._controller(), params, actor=self._ledger_actor(principal, params), account_id=self._env_account(principal))

    def _x_env_withdraw(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:  # noqa: ARG002 - the dispatcher's signature; the execution id is in params and validated equal to the target
        return environment_requests.withdraw(self._controller(), params, actor=self._ledger_actor(principal, params))

    def _x_env_draft(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:  # noqa: ARG002 - the intent dispatcher's signature; the admin session is checked before dispatch and the draft names no target
        return environment_app.draft(self._controller(), params)

    def _x_env_edit(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:  # noqa: ARG002 - the intent dispatcher's signature; the admin session is checked before dispatch and the draft names no target
        return environment_app.edit(self._controller(), params)

    def environment_repositories(self, principal: Principal) -> dict[str, Any]:
        """GET /api/v1/environments/repositories (FC-PX-9 D7c): the registered repositories and whether each checkout can be drafted now.  An administrator's read; no host path."""
        self._environment_reader(principal)
        return {"schema_version": SCHEMA_VERSION, **environment_app.repository_choices(self._controller())}

    def environment_waiting(self, execution_id: str) -> dict[str, dict[str, Any]]:
        """FC-PX-9 D7b: why each queued part of an execution waits now (live).  Called only after the route's administrator-only check."""
        return environment_app.waiting_notes(self._controller(), execution_id)

    def _environment_reader(self, principal: Principal) -> None:
        if not self.reading(principal).sees_all:
            raise IntentForbidden(visibility.ADMIN_ONLY_WORDS)

    def _x_session_start(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        if principal.auth_method != "token" or not principal.token_id:
            return {"session": None, "note": "The workstation command line is an administrator without a session, so there is nothing to start."}
        account = acc.account_of_principal(self.db, principal.principal_id)
        if account is None:
            raise admin_module.AdminError("This device does not belong to an account any more, so no session was started.")
        if "step_up" in params:      # M6-AUTH (ECO-D-188 A): the proof is spent first; it was earned with this account's password or authenticator, for this session
            proof = self._consume_step_up(principal, step_up_module.ADMIN_SESSION, step_up_module.ADMIN_SESSION_TARGET, params, {"account_id": account["account_id"]})
        else:
            need, words = self._session_start_need(principal, account)
            if need != "provider":
                raise IntentForbidden(words)
            proof = {"reauthenticated_by": "identity provider sign-in", "step_up_id": None}
        return {"session": self.admin_sessions.start(token_id=principal.token_id, device=principal.principal_id, account=account), "reauthenticated_by": proof["reauthenticated_by"]}

    def _session_start_need_for(self, principal: Principal) -> tuple[str, str]:
        """The preview's view of ``_session_start_need``: only a person's device on the signed-in listener is asked for a proof (the workstation has no session to start)."""
        if principal.auth_method != "token" or not principal.token_id:
            return "none", ""
        account = acc.account_of_principal(self.db, principal.principal_id)
        return ("none", "") if account is None else self._session_start_need(principal, account)

    def _session_start_need(self, principal: Principal, account: Mapping[str, Any]) -> tuple[str, str]:
        """M6-AUTH: what starting an admin session from the web needs from this account: ``("step_up", words)`` (a password or authenticator proof; the words say it is missing),
        ``("provider", "")`` (an account with neither factor that signed in through the identity provider in the last few minutes: that sign-in is the proof), or ``("fallback", words)``
        (neither: the words name what the person can do instead)."""
        has_password, has_authenticator = step_up_module.factors_of(self.db, str(account["account_id"]))
        if step_up_module.method_of(has_password, has_authenticator) is not None:
            return "step_up", step_up_module.ADMIN_SESSION_MISSING
        provider = self.oidc.public()
        if provider.get("configured") and self._fresh_provider_sign_in(principal):
            return "provider", ""
        return "fallback", step_up_module.admin_session_no_factor(str(account["name"]), (provider.get("label") or "your identity provider") if provider.get("configured") else None)

    def _fresh_provider_sign_in(self, principal: Principal) -> bool:
        """True when this request comes from a sign-in through the identity provider made in the last few minutes (``step_up.FRESH_PROVIDER_SIGN_IN_SECONDS``)."""
        token_id = str(principal.token_id or "")
        if principal.via != "session" or not token_id.startswith(cred.SESSION_TOKEN_PREFIX):
            return False
        rows = self.db.query("SELECT created_at FROM password_sessions WHERE session_id=? AND method='oidc' AND ended_at IS NULL", (token_id[len(cred.SESSION_TOKEN_PREFIX):],))
        if not rows:
            return False
        try:
            created = datetime.fromisoformat(str(rows[0]["created_at"])).astimezone(UTC)
        except (TypeError, ValueError):
            return False
        return 0 <= (self._now() - created).total_seconds() <= step_up_module.FRESH_PROVIDER_SIGN_IN_SECONDS

    def _x_session_end(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        if principal.auth_method == "emergency":
            return {"ended": bool(principal.token_id and self.emergency.end_key(principal.token_id))}
        if principal.auth_method != "token" or not principal.token_id:
            return {"ended": False}
        return {"ended": self.admin_sessions.end(principal.token_id, "it was ended by the administrator")}

    # ---- a person's own account (Stage 17a.4)
    @staticmethod
    def _secret_text(params: Mapping[str, Any], key: str, *, limit: int = 300) -> str:
        value = params.get(key)
        if not isinstance(value, str) or not value or len(value) > limit:
            raise IntentInvalid(f"params.{key} is required: text of at most {limit} characters.")
        return value

    @staticmethod
    def _self_target(target: str, expected: str) -> None:
        if target != expected:
            raise IntentInvalid(f"The target of this intent is '{expected}'.")

    def _v_password_change(self, target: str, params: dict[str, Any]) -> None:
        self._self_target(target, "password")
        _only(params, {"current_password", "new_password", "actor"})
        self._secret_text(params, "current_password")
        self._secret_text(params, "new_password")

    def _v_auth_password(self, target: str, params: dict[str, Any]) -> None:
        self._self_target(target, "authenticator")
        _only(params, {"password", "actor"})
        self._secret_text(params, "password")

    def _v_auth_confirm(self, target: str, params: dict[str, Any]) -> None:
        self._self_target(target, "authenticator")
        _only(params, {"code", "actor"})
        self._secret_text(params, "code", limit=20)

    def _v_session_end(self, target: str, params: dict[str, Any]) -> None:
        if not cred.SESSION_ID.fullmatch(target):
            raise IntentInvalid("The target of this intent is a sign-in session id: 16 lowercase hex characters (the account page fills it in).")
        _only(params, {"actor"})

    def _v_sessions_others(self, target: str, params: dict[str, Any]) -> None:
        self._self_target(target, "others")
        _only(params, {"actor"})

    def _own_account(self) -> dict[str, Any] | None:
        principal = getattr(self._local, "principal", None)
        return None if principal is None else acc.account_of_principal(self.db, principal.principal_id)

    def _f_self_account(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        account = self._own_account()
        if account is None:
            return {"account": None}
        status = self.credentials.status_of(account["account_id"])
        return {"account": account["account_id"], "has_password": status["has_password"], "password_set_at": status["password_set_at"], "authenticator": status["authenticator"]}

    def _f_self_sessions(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        account = self._own_account()
        if account is None:
            return {"account": None}
        return {"account": account["account_id"], "sessions": sorted(item["session_id"] for item in self.credentials.sessions_of(account["account_id"]))}

    def _self_account(self, principal: Principal) -> dict[str, Any]:
        account = acc.account_of_principal(self.db, principal.principal_id)
        if account is None or account["state"] != "active":
            raise acc.AccountError("This device does not belong to an active account, so there is no account to change. An administrator can attach it at the workstation. Nothing was changed.")
        return account

    def _guarded(self, principal: Principal, material: str, call: Callable[[dict[str, Any]], dict[str, Any]]) -> dict[str, Any]:
        """Run a change that needs a password or code.  A wrong one counts like a wrong sign-in (per address and per account, waits grow), so a stolen sign-in cannot be used to
        guess the password."""
        account = self._self_account(principal)
        name = str(account["name"])
        source = str(getattr(self._local, "source", None) or "unknown")
        with self._one_at_a_time(name):   # the account's wait is enforced before the password or code is looked at, and one check runs at a time (F-063)
            seconds = self._account_wait(source, name)      # (this address's own wait for the account, or the account-wide one)
            if seconds:
                raise self._wait_error(seconds)
            try:
                answer = call(account)
                self._account_succeeded(name, source)
                return answer
            except cred.WrongCredentials as exc:
                key = hashlib.sha256((name + "\0" + material).encode("utf-8", "replace")).hexdigest()[:16]
                raise self._password_failed(source, name, exc, key, what="a wrong password or code was sent from a signed-in account") from None
            except cred.KeyUnavailable as exc:
                LOG.warning("an authenticator change was refused: %s", exc)
                raise acc.AccountError(cred.KEY_PUBLIC_WORDS + " Nothing was changed.") from None

    # ---- FC-25.2 (D-086): step-up re-authentication, the offers and the key names the skills page needs
    def _audit_step_up(self, principal: Principal, event_type: str, reason: str, details: Mapping[str, Any], outcome_class: str) -> None:
        """One audit row about a step-up (never the password, the code or the proof)."""
        try:
            with self.db.transaction() as connection:
                self.db.audit(connection, actor=principal.principal_id, event_type=event_type, reason=reason, controller_version=__version__, policy_version="step-up-1",
                              details={**details, "auth_method": principal.auth_method, **self._source()}, correlation={"outcome_class": outcome_class})
        except Exception:  # noqa: BLE001 - recording must never change the answer
            LOG.warning("a step-up could not be recorded")

    def step_up(self, principal: Principal, data: Any, *, address: str) -> dict[str, Any]:
        """POST /api/v1/step-up: the signed-in account proves it is present for ONE approval (``skills.approve_command`` of one skill) with its own password and/or authenticator code.  Returns a single-use
        proof, once, that lasts 2 minutes and is bound to this session, this account, the purpose and the skill.  A wrong password or code counts like a wrong sign-in (per address and per account, the
        waits grow; ``_password_failed``) and one check runs at a time per account.  Success and failure are both audited, never with the password, the code or the proof."""
        publication = step_up_module.purpose_of(data) == step_up_module.PUBLICATION
        environment = step_up_module.purpose_of(data) == step_up_module.ENVIRONMENT_CONFIRM
        adapter = step_up_module.purpose_of(data) == step_up_module.ADAPTER_ENABLE
        plan_release = step_up_module.purpose_of(data) == step_up_module.PLAN_RELEASE
        set_check = step_up_module.purpose_of(data) == step_up_module.POLICY_SET_CHECK
        set_gate = step_up_module.purpose_of(data) in {step_up_module.POLICY_SET_GATE, step_up_module.POLICY_SET_PROFILE}
        gate_command = step_up_module.PROFILE_WORKSTATION if step_up_module.purpose_of(data) == step_up_module.POLICY_SET_PROFILE else step_up_module.GATE_WORKSTATION
        finalize = step_up_module.purpose_of(data) == step_up_module.TASK_FINALIZE
        admin_session = step_up_module.purpose_of(data) == step_up_module.ADMIN_SESSION
        if (not principal.is_human or principal.auth_method in LOCAL_AUTH_METHODS or principal.auth_method == "emergency" or not principal.token_id):
            if admin_session:
                raise IntentForbidden("A step-up confirms a signed-in person. The workstation command line is an administrator without a session, so it has none to start, and automation and "
                                      "the emergency administrator cannot start an admin session. Nothing was checked.")
            if finalize:
                raise IntentForbidden("A step-up confirms a signed-in person. The workstation command line needs none (" + step_up_module.TASK_FINALIZE_WORKSTATION + "), and automation and the emergency administrator cannot finish a result. Nothing was checked.")
            if set_gate:
                raise IntentForbidden("A step-up confirms a signed-in person. The workstation command line needs none (" + gate_command + "), and automation and the emergency administrator "
                                      "cannot weaken an assessment gate from the web. Nothing was checked.")
            if set_check:
                raise IntentForbidden("A step-up confirms a signed-in person. The workstation command line needs none (" + step_up_module.POLICY_WORKSTATION + "), and automation and the emergency administrator "
                                      "cannot change the check catalog from the web. Nothing was checked.")
            if plan_release:
                raise IntentForbidden("A step-up confirms a signed-in person. The workstation command line needs none (" + step_up_module.PLAN_RELEASE_WORKSTATION + "), and automation and the emergency administrator "
                                      "cannot release a high-risk plan. Nothing was checked.")
            if adapter:
                raise IntentForbidden("A step-up confirms a signed-in person. The workstation command line needs none (" + step_up_module.ADAPTER_WORKSTATION + "), and automation and the emergency administrator cannot turn on or restart an adapter. Nothing was checked.")
            if environment:
                raise IntentForbidden("A step-up confirms a signed-in person. The workstation command line needs none for a preview made there (" + step_up_module.ENVIRONMENT_WORKSTATION + "), and automation and the emergency administrator cannot confirm an environment. Nothing was checked.")
            if publication:
                raise IntentForbidden("A step-up confirms a signed-in person. The workstation command line needs none (" + step_up_module.PUBLICATION_WORKSTATION + "), and automation and the emergency administrator cannot approve a publication. Nothing was checked.")
            raise IntentForbidden("A step-up confirms a signed-in person. The workstation command line needs none (forgecommand skill approve-command), and automation and the emergency administrator cannot approve scripts. Nothing was checked.")
        if admin_session:      # M6-AUTH (ECO-D-188 A): starting an admin session needs an administrator account whose device may start one; an account with neither factor is told what to do instead
            viewer = self.viewer(principal)
            if viewer.blocked:
                raise IntentForbidden(request_authority.refusal(viewer, what="request", level="admin"))
            message = self.admin_refusal(principal, need_session=False)
            if message is not None or viewer.account is None:
                raise IntentForbidden(message or "This device does not belong to an administrator account, so there is no admin session to start. Nothing was checked.")
            need, words = self._session_start_need(principal, viewer.account)
            if need != "step_up":
                raise IntentForbidden(words or "This sign-in through the identity provider is fresh, so starting the admin session needs no password or code. Nothing was checked.")
        elif environment:      # FC-PX-9 (D4): confirming an environment needs a live administrator account on a signed-in device
            viewer = self.viewer(principal)
            if viewer.blocked:
                raise IntentForbidden(request_authority.refusal(viewer, what="request", level="admin"))
            if viewer.account is None or not viewer.admin:
                raise IntentForbidden("Only a signed-in administrator can confirm an environment, so there is nothing to confirm here. Sign in with an administrator account, "
                                      f"or ask an administrator to draft the plan and confirm it. {step_up_module.ENVIRONMENT_COMMAND_LIMIT} Nothing was checked.")
        elif set_gate:      # PX-6a: weakening an assessment gate from the Admin page needs a live administrator session on an account that has a password or authenticator
            viewer = self.viewer(principal)
            if viewer.blocked:
                raise IntentForbidden(request_authority.refusal(viewer, what="request", level="admin"))
            message = None if viewer.account is None or not viewer.admin else self.admin_refusal(principal, need_session=True)
            if viewer.account is None or not viewer.admin or message is not None:
                raise IntentForbidden("Only an administrator signed in on the Admin page can confirm a change that weakens an assessment gate, so there is nothing to confirm. "
                                      + (message or "Sign in with an administrator account and start an admin session.") + f" Or make the change at the workstation command line ({gate_command}). Nothing was checked.")
        elif plan_release:      # ECO-D-242: releasing a template-confirmed high-risk plan from the web needs a live administrator session on an account that has a password or authenticator (the factors are looked at below)
            viewer = self.viewer(principal)
            if viewer.blocked:
                raise IntentForbidden(request_authority.refusal(viewer, what="request", level="admin"))
            message = None if viewer.account is None or not viewer.admin else self.admin_refusal(principal, need_session=True)
            if viewer.account is None or not viewer.admin or message is not None:
                raise IntentForbidden("Only an administrator signed in with a live admin session can release a high-risk plan, so there is nothing to confirm. "
                                      + (message or "Sign in with an administrator account and start an admin session.") + f" Or release it at the workstation command line ({step_up_module.PLAN_RELEASE_WORKSTATION}). Nothing was checked.")
        elif set_check:      # P8-04 b1b: the check catalog from the Admin page needs a live administrator session on an account that has a password or authenticator (the factors are looked at below)
            viewer = self.viewer(principal)
            if viewer.blocked:
                raise IntentForbidden(request_authority.refusal(viewer, what="request", level="admin"))
            message = None if viewer.account is None or not viewer.admin else self.admin_refusal(principal, need_session=True)
            if viewer.account is None or not viewer.admin or message is not None:
                raise IntentForbidden("Only an administrator signed in on the Admin page can confirm a change to the check catalog, so there is nothing to confirm. "
                                      + (message or "Sign in with an administrator account and start an admin session") + f" Or make the change at the workstation command line ({step_up_module.POLICY_WORKSTATION}). Nothing was checked.")
        elif adapter:      # PX-1f (F2): turning on an adapter needs adapter:lifecycle and an active account; from a session, an administrator's (the skills registry's operator rule does not apply)
            if "adapter:lifecycle" not in principal.scopes:
                raise IntentForbidden("This sign-in cannot turn on or restart an adapter, so there is nothing to confirm. A person signed in as an administrator on a device with the full set of actions can; a read-only sign-in cannot. "
                                      f"The workstation can use its command line ({step_up_module.ADAPTER_WORKSTATION}). Nothing was checked.")
            if not self._adapter_principal_known(principal):
                raise IntentForbidden(adapter_web_module.SIGN_IN_WORDS)      # PX-1f-1 (S7): an unknown kind of sign-in is not asked for a proof
            viewer = self.viewer(principal)
            if viewer.blocked:
                raise IntentForbidden(request_authority.refusal(viewer, what="request", level="admin"))
            if principal.via == "session" and self._adapter_session_refusal(principal) is not None:
                raise IntentForbidden(adapter_web_module.ADMIN_WORDS)
            if viewer.account is None or not viewer.operator:
                raise IntentForbidden("This device does not belong to a person's account, so it cannot confirm turning on or restarting an adapter. Sign in with an administrator account, or use the workstation command line "
                                      f"({step_up_module.ADAPTER_WORKSTATION}). Nothing was checked.")
        elif finalize:      # PX-1i (I4): finishing a result needs task:review and an active account (the approve level on the task's project is judged when the finish is sent, before any proof is spent)
            if "task:review" not in principal.scopes:
                raise IntentForbidden("This sign-in cannot finish a result, so there is nothing to confirm. A person signed in on a device with the full set of actions can; a read-only sign-in cannot. "
                                      f"The workstation can finish it at its command line ({step_up_module.TASK_FINALIZE_WORKSTATION}). Nothing was checked.")
            viewer = self.viewer(principal)
            if viewer.blocked:
                raise IntentForbidden(request_authority.refusal(viewer, what="request", level="approve"))
            if viewer.account is None:
                raise IntentForbidden("This device does not belong to a person's account, so it cannot confirm finishing a result. Sign in with your account, or finish it at the workstation command line "
                                      f"({step_up_module.TASK_FINALIZE_WORKSTATION}). Nothing was checked.")
        elif publication:      # PX-1g (G2): the publication approval needs the publication right and an active account; the skills registry's operator rule does not apply
            if "publication:approve" not in principal.scopes:
                raise IntentForbidden("This sign-in cannot approve a publication, so there is nothing to confirm. A person signed in on a device with the full set of actions can; a read-only sign-in cannot. "
                                      f"The workstation can approve at its command line ({step_up_module.PUBLICATION_WORKSTATION}). Nothing was checked.")
            viewer = self.viewer(principal)
            if viewer.blocked:
                raise IntentForbidden(request_authority.refusal(viewer, what="request", level="approve"))
            if viewer.account is None:
                raise IntentForbidden("This device does not belong to a person's account, so it cannot confirm a publication approval. Sign in with your account, or approve at the workstation command line "
                                      f"({step_up_module.PUBLICATION_WORKSTATION}). Nothing was checked.")
        else:
            if REGISTRY_SCOPE not in principal.scopes:
                raise IntentForbidden("This sign-in cannot change the skill and tool-server registry, so there is nothing to confirm. A person signed in on a device with the full set of actions can. Nothing was checked.")
            viewer = self.viewer(principal)
            if viewer.blocked:
                raise IntentForbidden(request_authority.refusal(viewer, what="request", level="edit"))
            message = self._operator_refusal(principal, viewer)
            if message is not None or viewer.account is None:
                raise IntentForbidden(message or "This device does not belong to an operator account, so nothing was checked.")
        account = viewer.account
        account_id, name = str(account["account_id"]), str(account["name"])
        has_password, has_authenticator = step_up_module.factors_of(self.db, account_id)
        method = step_up_module.method_of(has_password, has_authenticator)
        if method is None:
            raise IntentForbidden(step_up_module.RULES[step_up_module.purpose_of(data)].no_factor)
        try:
            purpose, target, password, code = step_up_module.check_fields(data, has_password=has_password, has_authenticator=has_authenticator)
        except ValueError as exc:
            raise IntentInvalid(str(exc)) from None
        if purpose == step_up_module.SKILLS and not skill_store_module.ENTRY_ID.fullmatch(target):
            raise IntentInvalid("target is the skill's id: 1 to 48 lowercase letters, digits or hyphens. Nothing was checked.")
        client = str(address)[:64]
        key = hashlib.sha256((name + "\0" + (password or "") + "\0" + (code or "")).encode("utf-8", "replace")).hexdigest()[:16]
        facts = {"account_id": account_id, "account_name": name, "role": str(account["role"]), "purpose": purpose, "target": target, "method": method}
        with self._one_at_a_time(name):
            seconds = self._client_waits(client, name)      # (the waits are enforced before the password or code is looked at)
            if seconds:
                raise self._wait_error(seconds)
            try:
                if has_password:
                    self.credentials.verify_current(account_id, password)
                if has_authenticator:
                    self.credentials.verify_authenticator_code(account_id, code)
                self._account_succeeded(name, client)
            except cred.WrongCredentials as exc:
                self._audit_step_up(principal, "STEP_UP_REFUSED", "a wrong password or code was sent to confirm an approval", facts, "DENIED")
                raise self._password_failed(client, name, exc, key, what="a wrong password or code was sent to confirm an approval") from None
            except (cred.KeyUnavailable, cred.SignInUnavailable, cred.CodeNeeded) as exc:
                LOG.warning("a step-up could not be checked: %s", type(exc).__name__)
                raise IntentUnavailable(cred.KEY_PUBLIC_WORDS + " Nothing was approved.") from None
        proof, record = self.step_ups.issue(session=str(principal.token_id), account_id=account_id, purpose=purpose, target=target, method=method)
        self._audit_step_up(principal, "STEP_UP_GRANTED", "an account confirmed an approval with its own password or code", {**facts, "step_up_id": record.step_up_id, "expires_at": _iso(record.expires_at)}, "SUCCEEDED")
        return {"schema_version": SCHEMA_VERSION, "step_up": {"proof": proof, "purpose": purpose, "target": target, "method": method, "expires_at": _iso(record.expires_at),
                                                             "expires_in_seconds": step_up_module.TTL_SECONDS,
                                                             "note": step_up_module.RULES[purpose].note}}

    def _registry_reader(self, principal: Principal) -> Any:
        """The viewer of an operator who may read the registry's offers and key names, or ``IntentForbidden``: the workstation, or an active operator or administrator account."""
        viewer = self.viewer(principal)
        if viewer.blocked or not principal.is_human or principal.auth_method == "emergency" or (principal.auth_method not in LOCAL_AUTH_METHODS and not viewer.registry_operator):
            raise IntentForbidden("The skills and tools page is for signed-in operators and administrators. Sign in with an operator or administrator account, or ask an administrator for one.")
        return viewer

    def skill_offers(self, principal: Principal) -> dict[str, Any]:
        """GET /api/v1/skills/offers (FC-25.2): the agent-created skills waiting for an operator, with their checks and fixture evidence (``RegistryIntents.offers``).  Derived on every read; nothing is stored."""
        viewer = self._registry_reader(principal)
        return {"schema_version": SCHEMA_VERSION, **self.registry_intents.offers(None if principal.auth_method in LOCAL_AUTH_METHODS else viewer)}

    def skills_registry(self, principal: Principal) -> dict[str, Any]:
        """GET /api/v1/skills/registry (FC-25.2): the whole registry, for the skills page: skills, connections, assignments and script approvals, as the admin page shows them (``capability_views.overview``;
        no address, key value, program or package content).  For an operator or an administrator, or the workstation.  ``reader`` carries the few facts about this reader that the page's offers need."""
        from . import capability_views
        viewer = self._registry_reader(principal)
        shown = capability_views.overview(self.db, self.admin.settings.current(), self.skill_store())
        if not (principal.auth_method in LOCAL_AUTH_METHODS or viewer.admin):
            shown = self._without_unreadable_projects(shown, viewer)
        return {**shown, "reader": self._registry_reader_facts(principal, viewer, shown)}

    def _registry_reader_facts(self, principal: Principal, viewer: Any, shown: Mapping[str, Any]) -> dict[str, Any]:
        """What the Skills page needs to know about THIS reader to offer only changes the controller would accept; ``_registry_refusal`` judges every change again.  Whether the device may send a change
        at all, whether an administrator account is without its admin session, why it could not upload a skill file now (the upload route's own sentence), and for each project the reader may read,
        whether the reader holds the edit level on it, and whether its own rights give it (``own_edit``, ECO-D-215).  A live admin session is looked at and never touched, so reading the page does not count as use."""
        local = principal.auth_method in LOCAL_AUTH_METHODS
        session = None if local else self.admin_page(principal)["session"]
        names = set(self._project_ids())
        for row in [*shown.get("skills", []), *shown.get("connections", [])]:
            scope = str(row.get("scope"))
            if scope.startswith("project:"):
                names.add(scope[len("project:"):])
        return {"can_send": REGISTRY_SCOPE in principal.scopes, "session_missing": bool(not local and viewer.admin and not session),
                "upload_refusal": self._upload_refusal(principal, "skills.add"),
                "projects": {name: {"edit": bool(viewer.can(name, None, "edit")), "own_edit": bool(viewer.own_level(name) >= request_authority.EDIT)}
                             for name in sorted(names) if viewer.can_read(name, None)}}

    @staticmethod
    def _without_unreadable_projects(shown: dict[str, Any], viewer: Any) -> dict[str, Any]:
        """The registry view without anything that belongs to a project this reader may not read (the offers read does the same): the project's skills and connections, the approvals of those skills,
        and every assignment of or to them.  A project that cannot be read is not named."""
        def readable(scope: Any) -> bool:
            return not (isinstance(scope, str) and scope.startswith("project:")) or viewer.can_read(scope[len("project:"):], None)

        def target_ok(target: Any) -> bool:
            return not (isinstance(target, str) and target.startswith("project:")) or viewer.can_read(target[len("project:"):], None)

        skills = [row for row in shown.get("skills", []) if readable(row.get("scope"))]
        connections = [row for row in shown.get("connections", []) if readable(row.get("scope"))]
        kept = {f"skill:{row['id']}" for row in skills} | {f"mcp:{row['id']}" for row in connections}
        clean = {**shown, "skills": [{**row, "assignments": [a for a in row.get("assignments", []) if target_ok(a.get("target"))]} for row in skills],
                 "connections": [{**row, "assignments": [a for a in row.get("assignments", []) if target_ok(a.get("target"))]} for row in connections],
                 "assignments": [a for a in shown.get("assignments", []) if a.get("subject") in kept and target_ok(a.get("target"))]}
        if "command_approvals" in shown:
            ids = {row["id"] for row in skills}
            clean["command_approvals"] = [row for row in shown["command_approvals"] if row.get("skill") in ids]
        return clean

    def skills_page(self, principal: Principal) -> dict[str, Any]:
        """What the dashboard needs to know to offer the Skills page (the server still checks every read and every change)."""
        viewer = self.viewer(principal)
        ok = bool(principal.is_human and principal.auth_method != "emergency" and not viewer.blocked and "read" in principal.scopes
                  and (principal.auth_method in LOCAL_AUTH_METHODS or viewer.registry_operator))
        return {"available": ok}

    def key_names(self, principal: Principal) -> dict[str, Any]:
        """GET /api/v1/keys/names (FC-25.2): the stored keys an operator may name in a tool-server connection: each key's NAME, what it is for, the hosts it may be sent to and whether it is in order.  Never a
        value, a source, a path, a digest or a version.  Only API keys are listed (an SSH key can never be sent to a tool server)."""
        self._registry_reader(principal)
        store = self.admin.keys.store
        rows = []
        for info in store.all():
            if info.purpose != "api":
                continue
            rows.append({"name": info.name, "hosts": list(info.hosts), "state": store.status(info)["state"]})
        return {"schema_version": SCHEMA_VERSION, "keys": rows,
                "note": "These are the names of keys an administrator stored. A connection may use a key only for the hosts listed. Values are never shown."}

    def _current_session_id(self, principal: Principal) -> str | None:
        return principal.token_id[len(cred.SESSION_TOKEN_PREFIX):] if principal.via == "session" and principal.token_id else None

    def _x_password_change(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        result = self._guarded(principal, params["current_password"], lambda account: self.credentials.change_password(
            account["account_id"], params["current_password"], params["new_password"], actor=principal.principal_id, keep_session=self._current_session_id(principal)))
        self.admin_sessions.revalidate_all()
        return result

    def _x_auth_begin(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._guarded(principal, params["password"], lambda account: self.credentials.authenticator_begin(account["account_id"], params["password"], actor=principal.principal_id))

    def _x_auth_confirm(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._guarded(principal, params["code"], lambda account: self.credentials.authenticator_confirm(account["account_id"], params["code"], actor=principal.principal_id))

    def _x_auth_disable(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._guarded(principal, params["password"], lambda account: self.credentials.authenticator_disable(account["account_id"], params["password"], actor=principal.principal_id))

    def _x_session_end_own(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        account = self._self_account(principal)
        result = self.credentials.end_session(target, actor=principal.principal_id, reason="ended by the person", account_id=account["account_id"])
        self.admin_sessions.end(cred.SESSION_TOKEN_PREFIX + target, "the person ended the sign-in")
        return {**result, "this_one": target == self._current_session_id(principal)}

    def _x_sessions_others(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        account = self._self_account(principal)
        with self.db.transaction() as connection:
            ended = self.credentials.end_sessions_in(connection, account["account_id"], actor=principal.principal_id, reason="the person ended their other sessions",
                                                      keep=self._current_session_id(principal))
        self.admin_sessions.revalidate_all()
        return {"account": account["name"], "sessions_ended": ended}

    # ---- repository cloud access (Stage 17a.3)
    @staticmethod
    def _cloud_names(params: Mapping[str, Any]) -> list[str]:
        names = params.get("repositories")
        if not isinstance(names, list) or not 1 <= len(names) <= 200 or any(not isinstance(item, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}", item) for item in names):
            raise IntentInvalid("params.repositories must list 1 to 200 repository ids (see `forgecommand repo list`).")
        return list(dict.fromkeys(names))

    def _v_cloud_access(self, target: str, params: dict[str, Any]) -> None:
        if target != "cloud":
            raise IntentInvalid("The target of this intent is 'cloud'.")
        _only(params, {"repositories", "actor"})
        self._cloud_names(params)

    def _f_cloud_access(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        names = self._cloud_names(params)
        granted = self.admin.cloud.granted_ids()
        record = self.admin.settings.current()
        return {"repositories": {name: name in granted for name in names}, "cloud_state": record.state, "settings_version": record.version}

    def _cloud_access_refusal(self, principal: Principal, params: Mapping[str, Any], *, grant: bool) -> str | None:
        """The plain reason this principal may not change these repositories' cloud access, or ``None``: an administrator (a device needs its admin session),
        the workstation, or an operator.  Turning cloud ON needs the approve level on every repository named; turning it OFF needs only the right to ask for work in each
        (FC-37.15a).  The way the change goes is always passed by the caller from the intent type."""
        if principal.auth_method == "emergency":
            return "The emergency administrator makes admin changes only and cannot change a repository's cloud access. Do it from an administrator's device, or at the workstation (forgecommand repo cloud grant)."
        viewer = self.viewer(principal)
        if viewer.blocked:
            return request_authority.refusal(viewer, what="repository", level="approve" if grant else "edit")
        if viewer.admin and principal.auth_method not in LOCAL_AUTH_METHODS:
            return self.admin_refusal(principal, need_session=True)
        try:
            names = self._cloud_names(params)
        except IntentInvalid as exc:
            return str(exc)
        if not grant:
            denied = [name for name in names if not viewer.may_turn_off_cloud(name)]
            if denied:
                return (f"Turning a repository's cloud access off needs the right to ask for work in its project (edit access or more), or an administrator, and you do not have that on {', '.join(denied[:3])}. "
                        "Nothing was changed. Ask the project's owner or an administrator to share it with you at the edit level, or to make the change.")
            return None
        denied = [name for name in names if not viewer.can(name, None, "approve")]
        if denied:
            return (f"Letting a repository use cloud access needs the approve level on it, or an administrator, and you do not have that on {', '.join(denied[:3])}. "
                    "Ask the project's owner or an administrator to share it with you at the approve level, or to make the change.")
        return None

    def _x_cloud_grant(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        message = self._cloud_access_refusal(principal, params, grant=True)
        if message:
            raise admin_module.AdminError(message)
        return {**self.admin.cloud.grant(self._cloud_names(params), actor=principal.principal_id), "cloud": self.admin.cloud.summary()}

    def _x_cloud_revoke(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        message = self._cloud_access_refusal(principal, params, grant=False)
        if message:
            raise admin_module.AdminError(message)
        return {**self.admin.cloud.revoke(self._cloud_names(params), actor=principal.principal_id), "cloud": self.admin.cloud.summary()}

    # ---- who may use the admin page
    def _holds_more_than_read(self, principal: Principal) -> bool:
        return bool(set(principal.scopes) - READ_CLASS_SCOPES)

    def _session_validity(self, token_id: str, *, admin: bool = True) -> str | None:
        """Why the admin session of this token must end now, or ``None`` when its token and account still qualify.  Reads the durable facts afresh.
        With ``admin=False`` the account's role is not judged (only that the credential and account are live), as the finalize executor needs (PX-1i r2, S1)."""
        if token_id.startswith(cred.SESSION_TOKEN_PREFIX):
            return self._password_session_validity(token_id[len(cred.SESSION_TOKEN_PREFIX):], admin=admin)
        rows = self.db.query(
            """SELECT t.principal_id,t.scopes_json,t.expires_at,
                      EXISTS(SELECT 1 FROM operator_token_events e WHERE e.token_id=t.token_id AND e.event_type='REVOKED') revoked,
                      EXISTS(SELECT 1 FROM device_restrictions r WHERE r.principal_id=t.principal_id) restricted,
                      (SELECT json_group_array(scope) FROM (SELECT g.scope FROM operator_token_scope_grants g WHERE g.token_id=t.token_id ORDER BY g.scope)) granted_json
               FROM operator_tokens t WHERE t.token_id=?""", (token_id,))
        if not rows:
            return "the token no longer exists"
        row = rows[0]
        if row["revoked"]:
            return "the token was revoked"
        if _parse_time(row["expires_at"], "expires_at") <= self._now():
            return "the token expired"
        scopes = _effective_scopes(row["scopes_json"], row["granted_json"], bool(row["restricted"]))[0]
        if not (set(scopes) - READ_CLASS_SCOPES):
            return "the token was restricted to reading"
        account = acc.account_of_principal(self.db, row["principal_id"])
        if account is None:
            return "the device no longer belongs to an account"
        if account["state"] != "active":
            removed = bool(self.db.query("SELECT 1 FROM account_removals WHERE account_id=?", (account["account_id"],)))
            return "the account was removed" if removed else "the account was disabled"
        if admin and account["role"] != "admin":
            return "the account is no longer an administrator"
        return None

    def _password_session_validity(self, session_id: str, *, admin: bool = True) -> str | None:
        """The same question for an admin session that belongs to a password sign-in: does the sign-in, its device and its account still qualify?"""
        rows = self.db.query(
            """SELECT s.*,a.state account_state,a.role account_role,(SELECT 1 FROM account_removals r WHERE r.account_id=s.account_id) removed,
                      EXISTS(SELECT 1 FROM device_restrictions d WHERE d.principal_id=s.principal_id) restricted
               FROM password_sessions s JOIN accounts a ON a.account_id=s.account_id WHERE s.session_id=?""", (session_id,))
        if not rows:
            return "the sign-in no longer exists"
        row = rows[0]
        if row["ended_at"] is not None:
            return "the sign-in ended"
        if self.credentials.lapsed(row, self._now()) is not None:
            return "the sign-in ran out of time"
        if row["restricted"]:
            return "the token was restricted to reading"
        if row["removed"]:
            return "the account was removed"
        if row["account_state"] != "active":
            return "the account was disabled"
        if admin and row["account_role"] != "admin":
            return "the account is no longer an administrator"
        return None

    def admin_refusal(self, principal: Principal, *, need_session: bool) -> str | None:
        """The plain reason this principal may not do an admin change now, or ``None`` when it may.  A live session is touched (it counts as use)."""
        if principal.auth_method == "emergency":
            return None if principal.token_id and self.emergency.touch_key(principal.token_id) else \
                "The emergency admin session ended (it is idle for at most 15 minutes). Sign in again with the passphrase, if it is still unspent."
        if principal.auth_method in LOCAL_AUTH_METHODS:
            return None   # the workstation is an administrator on the command line and needs no session
        if not principal.is_human:
            return "Only a person's device can use the admin page, and this is an automation token. Nothing was done."
        if principal.token_id and self.admin_sessions.get(principal.token_id) is not None:   # a session whose token or account no longer qualifies ends now, with its reason
            reason = self._session_validity(principal.token_id)
            if reason is not None:
                self.admin_sessions.end(principal.token_id, reason)
        legacy = not acc.accounts_exist(self.db)
        if legacy:
            return ("The admin page works with accounts, and there are none yet. On the workstation, create the first administrator, then attach this device to it: "
                    f"{acc.example_account_create('Alex')}   then   {acc.attach_command(principal.principal_id, 'Alex')}")
        account = acc.account_of_principal(self.db, principal.principal_id)
        if account is None:
            return ("This device does not belong to a person's account, so it cannot use the admin page. An administrator can attach it at the workstation: "
                    f"{acc.attach_command(principal.principal_id, 'Alex')} {request_authority.ATTACH_NOTE}")
        if account["state"] != "active":
            return f"The account {account['name']} is disabled, so nothing can be changed from this device."
        if account["role"] != "admin" and not self._holds_more_than_read(principal):   # both stand in the way: changing the role alone would not be enough
            return (f"Only an administrator's full device can use the admin page. This device is read-only (its token can only read), and {account['name']} "
                    "is an operator, so changing the role alone would not let this device in. Nothing was done.")
        if account["role"] != "admin":
            return (f"Only an administrator can use the admin page, and {account['name']} is an operator. An administrator can change the role: "
                    f"`forgecommand account set-role {oc._q(str(account['name']))} --role admin`")
        if not self._holds_more_than_read(principal):
            return ("This device is read-only (its token can only read), so it cannot start an admin session. Use a full device, "
                    "or ask an administrator to give this device a full token.")
        if not need_session:
            return None
        if not principal.token_id:
            return "This request does not come from an access token, so it has no admin session."
        if self.admin_sessions.get(principal.token_id) is None:
            return "Start an admin session first (select Start admin session on the Admin page). A session ends after 15 minutes without use, so a long pause means starting a new one."
        self.admin_sessions.touch(principal.token_id)
        return None

    def admin_overview(self, principal: Principal) -> dict[str, Any]:
        """The admin page's data: people, devices, sharing, sign-in activity and the emergency admin.  Needs the live admin session (the workstation and the
        emergency admin are their own); touching it counts as use."""
        message = self.admin_refusal(principal, need_session=True)
        if message is not None:
            raise IntentForbidden(message)
        view = self.admin.overview(principal)
        try:
            view["models"]["endpoints"] = [{"endpoint_id": endpoint.endpoint_id, "model_identity": endpoint.model_identity, "roles": list(endpoint.model_roles)}
                                           for endpoint in self._controller().settings.inference_endpoints][:50]
        except Exception:  # noqa: BLE001 - without them the page asks for the endpoint id as text
            view["models"]["endpoints"] = []
        try:
            names = {str(person.get("account_id")): person.get("name") for person in view.get("people", ()) if isinstance(person, dict)}
            view["writable_folders"] = {"readable": True, "folders": [{"path": item.path, "account_id": item.account, "account": None if item.account is None else names.get(item.account)} for item in self._writable_folders()]}
        except Exception:  # noqa: BLE001 - a list that cannot be read is shown as unreadable, never as empty
            view["writable_folders"] = {"readable": False, "folders": []}
        view["session"] = (self.admin_sessions.describe(self.admin_sessions.get(principal.token_id)) if principal.auth_method == "token" and principal.token_id else
                           {"active": True, "idle_seconds_left": self.emergency.seconds_left(principal.token_id or ""), "idle_limit_seconds": admin_module.SESSION_IDLE_SECONDS,
                            "account": "the emergency administrator"} if principal.auth_method == "emergency" else
                           {"active": True, "idle_seconds_left": None, "idle_limit_seconds": None, "account": "the workstation"})
        view["mode"] = "emergency" if principal.auth_method == "emergency" else "workstation" if principal.auth_method in LOCAL_AUTH_METHODS else "token"
        return view

    def admin_connection_tools(self, principal: Principal, connection_id: str) -> dict[str, Any] | None:
        """PX-8a1, GET /api/v1/admin/connections/<id>/tools: the full accepted-tool list and marks of one connection (the overview row shows at most 20), for the mark sheet.  Needs the live
        admin session of an administrator, or the workstation; the emergency administrator is refused, as the connection card is.  ``None``: no such connection."""
        from . import capability_views
        if principal.auth_method == "emergency":
            raise IntentForbidden("The emergency administrator cannot list a connection's tools. Sign in as an administrator, or use the workstation command. Nothing was done.")
        message = self.admin_refusal(principal, need_session=True)
        if message is not None:
            raise IntentForbidden(message)
        return capability_views.connection_tools(self.db, self.admin.settings.current(), connection_id)

    def admin_page(self, principal: Principal) -> dict[str, Any]:
        """What the dashboard needs to know to offer the Admin page (the server still checks every request)."""
        refusal = self.admin_refusal(principal, need_session=False) if principal.auth_method != "emergency" else None
        session = None
        if refusal is None and principal.auth_method == "token" and principal.token_id:
            session = self.admin_sessions.describe(self.admin_sessions.get(principal.token_id))
        local = principal.auth_method in LOCAL_AUTH_METHODS
        return {"available": refusal is None, "reason": refusal, "needs_session": not local and principal.auth_method != "emergency", "session": session,
                "emergency": principal.auth_method == "emergency"}

    # validators: (target, params) -> None or IntentInvalid
    def _v_none(self, target: str, params: dict[str, Any]) -> None:
        _only(params, {"actor"})

    def _v_directions(self, target: str, params: dict[str, Any]) -> None:
        _only(params, {"directions", "actor", "attempt_id", "extra_round"})
        _clean_text(params, "directions", required=True, limit=1000)
        _clean_attempt_id(params)
        if not isinstance(params.get("extra_round", False), bool):
            raise IntentInvalid("params.extra_round must be true or false: true asks for one more round of attempts on the same plan.")

    def _v_cancel(self, target: str, params: dict[str, Any]) -> None:
        _only(params, {"actor", "attempt_id", "reason"})      # (FC-22.3: the attempt the person aimed at; without it, as ever.  FC-31.2: and why, below)
        _clean_attempt_id(params)
        text = _clean_text(params, "reason", required=False, limit=CANCEL_REASON_MAX)
        if text is not None and looks_secret(text):
            raise IntentInvalid("params.reason looks like it contains a password, key or token. It is shown in the Status log and kept in the audit trail, so it was not used. Take the secret out and say why in words.")

    @staticmethod
    def _cancel_reason_needed(principal: Principal, env: Mapping[str, Any]) -> None:
        """FC-31.2 (D-090): a person who cancels a step or a request says why (1 to 500 characters), so the Status log and the audit trail can tell later.  Automation may leave it out (the job
        contract): it keeps its fixed reason.  Judged with the principal, so it sits beside the schema validation and is refused (and audited) the same way.  The words are for the person; an API
        client reads the code ``reason_required`` and the field ``reason``."""
        if str(env["intent_type"]) == "changeset.stop" and principal.is_human and env["params"].get("reason") is None:
            raise IntentReasonNeeded("Say why you are stopping this set, in 1 to 500 characters of plain words. The reason is shown in the Status log and kept in the audit trail. Nothing was stopped.")
        what = {"task.cancel": "step", "request.cancel": "request"}.get(str(env["intent_type"]))
        if what is not None and principal.is_human and env["params"].get("reason") is None:
            raise IntentReasonNeeded(f"Say why you are canceling this {what}, in 1 to 500 characters of plain words. The reason is shown in the Status log and kept in the audit trail. Nothing was canceled.")

    def _v_folder_write(self, target: str, params: dict[str, Any]) -> None:
        _only(params, {"actor"})

    def _v_folder_restore(self, target: str, params: dict[str, Any]) -> None:
        _only(params, {"write_id", "actor"})
        if not isinstance(params.get("write_id"), str) or not _WRITE_ID.fullmatch(params["write_id"]):
            raise IntentInvalid("params.write_id must be the name of the write to put back: write- and 32 letters a to f or digits, as the write's result gave it. Nothing was changed.")

    def _v_hold(self, target: str, params: dict[str, Any]) -> None:
        from . import task_holds
        _only(params, {"mode", "reason", "attempt_id", "actor"})
        if params.get("mode") is not None and params["mode"] not in task_holds.MODES:
            raise IntentInvalid(f"params.mode must be {task_holds.FINISH_STEP} (let the running step finish; the default) or {task_holds.INTERRUPT} (stop the running step now and keep its partial work).")
        _clean_text(params, "reason", required=False, limit=task_holds.MAX_REASON)
        _clean_attempt_id(params)

    @staticmethod
    def _clean_assessment_position(params: Mapping[str, Any]) -> int:
        """params.position: which assessment step of the task, as the list numbers them (1 to 3).  The one check, shared by the precondition read and every act (``service.clean_position``)."""
        return clean_position(params.get("position"))

    def _v_assessment_retry(self, target: str, params: dict[str, Any]) -> None:
        _only(params, {"position", "reason", "actor"})
        self._clean_assessment_position(params)
        _clean_text(params, "reason", required=False, limit=300)

    def _v_assessment_waive(self, target: str, params: dict[str, Any]) -> None:
        from . import assessment_runs
        _only(params, {"position", "reason", "actor"})
        self._clean_assessment_position(params)
        text = _clean_text(params, "reason", required=True, limit=assessment_runs.MAX_WAIVE_REASON)
        if len(" ".join(str(text).split())) < assessment_runs.MIN_WAIVE_REASON:
            raise IntentInvalid(f"params.reason must say why in {assessment_runs.MIN_WAIVE_REASON} to {assessment_runs.MAX_WAIVE_REASON} characters.")

    def _f_assessment_step(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from . import assessment_runs
        value = params.get("position")
        return assessment_runs.retry_facts(self.db, target, value - 1 if isinstance(value, int) and not isinstance(value, bool) else None)

    def _v_assessment_stop(self, target: str, params: dict[str, Any]) -> None:
        if not isinstance(target, str) or not target:
            raise IntentInvalid("The target of a stop is the id of the task whose assessment step is to be stopped.")
        _only(params, {"position", "reason", "actor"})
        self._clean_assessment_position(params)
        _clean_text(params, "reason", required=False, limit=300)

    def _f_assessment_stop(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from . import assessment_runs
        value = params.get("position")
        return assessment_runs.stop_facts(self.db, target, value - 1 if isinstance(value, int) and not isinstance(value, bool) else None)

    def _p_assessment_stop(self, principal: Principal, target: str, params: dict[str, Any]) -> None:
        """The request to the service, made after authorization and before the execution lock is taken (it can take 30 seconds and the lock is shared with scheduling).  Its answer is kept, on this thread, for the
        ``execute`` step of the same request; a request that is out of date or a replay never gets here (``submit`` reserves the intent row first)."""
        from . import assessment_runs
        self._assessment_stop.value = None
        position = self._clean_assessment_position(params) - 1
        checked = getattr(self._local, "checked_facts", None)      # (S2: the run id of the facts the digest was checked against, not a fresh read)
        self._local.checked_facts = None
        expected = checked.get("run_id") if isinstance(checked, dict) and checked.get("task_id") == target and checked.get("position") == position else None
        done = assessment_runs.stop_run(self._controller(), target, position, actor=self._actor(principal, params), reason=params.get("reason"),
                                        client_seams=self.registry_intents.assessments.client_seams, expected_run_id=expected)
        self._assessment_stop.value = {**done, "actor": self._actor(principal, params)}

    def _x_assessment_stop(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Sends nothing.  Says what the service answered to the stop that ``prepare`` made for this request (for this task, step and person; anything else prepared on this thread is not its answer)."""
        from . import assessment_runs
        position = self._clean_assessment_position(params) - 1
        done, self._assessment_stop.value = getattr(self._assessment_stop, "value", None), None
        if done is None or done["task_id"] != target or done["position"] != position or done["actor"] != self._actor(principal, params):
            raise assessment_runs.AssessmentRefused("The request to stop the run was not made, so nothing was sent. Send the request again.")
        if done["refusal"] is not None:
            raise assessment_runs.AssessmentRefused(done["refusal"])
        if done["code"] != "OK":
            raise assessment_runs.AssessmentRefused(assessment_runs.stop_words(str(done["code"])))
        return {"assessment_stop_asked": target, "position": position + 1, "run_status": done["run_status"]}

    def _x_assessment_retry(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from . import assessment_runs
        done = assessment_runs.retry_step(self._controller(), target, self._clean_assessment_position(params) - 1, actor=self._actor(principal, params), reason=params.get("reason"))
        return {"assessment_retried": target, "position": done["position"] + 1, "retry": done["retry"]}

    def _x_assessment_waive(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from . import assessment_runs
        done = assessment_runs.waive_step(self._controller(), target, self._clean_assessment_position(params) - 1, actor=self._actor(principal, params), reason=str(params["reason"]))
        return {"assessment_waived": target, "position": done["position"] + 1}

    def _v_release_hold(self, target: str, params: dict[str, Any]) -> None:
        from . import task_holds
        _only(params, {"reason", "actor"})
        _clean_text(params, "reason", required=False, limit=task_holds.MAX_REASON)

    def _v_changeset_stop(self, target: str, params: dict[str, Any]) -> None:
        self._changeset_target(target)
        _only(params, {"reason", "actor"})
        text = _clean_text(params, "reason", required=False, limit=CANCEL_REASON_MAX)
        if text is not None and looks_secret(text):
            raise IntentInvalid("params.reason looks like it contains a password, key or token. It is shown in the Status log and kept in the audit trail, so it was not used. Take the secret out and say why in words.")

    def _v_reason_only(self, target: str, params: dict[str, Any]) -> None:
        _only(params, {"reason", "actor"})
        _clean_text(params, "reason", required=True)

    def _v_task_approve(self, target: str, params: dict[str, Any]) -> None:
        """``task.approve``: the reason, and (FC-33.2, "Approve with direction") optional ``directions`` of 1 to 1,000 characters, the rules a rejection's directions have."""
        _only(params, {"reason", "actor", "directions"})
        _clean_text(params, "reason", required=True)
        _clean_text(params, "directions", required=False, limit=1000)

    def _v_verify(self, target: str, params: dict[str, Any]) -> None:
        _only(params, {"reason", "actor", "idempotency_key"})
        _clean_text(params, "reason", required=True)
        self._v_publication_key(params)

    def _v_declare_ended(self, target: str, params: dict[str, Any]) -> None:
        if not isinstance(target, str) or not 1 <= len(target) <= 128 or any(ord(ch) < 33 for ch in target):
            raise IntentInvalid("The target is the run's id (see it with: forgecommand status). Nothing was changed.")
        _only(params, {"reason", "actor"})
        text = _clean_text(params, "reason", required=True, limit=500)
        if text is not None and looks_secret(text):
            raise IntentInvalid("params.reason looks like it contains a password, key or token. It is kept in the audit trail, so it was not used. Take the secret out and say why in words.")

    def _f_declare_ended(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """What the confirmation sheet and the precondition digest are bound to: the run, its task, what the controller finds about the program, and what will happen."""
        found = self._controller().declared_end_assessment(target)
        terminals = 0 if found.get("attempt_id") is None else int(self.db.query(
            "SELECT COUNT(*) FROM terminal_operations WHERE runner_id=? AND state IN ('PREPARED','RUNNING')", (target,))[0][0])
        facts: dict[str, Any] = {"runner_id": target, "task_id": found.get("task_id"), "run_state": found.get("run_state"), "task_state": found.get("task_state"),
                                 "eligible": bool(found["eligible"]), "refusal": found.get("refusal"), "supervisor_process": found.get("pid"), "open_terminals": terminals}
        if found["eligible"]:
            facts["will_happen"] = [
                "The agent run is recorded as failed, declared ended by you.",
                f"{terminals} open command(s) of the run are recorded as killed." if terminals else "The run has no open commands.",
                "The task's capacity (its slot and lease) is released.",
                ("The pending cancellation then completes and the task is canceled." if found.get("task_state") == "CANCEL_REQUESTED" else
                 "The step then goes the way any step that ended without a result goes: it is tried again if it has attempts left, otherwise it waits for your decision."),
                "Nothing is signaled and nothing is deleted: the working copy and any partial result are kept.",
            ]
        return facts

    def _x_declare_ended(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        name = self.viewer(principal).account
        return self._controller().declare_run_ended(target, actor=self._actor(principal, params), reason=params["reason"], actor_name=name.get("name") if name else None)

    def _v_acknowledge(self, target: str, params: dict[str, Any]) -> None:
        _only(params, {"reason", "actor"})
        _clean_text(params, "reason", required=True)

    def _v_switch(self, name: str) -> Callable[[str, dict[str, Any]], None]:
        def validate(target: str, params: dict[str, Any]) -> None:
            if target != "controller":
                raise IntentInvalid("This intent's target is 'controller'.")
            _only(params, {"reason", "actor"})
            _clean_text(params, "reason", required=name == "controller.clear_emergency_stop")
        return validate

    def _v_repository(self, target: str, params: dict[str, Any]) -> None:
        _only(params, {"actor"})

    def _v_enable(self, target: str, params: dict[str, Any], *, command: str = "adapter enable", unchanged: str = "Nothing was enabled.") -> None:
        _only(params, {"confirm", "reason", "benchmark_run_id", "actor", "step_up"})
        _clean_text(params, "reason", required=True)
        if "step_up" in params and (not isinstance(params["step_up"], str) or not 1 <= len(params["step_up"]) <= 64):
            raise IntentInvalid(f"params.step_up must be the confirmation value the step-up gave you, unchanged (a text of at most 64 characters). Confirm again and use the new one. {unchanged}")
        if not isinstance(params.get("confirm"), str) or not _DIGEST.fullmatch(params["confirm"]):
            raise IntentInvalid(f"params.confirm must be the 64-character plan digest printed by `{command} --plan`.")
        _clean_text(params, "benchmark_run_id", required=False, limit=128)

    def _v_restart(self, target: str, params: dict[str, Any]) -> None:
        self._v_enable(target, params, command="adapter restart", unchanged="Nothing was changed.")

    def _v_approve_local(self, target: str, params: dict[str, Any]) -> None:
        _only(params, {"plan", "confirm", "reason", "actor", "step_up"})
        _clean_text(params, "reason", required=True)
        if "step_up" in params and (not isinstance(params["step_up"], str) or not 1 <= len(params["step_up"]) <= 64):
            raise IntentInvalid("params.step_up must be the confirmation value the step-up gave you, unchanged (a text of at most 64 characters). Confirm again and use the new one. Nothing was approved.")
        plan = params.get("plan")
        if not isinstance(plan, dict) or not isinstance(plan.get("plan_digest"), str):
            raise IntentInvalid("params.plan must be the publication plan object (with its plan_digest).")
        if not isinstance(params.get("confirm"), str) or not _DIGEST.fullmatch(params["confirm"]):
            raise IntentInvalid("params.confirm must be the 64-character plan digest.")
        if target != plan["plan_digest"]:
            raise IntentInvalid("The target of a publication approval is the plan's own plan_digest.")

    def _v_finalize_candidate(self, target: str, params: dict[str, Any]) -> None:
        _only(params, {"actor", "step_up"})
        if "step_up" in params and (not isinstance(params["step_up"], str) or not 1 <= len(params["step_up"]) <= 64):
            raise IntentInvalid("params.step_up must be the confirmation value the step-up gave you, unchanged (a text of at most 64 characters). Confirm again and use the new one. Nothing was finalized.")

    def _v_attest(self, target: str, params: dict[str, Any]) -> None:
        _only(params, {"attestation", "reason", "actor", "idempotency_key"})
        _clean_text(params, "reason", required=True)
        _clean_text(params, "attestation", required=True, limit=8192)
        self._v_publication_key(params)

    @staticmethod
    def _v_publication_key(params: dict[str, Any]) -> None:
        key = params.get("idempotency_key")
        if key is not None and (not isinstance(key, str) or not _KEY.fullmatch(key)):
            raise IntentInvalid("params.idempotency_key must be 1 to 128 characters: letters, digits, and . _ : -")

    def _v_work_submit(self, target: str, params: dict[str, Any]) -> None:
        from .work_plans import MAX_REQUEST_CHARS, RISKS
        if target != "work":
            raise IntentInvalid("This intent's target is 'work'.")
        _only(params, {"request", "repository_id", "group_id", "group_snapshot", "risk", "actor", "kind", "allow_cloud", "document_ids", "send_anyway", "work_project_id", "folder", "folder_digest"})
        _clean_text(params, "request", required=True, limit=MAX_REQUEST_CHARS)
        self._v_work_folder(params)
        if params.get("work_project_id") is not None and (not isinstance(params["work_project_id"], str) or not WORK_PROJECT_ID.fullmatch(params["work_project_id"])):
            raise IntentInvalid("params.work_project_id must be a project id such as pj-0123456789abcdef (leave it out to start a new project).")
        _clean_text(params, "group_id", required=False, limit=48)
        if params.get("group_id") is not None and not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", params["group_id"]):
            raise IntentInvalid("params.group_id must be a group id: lowercase letters, digits and hyphens, starting with a letter (for example example-group).")
        if params.get("group_id") is not None and params.get("repository_id") is not None:
            raise IntentInvalid("Name either params.group_id or params.repository_id, not both.")
        snapshot = params.get("group_snapshot")
        if snapshot is not None and (not isinstance(snapshot, dict) or set(snapshot) != {"group_id", "created_event", "members"} or not isinstance(snapshot["created_event"], int) or not isinstance(snapshot["members"], list)):
            raise IntentInvalid("params.group_snapshot must contain the reviewed group_id, created_event and members.")
        self._v_document_ids(params)
        if params.get("allow_cloud") is not None and not isinstance(params["allow_cloud"], bool):
            raise IntentInvalid("params.allow_cloud must be true or false.")
        _clean_text(params, "repository_id", required=False, limit=200)
        if params.get("risk") is not None and params["risk"] not in RISKS:
            raise IntentInvalid(f"params.risk must be one of: {', '.join(RISKS)}.")
        if params.get("kind") is not None and params["kind"] not in {"AUTO", "QUESTION", "WORK"}:
            raise IntentInvalid("params.kind must be AUTO (the model decides), QUESTION or WORK.")

    @staticmethod
    def _clean_folder_path(folder: Any) -> str:
        """The one rule for a typed folder path (``params.folder`` of work.submit and ``path`` of the folder check): absolute, at most 4096 characters, no control character."""
        if not isinstance(folder, str) or not folder.startswith("/") or len(folder) > 4096 or any(ord(ch) < 32 or ord(ch) == 127 for ch in folder):
            raise IntentInvalid("params.folder must be the absolute path of your folder, starting with / and at most 4096 characters (for example /srv/example/ana).")
        return folder

    @staticmethod
    def _clean_folder_digest(digest: Any) -> str:
        """The digest that the folder check reported (FC-37.13c2b): 64 lowercase hexadecimal characters, sent unchanged."""
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise IntentInvalid("params.folder_digest must be the 64 lowercase letters and digits that the folder check reported (its digest field), sent unchanged.")
        return digest

    @staticmethod
    def _v_work_folder(params: dict[str, Any]) -> None:
        """params.folder (FC-37.13c1): the absolute path of the person's own folder.  It is work on that folder alone (AUTO means WORK), so it is refused with a repository, a group, a question or a cloud choice."""
        folder = params.get("folder")
        digest = params.get("folder_digest")
        if digest is not None:
            IntentService._clean_folder_digest(digest)
        if folder is None:
            if digest is not None:
                raise IntentInvalid("params.folder_digest goes with params.folder (the digest of the folder's check), so it cannot be sent without a folder. Send the folder with it, or leave the digest out.")
            return
        IntentService._clean_folder_path(folder)
        if params.get("repository_id") is not None or params.get("group_id") is not None or params.get("group_snapshot") is not None:
            raise IntentInvalid("A folder is the project for this work, so params.folder cannot be sent with params.repository_id or params.group_id. Send the folder alone.")
        if params.get("kind") == "QUESTION":
            raise IntentInvalid("params.folder is for work on a folder's files, so params.kind cannot be QUESTION. Leave kind out (or send AUTO or WORK).")
        if params.get("allow_cloud") and digest is None:
            raise IntentInvalid("Cloud planning and review can be chosen for a folder only with params.folder_digest, the digest that the folder check reported. Run the check, read its list of files, then send its digest with the cloud choice.")
        if digest is not None and not params.get("allow_cloud"):
            raise IntentInvalid("params.folder_digest goes only with params.allow_cloud true: it is the digest of the files you checked before choosing cloud. Leave it out to keep the folder local.")

    @staticmethod
    def _v_document_ids(params: dict[str, Any]) -> None:
        """params.document_ids (the uploads to attach) and params.send_anyway (those with secret-scan findings the person chose to send): short lists of document ids."""
        from .documents import MAX_PER_REQUEST
        for key in ("document_ids", "send_anyway"):
            value = params.get(key)
            if value is None:
                continue
            if not isinstance(value, list) or len(value) > MAX_PER_REQUEST or any(not isinstance(item, str) or not re.fullmatch(r"doc-[0-9a-f]{16}", item) for item in value):
                raise IntentInvalid(f"params.{key} must be a list of at most {MAX_PER_REQUEST} document ids (they look like doc-0123456789abcdef).")
        if set(params.get("send_anyway") or []) - set(params.get("document_ids") or []):
            raise IntentInvalid("params.send_anyway may only name documents that are also in params.document_ids.")

    def _v_request_direction(self, target: str, params: dict[str, Any]) -> None:
        from .steering import MAX_DIRECTION_CHARS
        self._request_target(target)
        _only(params, {"direction", "interrupt", "document_ids", "send_anyway", "actor", "attempt_id"})
        _clean_text(params, "direction", required=True, limit=MAX_DIRECTION_CHARS)
        _clean_attempt_id(params)
        if params.get("interrupt") is not None and not isinstance(params["interrupt"], bool):
            raise IntentInvalid("params.interrupt must be true or false.")
        self._v_document_ids(params)

    def _v_request_agent(self, target: str, params: dict[str, Any]) -> None:
        self._request_target(target)
        _only(params, {"question_id", "task_id", "answer"})
        if not isinstance(params.get("question_id"), str) or not re.fullmatch(r"question-[0-9a-f]{40}", params["question_id"]):
            raise IntentInvalid("params.question_id must be a live agent question id.")
        _clean_text(params, "task_id", required=True, limit=200)
        _clean_text(params, "answer", required=True, limit=8000)
        if looks_secret(params["answer"]):   # (FC-29 B-2: the reply is relayed to the agent and its provider, so a secret never goes through this channel; nothing is stored or delivered)
            raise IntentInvalid("Your answer looks like it contains a password, key or token, so it was not sent to the agent and nothing was stored. The agent and its provider can read this answer. "
                                "Take the secret out and describe it in words instead (for example, 'use the key from the project settings'), then send the answer again.")

    @staticmethod
    def _request_target(target: str) -> None:
        if not re.fullmatch(r"rq-[0-9a-f]{16}", target):
            raise IntentInvalid("The target of this intent is a request id such as rq-0123456789abcdef.")

    def _v_request_switch(self, target: str, params: dict[str, Any]) -> None:
        self._request_target(target)
        _only(params, {"kind", "repository_id", "new_project", "actor", "work_project_id"})
        if params.get("kind") not in {"QUESTION", "WORK"}:
            raise IntentInvalid("params.kind must be QUESTION or WORK.")
        if params.get("work_project_id") is not None and not (isinstance(params["work_project_id"], str) and WORK_PROJECT_ID.fullmatch(params["work_project_id"])):
            raise IntentInvalid("params.work_project_id must be a project id such as pj-0123456789abcdef.")
        _clean_text(params, "repository_id", required=False, limit=200)
        _clean_text(params, "new_project", required=False, limit=63)
        if params.get("new_project") is not None and not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", params["new_project"]):
            raise IntentInvalid("params.new_project must be a folder name of lowercase letters, digits and hyphens (for example my-notes).")
        if params.get("new_project") is not None and params.get("repository_id") is not None:
            raise IntentInvalid("Name either params.repository_id or params.new_project, not both.")

    def _v_request_only(self, target: str, params: dict[str, Any]) -> None:
        self._request_target(target)
        _only(params, {"actor"})

    def _v_request_allow_cloud(self, target: str, params: dict[str, Any]) -> None:
        """request.allow_cloud takes params.folder_digest for a folder's request (FC-37.13c2b); whether this request is a folder's is judged when it runs."""
        self._request_target(target)
        _only(params, {"actor", "folder_digest"})
        if params.get("folder_digest") is not None:
            self._clean_folder_digest(params["folder_digest"])

    def _v_clear_finished(self, target: str, params: dict[str, Any]) -> None:
        if target != "all":
            raise IntentInvalid("The target of request.clear_finished is 'all': it clears every finished request.")
        _only(params, {"actor"})

    def _v_request_cancel(self, target: str, params: dict[str, Any]) -> None:
        self._request_target(target)
        _only(params, {"reason", "actor"})
        text = _clean_text(params, "reason", required=False, limit=CANCEL_REASON_MAX)      # FC-31.2: a person gives one (see _cancel_reason_needed); automation may leave it out
        if text is not None and looks_secret(text):
            raise IntentInvalid("The reason looks like it contains a password, key or token. It is shown in the Status log and kept in the audit trail, so it was not used. Take the secret out and say why in words.")

    @staticmethod
    def _work_plan_target(target: str) -> None:
        if not re.fullmatch(r"wp-[0-9a-f]{16}", target):
            raise IntentInvalid("The target of this intent is a work plan id such as wp-0123456789abcdef.")

    def _v_work_confirm(self, target: str, params: dict[str, Any]) -> None:
        self._work_plan_target(target)
        _only(params, {"plan_digest", "actor"})
        if not isinstance(params.get("plan_digest"), str) or not _DIGEST.fullmatch(params["plan_digest"]):
            raise IntentInvalid("params.plan_digest must be the 64-character digest shown with the plan.")

    @staticmethod
    def _changeset_target(target: str) -> None:
        if not re.fullmatch(r"set-[0-9a-f]{16}", target):
            raise IntentInvalid("The target of this intent is a set of work across a group, such as set-0123456789abcdef (`forgecommand changeset show` names it).")

    def _v_changeset_approve(self, target: str, params: dict[str, Any]) -> None:
        self._changeset_target(target)
        _only(params, {"set_digest", "reason", "actor", "directions"})
        if not isinstance(params.get("set_digest"), str) or not _DIGEST.fullmatch(params["set_digest"]):
            raise IntentInvalid("params.set_digest must be the 64-character digest shown with the set.")
        _clean_text(params, "reason", required=False, limit=300)
        _clean_text(params, "directions", required=False, limit=1000)      # (FC-33.2: "Approve with direction")

    def _v_changeset_reject(self, target: str, params: dict[str, Any]) -> None:
        self._changeset_target(target)
        _only(params, {"set_digest", "directions", "actor"})
        if not isinstance(params.get("set_digest"), str) or not _DIGEST.fullmatch(params["set_digest"]):
            raise IntentInvalid("params.set_digest must be the 64-character digest shown with the set.")
        _clean_text(params, "directions", required=True, limit=1000)

    def _f_changeset(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._requests().change_sets().facts(target)

    def _x_changeset_approve(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        directions = params.get("directions")
        plan = None
        if directions is not None:      # FC-33.2: the destination is chosen now and its authority judged before anything is written (see _x_review)
            refusal, plan = self._approval_direction_check(principal, "changeset.approve", target)
            if refusal is not None:
                raise IntentForbidden(refusal)
        done = self._requests().change_sets().approve(principal.principal_id, principal.auth_method in LOCAL_AUTH_METHODS, target, params["set_digest"], human=principal.is_human,
                                                      actor=self._ledger_actor(principal, params), reason=params.get("reason"), with_direction=directions is not None,
                                                      guard=None if plan is None else self._direction_guard(plan))
        if directions is None:
            return done
        if done.get("already_approved"):
            outcome = {"sent": False, "route": None, "words": "The set was already approved, so your direction was not sent. Nothing was changed."}
        else:
            first = (done.get("approved_steps") or [None])[0]
            outcome = self._send_approval_direction(principal, plan, first, str(directions), "a set of steps")
        return {**done, "direction": outcome, "message": outcome["words"]}

    def _x_changeset_reject(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._requests().change_sets().reject(principal.principal_id, principal.auth_method in LOCAL_AUTH_METHODS, target, params["set_digest"], params["directions"],
                                                     human=principal.is_human, actor=self._ledger_actor(principal, params))

    def _v_work_discard(self, target: str, params: dict[str, Any]) -> None:
        self._work_plan_target(target)
        _only(params, {"reason", "actor"})
        _clean_text(params, "reason", required=False)

    @staticmethod
    def _share_target(target: str) -> None:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}", target):
            raise IntentInvalid("The target of this intent is a project (a repository id such as local/notes).")

    def _v_share_grant(self, target: str, params: dict[str, Any]) -> None:
        self._share_target(target)
        _only(params, {"to", "level", "actor"})
        _clean_text(params, "to", required=True, limit=40)
        if params.get("level") not in acc.LEVEL_RANK:
            raise IntentInvalid(f"params.level must be one of: {', '.join(acc.LEVELS)}.")

    def _v_share_revoke(self, target: str, params: dict[str, Any]) -> None:
        self._share_target(target)
        _only(params, {"to", "actor"})
        _clean_text(params, "to", required=True, limit=40)

    def _f_share(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        rows = self.db.query("SELECT g.level FROM project_grants g JOIN accounts a ON a.account_id=g.account_id WHERE g.project_id=? AND a.name=?", (target, str(params.get("to", ""))))
        return {"project": target, "account": str(params.get("to", "")), "level": None if not rows else rows[0]["level"]}

    def _may_grant(self, principal: Principal) -> Callable[[str, str], str | None]:
        """Who may share a project: an administrator, or its owner up to the owner's own level.  Returns the plain refusal or ``None``."""
        viewer = self.viewer(principal)

        def check(project: str, level: str) -> str | None:
            if principal.auth_method == "emergency":
                return "The emergency administrator makes admin changes only and cannot share projects. Share from an administrator's device, or at the workstation (forgecommand share grant)."
            if viewer.blocked:
                return request_authority.refusal(viewer, what="project", level="read")
            if viewer.owns(project) and acc.rank(level) <= viewer.project_level(project):
                return None   # the owner sharing their own project needs no admin session
            if viewer.admin:   # an administrator sharing someone else's project is acting as an administrator: the workstation needs no session, a device does
                return None if principal.auth_method in LOCAL_AUTH_METHODS else self.admin_refusal(principal, need_session=True)
            return ("Only a project's owner or an administrator can share it, and an owner can give up to the level it has itself. "
                    "Ask the project's owner or an administrator.")
        return check

    def _x_share_grant(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.accounts.grant(target, params["to"], params["level"], actor=principal.principal_id, may_grant=self._may_grant(principal))

    def _x_share_revoke(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.accounts.revoke(target, params["to"], actor=principal.principal_id, may_grant=self._may_grant(principal))

    @staticmethod
    def _requalify_job_target(target: str) -> None:
        if not re.fullmatch(r"rj-[0-9a-f]{16}", target):
            raise IntentInvalid("The target of this intent is a requalification job id such as rj-0123456789abcdef.")

    def _v_requalify(self, target: str, params: dict[str, Any]) -> None:
        from .fleet_ids import is_valid_fleet_id
        if not is_valid_fleet_id(target):
            raise IntentInvalid("The target of this intent is the active Fleet's id.")
        _only(params, {"actor", "agent_tool_candidates"})
        if "agent_tool_candidates" in params:
            self._v_agent_tool_candidates(params["agent_tool_candidates"])

    def _v_time_limits(self, target: str, params: dict[str, Any]) -> None:
        """FC-QT-ADMIN A2.3: the target is the active Fleet's id; the body names the activation the person saw and the four limits (whole seconds).  Raising only is judged on execute."""
        from .fleet_ids import is_valid_fleet_id
        if not is_valid_fleet_id(target):
            raise IntentInvalid("The target of this intent is the active Fleet's id.")
        _only(params, {"actor", "activation_event_id", "time_limits", "hold_seconds"})
        event = params.get("activation_event_id")
        if not isinstance(event, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", event):
            raise IntentInvalid("activation_event_id is the id of the Fleet's current activation, as shown with its time limits.")
        limits = params.get("time_limits")
        if not isinstance(limits, dict) or not limits:
            raise IntentInvalid("time_limits is an object with the four limits (completion_seconds, answer_case_seconds, job_case_seconds, worker_case_seconds), each a whole number of seconds.")

    @staticmethod
    def _v_agent_tool_candidates(value: Any) -> None:
        """FC-48g1: per machine, the agent tool to qualify: "source" (copy the configured tool first) or an exact (adapter_id, version, sha256) triple."""
        from .qualification_gate import valid_agent_tool_triple
        from .runtime.acp import RUNTIME_ADAPTER_ID
        if not isinstance(value, dict) or not value or len(value) > 16:
            raise IntentInvalid("agent_tool_candidates is an object with 1 to 16 entries, each a machine id and either \"source\" or an agent tool with adapter_id, version and sha256.")
        for machine, wanted in value.items():
            if not isinstance(machine, str) or len(machine) > 128 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]*", machine):
                raise IntentInvalid("A machine id in agent_tool_candidates starts with a letter or digit and holds only letters, digits and . _ : - (at most 128 characters).")
            if wanted != "source" and not valid_agent_tool_triple(wanted, RUNTIME_ADAPTER_ID):
                raise IntentInvalid(f"The agent tool for machine {machine[:60]!r} is \"source\" or an object with exactly adapter_id ({RUNTIME_ADAPTER_ID}), a version, and a 64-character lowercase hex sha256.")

    def _v_requalify_job(self, target: str, params: dict[str, Any]) -> None:
        self._requalify_job_target(target)
        _only(params, {"actor"})

    @staticmethod
    def _v_endpoint_release(target: str, params: dict[str, Any]) -> None:
        if len(target) > 128 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]*(?:@[A-Za-z0-9][A-Za-z0-9._:-]*)?", target):      # (FC-43g3: or ``<endpoint>@<machine>``, one machine's hold)
            raise IntentInvalid("The target of this intent is the id of a configured inference endpoint, or <endpoint>@<machine> for one machine's hold.")
        _only(params, {"actor"})

    def _f_endpoint_release(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from .endpoint_release import release_facts
        return release_facts(self.db, target)

    def _f_endpoint_prepare(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from .endpoint_prepare import prepare_facts
        return prepare_facts(self.db, target)

    def _x_endpoint_prepare(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from .endpoint_prepare import prepare
        return prepare(self.db, target, actor=self._ledger_actor(principal, params))

    def _x_endpoint_release(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from .endpoint_release import release
        return release(self.db, self._controller().settings, target, actor=self._ledger_actor(principal, params), seams=getattr(self, "release_hold_seams", None))

    def _v_requalify_activate(self, target: str, params: dict[str, Any]) -> None:
        self._requalify_job_target(target)
        _only(params, {"plan_digest", "actor"})
        if not isinstance(params.get("plan_digest"), str) or not _DIGEST.fullmatch(params["plan_digest"]):
            raise IntentInvalid("params.plan_digest must be the 64-character digest shown with the results.")

    def _v_retry_activation(self, target: str, params: dict[str, Any]) -> None:
        self._requalify_job_target(target)
        _only(params, {"plan_digest", "reason"})
        if not isinstance(params.get("plan_digest"), str) or not _DIGEST.fullmatch(params["plan_digest"]):
            raise IntentInvalid("params.plan_digest must be the 64-character digest shown with the plan.")
        reason = params.get("reason")
        if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 500:
            raise IntentInvalid("params.reason must be 1 to 500 characters saying why the activation is tried again.")

    # fact functions: current state of the target, for the optional precondition digest
    def _f_switch(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return {name: self._db_flag(name) for name in ("paused", "workers_drain", "emergency_stop")}

    def _f_runtime_failures(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from .runtime_failures import ALL_TARGET, count_unacknowledged_database
        rows = self.db.query("SELECT state FROM runtime_runs WHERE runner_id=?", (target,)) if target != ALL_TARGET else []
        return {"target": target, "runtime_state": None if not rows else rows[0]["state"], "unacknowledged": count_unacknowledged_database(self.db)}

    def _f_repository(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        rows = self.db.query("SELECT paused FROM repositories WHERE repository_id=?", (target,))
        return {"repository_id": target, "paused": None if not rows else int(rows[0]["paused"])}

    def _f_folder_write(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """FC-37.13d2b1: the step's facts (``_f_task``) plus the approval as it stands now, the step's newest write and its newest event; a restore adds the named write's newest event.  A person is bound to what they saw."""
        from . import dependency_state
        facts = self._f_task(target, params)
        with self.db.transaction(immediate=False) as connection:
            binding = dependency_state.approval_binding(connection, target)
            newest = connection.execute("SELECT e.write_id,e.event_id,e.event FROM folder_write_events e JOIN folder_writes w ON w.write_id=e.write_id WHERE w.task_id=? ORDER BY e.event_id DESC LIMIT 1", (target,)).fetchone()
            named = None
            if params.get("write_id") is not None:
                last = connection.execute("SELECT event_id,event FROM folder_write_events WHERE write_id=? ORDER BY event_id DESC LIMIT 1", (params["write_id"],)).fetchone()
                named = None if last is None else [last[0], last[1]]
        return {**facts, "approval": binding, "newest_write": None if newest is None else [newest[0], newest[1], newest[2]], **({"named_write": named} if params.get("write_id") is not None else {})}

    def _f_task(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """The task's state plus the exact candidate under decision (FR-08): an approval prepared against one
        commit is refused with 412 once the attempt's recorded result commit or verified candidate changes."""
        rows = self.db.query(
            """SELECT t.state,t.current_attempt,a.result_commit_sha,a.verification_json,a.attempt_id
               FROM tasks t LEFT JOIN attempts a ON a.task_id=t.task_id AND a.attempt_number=t.current_attempt
               WHERE t.task_id=?""", (target,))
        if not rows:
            return {"task_id": target, "state": None, "current_attempt": None, "current_attempt_id": None, "result_commit_sha": None, "verified_candidate_sha": None,
                    **({"attempt_id": params["attempt_id"]} if params.get("attempt_id") else {})}
        verified: Any = None
        try:
            parsed = json.loads(rows[0]["verification_json"]) if rows[0]["verification_json"] else None
            verified = parsed.get("candidate_sha") if isinstance(parsed, dict) else None
        except (TypeError, ValueError):
            verified = "UNREADABLE"
        # FC-22.3 (D-064): the attempt row of the task's current attempt, and the attempt the person aimed at when there is one, so a digest read for one attempt is refused once another starts.
        # A hold is part of the state too: a task held or released since the digest was read is a different state (task.release_hold is bound to it).
        from . import task_holds
        with self.db.transaction(immediate=False) as connection:
            hold = task_holds.hold_of(connection, target)
        return {"task_id": target, "state": rows[0]["state"], "current_attempt": rows[0]["current_attempt"], "current_attempt_id": rows[0]["attempt_id"],
                "result_commit_sha": rows[0]["result_commit_sha"], "verified_candidate_sha": verified,
                **({"held": hold["event_id"]} if hold is not None else {}), **({"attempt_id": params["attempt_id"]} if params.get("attempt_id") else {})}

    def _f_stopped(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from . import stopped_work
        with self._controller().db.transaction(immediate=False) as connection:
            return {**stopped_work.facts(connection, target), **({"attempt_id": params["attempt_id"]} if params.get("attempt_id") else {})}

    def _f_changeset_stop(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._requests().change_sets().stop_facts(target)

    def _f_requalify(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.requalifier.facts("fleet.requalify", target, params.get("agent_tool_candidates"))

    def _f_time_limits(self, target: str, params: dict[str, Any]) -> dict[str, Any]:  # noqa: ARG002 - the state is the active Fleet's, whatever the new values are
        from . import fleet_time_limits
        return fleet_time_limits.facts(self.requalifier.controller(), target)

    def _f_requalify_job(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.requalifier.facts("fleet.requalify_job", target)

    def _f_retry_activation(self, target: str, params: dict[str, Any]) -> dict[str, Any]:  # noqa: ARG002 - the facts are the recorded job and activation head, whatever the reason says
        return self.requalifier.retry_facts(target)

    def _f_work_submit(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        # Bind the submission precondition to the group membership/incarnation the signed-in page displayed. A changed group must be reviewed again before a request-scoped cloud
        # choice can be recorded.  Only the groups this reader may ask across (the ones the request form offers) are described, so the facts never show another group's members
        # and a change to a group the reader cannot use does not move their digest (A-3).
        from .group_planning import MAX_GROUP_MEMBERS
        from .groups import Groups
        principal = getattr(self._local, "principal", None)
        viewer = None if principal is None else self.viewer(principal)
        groups = []
        try:
            if viewer is None or (principal.is_human and not viewer.blocked):
                ledger = Groups(self.db)
                for item in ledger.listing():
                    members = sorted(item.get("members") or [])
                    if not 1 <= len(members) <= MAX_GROUP_MEMBERS or (viewer is not None and not viewer.may_ask_all(members)):
                        continue
                    snapshot = ledger.snapshot(item["group_id"])
                    groups.append({"group_id": item["group_id"], "members": members,
                                   "created_event": snapshot["created_event"], "changed_at": item.get("changed_at"), "created_at": item.get("created_at")})
        except Exception:  # noqa: BLE001 - an unreadable group ledger describes no group
            groups = []
        return {"request": "new work", "groups": groups}

    def _f_work_plan(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._work().facts(target)

    def _f_machine(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        claims = self.db.query("SELECT COUNT(*) FROM capability_claims WHERE machine_id=? AND state='ACTIVE'", (target,))[0][0]
        leases = self.db.query("SELECT COUNT(*) FROM leases WHERE machine_id=? AND state IN ('ACTIVE','SUSPENDED')", (target,))[0][0]
        return {"machine_id": target, "active_claims": int(claims), "active_leases": int(leases)}

    def _f_machine_identity(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """What a decision on an enrolled machine is bound to: its state, its test job and the approval recorded for it (so a stale click is refused)."""
        rows = self.db.query("SELECT state,qualification,approval_json FROM machine_identities WHERE machine_id=?", (target,))
        if not rows:
            return {"machine_id": target, "state": None}
        approval = rows[0]["approval_json"]
        return {"machine_id": target, "state": rows[0]["state"], "qualification": rows[0]["qualification"],
                "approval_sha256": hashlib.sha256(approval.encode()).hexdigest() if approval else None}

    def _f_service_restart(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """What a restart request is bound to: the service's declaration, the machine's state and the newest restart of that service (so a stale click is refused)."""
        service = str(params.get("service") or "")
        machine = self.db.query("SELECT state FROM machine_identities WHERE machine_id=?", (target,))
        restart = self.db.query("SELECT restart_id,state FROM service_restarts WHERE machine_id=? AND service_name=? ORDER BY requested_at DESC, rowid DESC LIMIT 1", (target, service))
        declared = self.db.query("SELECT MAX(declaration_id) latest FROM declared_services WHERE machine_id=? AND service_name=?", (target, service))
        return {"machine_id": target, "service": service, "machine_state": None if not machine else machine[0]["state"], "declaration": declared[0]["latest"] if declared else None,
                "restart": None if not restart else [restart[0]["restart_id"], restart[0]["state"]], "now": bool(params.get("now"))}

    def _v_service_restart(self, target: str, params: dict[str, Any]) -> None:
        _only(params, {"service", "now", "reason", "actor"})
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", target):
            raise IntentInvalid("The target is the machine's ID: lower-case letters, digits and dashes (see forgecommand machine list).")
        if not isinstance(params.get("service"), str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", params["service"]):
            raise IntentInvalid("params.service is the declared service's name: lower-case letters, digits and dashes (see forgecommand machine service list).")
        if "now" in params and not isinstance(params["now"], bool):
            raise IntentInvalid("params.now is true (an administrator's choice to restart now) or false.")
        _clean_text(params, "reason", required=False)

    def _x_service_restart(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        viewer = self.viewer(principal)
        return self._controller().request_restart(target, params["service"], actor=self._actor(principal, params), admin=bool(viewer.admin_view), now=bool(params.get("now")),
                                                  reason=str(params.get("reason") or ""))

    def _machine_decision_preview(self, intent_type: str, target: str, params: dict[str, Any], principal: Principal | None) -> dict[str, Any]:
        rows = self.db.query("SELECT state,qualification,approval_json FROM machine_identities WHERE machine_id=?", (target,))
        if not rows:
            return {"title": "Decide on a machine", "changes": [], "warnings": [], "blocked": f"No machine called {target} has enrolled. The list may be out of date: refresh it.",
                    "ends_your_session": False, "confirm_label": "Confirm"}
        row = rows[0]
        blocked = None
        if row["state"] != "QUARANTINED":
            blocked = f"{target} is {row['state'].lower()}, so there is nothing to decide."
        elif intent_type == "machine.approve" and row["approval_json"] is not None and row["qualification"] != "FAILED":
            blocked = f"{target} is already approved and its test job has not finished."
        if intent_type == "machine.refuse":
            return {"title": f"Refuse {target}", "changes": [f"Machine {target}: waiting for approval → refused", "Its certificate stops working at once and it is offered no work.",
                                                             "To use that machine, enroll it again with a new code under a new ID."],
                    "warnings": [], "blocked": blocked, "ends_your_session": False, "confirm_label": "Refuse the machine"}
        zone = params.get("trust_zone")
        warnings = []
        documents = "it may also be given the documents of a request" if zone == "managed" else "it works without the documents of a request"
        if zone == "untrusted":
            warnings.append("LOWER TRUST: this cluster cannot give a pod its own user namespace, so its agents run without the worker's sandbox and the cluster's network policy is their only "
                            "network restriction. They are given no documents. Choose the repositories carefully.")
            if principal is not None and not self.viewer(principal).admin_view and blocked is None:
                blocked = "Only an administrator can approve a cluster at this lower trust level, because an administrator chooses which repositories may use it. Ask an administrator."
        if zone == "managed":
            warnings.append("A managed machine is given a request's documents as well as its code. Choose this only for a machine you control.")
            if principal is not None and not self.viewer(principal).admin_view and blocked is None:
                blocked = "Only an administrator can mark a machine as managed. Approve it as restricted, or ask an administrator."
        return {"title": f"Approve {target}", "ends_your_session": False, "confirm_label": "Approve the machine", "blocked": blocked, "warnings": warnings,
                "changes": [f"Machine {target}: {'its test job failed → approved again' if row['qualification'] == 'FAILED' else 'waiting for approval → approved after its test job passes'}",
                            f"Trust zone: {zone} ({documents})",
                            f"Repositories it may work on: {', '.join(params.get('repositories') or [])}", f"Steps at once: {params.get('concurrency')}",
                            "It then runs one small test job that the controller checks. It gets real work only when that passes."]}

    def _v_machine_approve(self, target: str, params: dict[str, Any]) -> None:
        _only(params, {"trust_zone", "repositories", "concurrency", "network_zone", "reason", "actor"})
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", target):
            raise IntentInvalid("The target is the machine's ID: lower-case letters, digits and dashes (see forgecommand machine pending).")
        if params.get("trust_zone") not in ("managed", "restricted", "untrusted"):
            raise IntentInvalid("params.trust_zone must be managed, restricted or untrusted (untrusted is only for a Kubernetes cluster whose pods cannot have their own user namespace).")
        repositories = params.get("repositories")
        if not isinstance(repositories, list) or not repositories or len(repositories) > 64 or not all(isinstance(item, str) and 1 <= len(item) <= 200 for item in repositories):
            raise IntentInvalid("params.repositories must be a list of repository IDs (at least one).")
        concurrency = params.get("concurrency")
        if isinstance(concurrency, bool) or not isinstance(concurrency, int) or not 1 <= concurrency <= 64:
            raise IntentInvalid("params.concurrency must be a whole number from 1 to 64.")
        if params.get("network_zone") is not None and params["network_zone"] not in ("loopback", "private-lan", "vpn-overlay", "public-internet"):
            raise IntentInvalid("params.network_zone must be loopback, private-lan, vpn-overlay or public-internet.")
        _clean_text(params, "reason", required=False)

    def _v_machine_refuse(self, target: str, params: dict[str, Any]) -> None:
        _only(params, {"reason", "actor"})
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", target):
            raise IntentInvalid("The target is the machine's ID: lower-case letters, digits and dashes (see forgecommand machine pending).")
        _clean_text(params, "reason", required=True)

    def _require_repository_approval(self, viewer: Any, repositories: list[str]) -> None:
        """B-X2: a machine approved for a repository can be handed that repository's steps (the request text, directions and the full bundle), so approving it takes
        the same standing as letting that repository use cloud connections: an administrator, or the approve level on EVERY listed repository, read fresh now."""
        refused = [item for item in repositories if not viewer.may_grant_cloud(item)]
        if refused:
            raise IntentForbidden(f"You cannot approve a machine for {', '.join(repr(item) for item in refused[:5])}: approving a machine lets it receive that project's work, so it needs the approve level on the project "
                                  "(or an administrator). Ask the project's owner or an administrator. Nothing was changed.")

    def _x_machine_approve(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        viewer = self.viewer(principal)
        self._require_repository_approval(viewer, list(params["repositories"]))
        return self._controller().approve_machine(
            target, actor=self._actor(principal, params), admin=bool(viewer.admin_view), trust_zone=params["trust_zone"], repositories=list(params["repositories"]),
            concurrency=params["concurrency"], network_zone=params.get("network_zone") or "private-lan")

    def _x_machine_refuse(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._controller().refuse_machine(target, actor=self._actor(principal, params), reason=params["reason"])

    def _v_docs_sync(self, target: str, params: dict[str, Any]) -> None:
        _only(params, {"actor"})
        if target != DOCS_SYNC_TARGET:
            raise IntentInvalid(f"The target of docs.sync is '{DOCS_SYNC_TARGET}': it loads the documents folder as a whole.")

    DOCS_ADD_WORDS = ("Documents are added with POST /api/v1/docs: the Markdown text is the body and its path is the X-ForgeCommand-Document-Path header. "
                      "An intent request cannot carry the text, so nothing was added.")

    def _v_docs_add(self, target: str, params: dict[str, Any]) -> None:
        from . import docs_sync
        _only(params, {"actor", "path", "digest", "size"})
        if target != DOCS_ADD_TARGET:
            raise IntentInvalid(f"The target of docs.add is '{DOCS_ADD_TARGET}'.")
        problem = docs_sync.check_upload_path(params.get("path"))
        if problem is not None:
            raise IntentInvalid(problem)
        body = _DOCS_ADD_BODY.get()
        if (body is None or params.get("digest") != hashlib.sha256(body).hexdigest() or params.get("size") != len(body)
                or not isinstance(params.get("size"), int) or isinstance(params.get("size"), bool)):
            raise IntentInvalid(self.DOCS_ADD_WORDS)

    def _f_docs_add(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return {"target": target, "path": params.get("path"), "digest": params.get("digest"), "size": params.get("size")}

    def _x_docs_add(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Record the text that arrived with this intent.  The engine opens its own write transaction; none is open here."""
        from . import docs_sync
        body = _DOCS_ADD_BODY.get()
        if body is None:
            raise IntentInvalid(self.DOCS_ADD_WORDS)
        try:
            done = docs_sync.upload(self.db, params["path"], body, actor=self._actor(principal, params), is_admin=self.registry_intents._is_administrator(principal), intent_id=CURRENT_INTENT_ID.get())
        except sqlite3.Error:
            LOG.exception("docs.add could not write its records")
            raise IntentUnavailable("The document could not be added because the controller's database could not be written, so nothing was changed and no record of this attempt was kept. "
                                    "Check that the disk has room and the database is healthy, then upload it again.") from None
        return {**done, "log": self._docs_log_that_fits(done["log"]), "log_total": len(done["log"])}

    def require_docs_add(self, principal: Principal, length: int) -> None:
        """Judged before the body is read: only a signed-in person whose credential holds ``docs:write``, a body of 1 byte to 512 KB, and room on the disk."""
        from . import docs_sync, user_docs
        if not principal.is_human or principal.auth_method == "emergency":
            raise IntentForbidden("Only a signed-in person can add documents; an automation principal or an emergency session cannot. Sign in as a person, then add the document again.")
        if "docs:write" not in principal.scopes:
            if principal.via == "session":
                raise IntentForbidden("This sign-in is read-only, so it may not add documents. Sign in with an account that is not read-only, or ask an administrator.")
            raise IntentForbidden("This token may not add documents: it was issued without the docs:write scope (tokens issued before documents could be added do not have it). "
                                  f"Issue a new token that has the docs:write scope: forgecommand token issue --principal {shlex.quote(principal.principal_id)} --kind human --preset dashboard-actions --expires-in 30d")
        viewer = self.viewer(principal)
        if viewer.blocked:
            raise IntentForbidden(request_authority.refusal(viewer, what="request", level="read"))
        if length < 1:
            raise IntentInvalid("The document is empty, so there is nothing to add. Send the Markdown text as the body.")
        if length > user_docs.MAX_BYTES:
            raise IntentTooLarge(f"The document is {length} bytes, more than the {user_docs.MAX_BYTES // 1024} KB a document may be, so it was not accepted. Split it into smaller documents.")
        full = docs_sync._free_space_refusal(self.db, None, "upload")
        if full is not None:
            raise IntentUnavailable(full)

    def _v_docs_remove(self, target: str, params: dict[str, Any]) -> None:
        from . import user_docs
        _only(params, {"actor"})
        if not user_docs.is_document_id(target):
            raise IntentInvalid("The target of docs.remove is a document's name, as the Docs page shows it (lower-case letters, digits and hyphens).")

    def _f_docs_remove(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        rows = self.db.query("SELECT MAX(version) AS latest FROM user_document_versions WHERE document_id=?", (target,))
        return {"target": target, "latest_version": rows[0]["latest"] if rows else None}

    def _x_docs_remove(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Withdraw one document.  The engine opens its own write transaction; none is open here."""
        from . import docs_sync
        try:
            done = docs_sync.remove(self.db, target, actor=self._actor(principal, params), is_admin=self.registry_intents._is_administrator(principal), intent_id=CURRENT_INTENT_ID.get(),
                                    mounted_directory=os.environ.get(docs_sync.MOUNTED_ENV) or None)
        except sqlite3.Error:
            LOG.exception("docs.remove could not write its records")
            raise IntentUnavailable("The document could not be removed because the controller's database could not be written, so nothing was changed. "
                                    "Check that the disk has room and the database is healthy, then remove it again.") from None
        return {**done, "log": self._docs_log_that_fits(done["log"]), "log_total": len(done["log"])}

    def add_document(self, principal: Principal, path: str, data: bytes, *, source: str | None = None) -> dict[str, Any]:
        """POST /api/v1/docs (FC-40.1d1): add one Markdown document as the intent ``docs.add``.  Returns the run's answer (run_id, status, message, counts, log); the text is in no row of the intent."""
        self.require_docs_add(principal, len(data))
        params = {"path": path, "digest": hashlib.sha256(data).hexdigest(), "size": len(data)}
        marker = _DOCS_ADD_BODY.set(data)
        try:
            digest = self.precondition("docs.add", DOCS_ADD_TARGET, params)["precondition_digest"]
            outcome = self.submit(principal, self.new_envelope("docs.add", DOCS_ADD_TARGET, params, idempotency_key="docs-add-" + uuid.uuid4().hex, precondition_digest=digest), source=source)
        finally:
            _DOCS_ADD_BODY.reset(marker)
        if outcome["outcome"] != "SUCCEEDED":
            raise IntentUnavailable(outcome["error"]["message"])
        return {"schema_version": SCHEMA_VERSION, "intent_id": outcome["intent_id"], **outcome["result"]}

    def docs_sync_last(self, principal: Principal) -> dict[str, Any]:
        """GET /api/v1/docs-sync/last (FC-40.1c4b): the log of the newest docs sync run.  Only a signed-in person who may sync (the ``docs:write`` scope) sees it, because it names the refused files.
        The scope is checked here because the read-route table has no scope column."""
        from . import docs_sync
        if not principal.is_human or principal.auth_method == "emergency" or "docs:write" not in principal.scopes:
            raise IntentForbidden("The documents sync log is for people who may load documents, and this sign-in may not. Sign in with an account that can use Sync, or ask an administrator.")
        return {"schema_version": SCHEMA_VERSION, "run": docs_sync.last_run(self.db)}

    def _f_docs_sync(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return {"target": target}

    def _x_docs_sync(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Load ``<state dir>/docs/``.  The engine opens its own write transaction; none is open here (the intent's rows were committed before this runs), so it cannot nest with the pipeline's."""
        from . import docs_sync
        try:
            done = docs_sync.sync(self.db, Path(self.db.path).parent / "docs", actor=self._actor(principal, params), is_admin=self.registry_intents._is_administrator(principal),
                                  intent_id=CURRENT_INTENT_ID.get(), mounted_directory=os.environ.get(docs_sync.MOUNTED_ENV) or None)
        except sqlite3.Error:
            LOG.exception("docs.sync could not write its records")
            raise IntentUnavailable("The documents could not be loaded because the controller's database could not be written, so no document was changed and no record of this attempt was kept. "
                                    "Check that the disk has room and the database is healthy, then run the sync again.") from None
        return {**done, "log": self._docs_log_that_fits(done["log"]), "log_total": len(done["log"])}

    @staticmethod
    def _docs_log_that_fits(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """The sync log as far as the intent's stored result can hold it; the whole log is kept in the run's own record."""
        kept: list[dict[str, Any]] = []
        size = 0
        for item in items:
            size += len(json.dumps(item)) + 2
            if size > DOCS_RESULT_LOG_BYTES:
                break
            kept.append(item)
        return kept

    def _f_adapter(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        acting = getattr(self._local, "principal", None)
        try:
            # (status reads the database only, so the precondition never loads adapter code for any caller, the command line included: the read plan's digest comes from here too.)
            source = self._adapter_metadata()
            item = source.status(target)["adapters"][0]
        except (ConductorError, OSError, ValueError):
            if acting is not None and acting.via == "session":
                raise ConductorError(adapter_web_module.FACTS_WORDS) from None      # (a signed-in session is never told an exception text: it can name a file)
            raise
        return {"adapter_id": target, "state": item["state"], "digest": item["digest"]}

    def _f_approve_local(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        rows = self.db.query("SELECT state FROM tasks WHERE task_id=?", (params["plan"].get("task_id"),)) if isinstance(params.get("plan"), dict) else []
        return {"plan_digest": target, "task_state": None if not rows else rows[0]["state"]}

    def _f_publication(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        rows = self.db.query("SELECT root_receipt_state FROM environment_publication_intents WHERE intent_id=?", (target,))
        return {"intent_id": target, "root_receipt_state": None if not rows else rows[0]["root_receipt_state"]}

    # executors: call the existing controller method; their results match the old CLI output
    def _x_switch(self, name: str) -> Callable[[Principal, str, dict[str, Any]], dict[str, Any]]:
        key, enabled = SWITCH_INTENTS[name]

        def execute(principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
            reason = params.get("reason")
            self._controller().set_switch(key, enabled, actor=self._actor(principal, params), reason=reason)
            result: dict[str, Any] = {key: enabled}
            if name == "controller.clear_emergency_stop":
                result["reason"] = reason
            return result
        return execute

    def _x_repository(self, paused: bool) -> Callable[[Principal, str, dict[str, Any]], dict[str, Any]]:
        def execute(principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
            self._controller().pause_repository(target, paused, actor=self._ledger_actor(principal, params))
            return {"paused" if paused else "resumed": target}
        return execute

    def _x_review(self, decision: str) -> Callable[[Principal, str, dict[str, Any]], dict[str, Any]]:
        def execute(principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
            directions = params.get("directions") if decision == "approve" else None
            if directions is None:
                self._controller().review_task(target, decision, params["reason"], actor=self._actor(principal, params))
                return {decision: target}
            # FC-33.2: the destination is chosen now, under the execution lock, and the authority for THAT destination is judged before the approval is written: lacking it, nothing changes.  The approval's
            # own transaction then checks that the request's remaining work is still what the destination was chosen from.
            refusal, plan = self._approval_direction_check(principal, "task.approve", target)
            if refusal is not None:
                raise IntentForbidden(refusal)
            self._controller().review_task(target, decision, params["reason"], actor=self._actor(principal, params), with_direction=True, guard=self._direction_guard(plan))
            outcome = self._send_approval_direction(principal, plan, target, str(directions), self._task_name(target))      # (the approval stands whatever happens to the direction)
            return {decision: target, "direction": outcome, "message": outcome["words"]}
        return execute

    # ---- FC-33.2: "Approve with direction" - the approval, then the same words as a direction to the request (or as the project's next instruction when nothing is left to run)
    NO_REQUEST_WORDS = ("This step was not made by a Work request, so there is no request to steer and no project to queue a direction in. Approve it without a direction. Nothing was approved.")

    def _task_name(self, task_id: str | None) -> str:
        from . import task_names
        rows = self.db.query("SELECT objective,display_name FROM tasks WHERE task_id=?", (task_id,)) if task_id else []
        return task_names.fallback_name(rows[0]["display_name"], rows[0]["objective"]) if rows else "a step"

    def _approval_direction_plan(self, intent_type: str, target: str) -> dict[str, Any]:
        """Where the words of an "Approve with direction" go: ``{"request_id", "work_project_id", "route": "steer" | "queue" | None, "approving": [task ids]}``.  Never raises; ``route`` is None when the
        step belongs to no Work request (or its request cannot be read), which the callers turn into plain words."""
        try:
            requests = self._requests()
            if intent_type == "changeset.approve":
                from . import change_sets
                with self._controller().db.transaction(immediate=False) as connection:
                    view = change_sets.derive(connection, target, controller=self._controller())
                request_id, approving = view.get("request_id"), {str(step["task_id"]) for step in view["steps"] if step["state"] in change_sets._REVIEW}
            else:
                request_id, approving = requests.request_of_task(target), {target}
            if not request_id:
                return {"request_id": None, "work_project_id": None, "route": None, "approving": sorted(approving)}
            route = requests.approval_direction_route(str(request_id), approving)
            return {**route, "approving": sorted(approving)}
        except ConductorError:
            return {"request_id": None, "work_project_id": None, "route": None, "approving": []}

    def _approval_direction_refusal(self, principal: Principal, intent_type: str, target: str) -> str | None:
        """Plain words when this person may approve but may not also send the direction (what steering the request, or queueing in its project, needs), else ``None``.  Judged before anything changes
        (and again, for the destination chosen at that moment, as the intent runs); the page does not offer the choice to a person this refuses."""
        return self._approval_direction_check(principal, intent_type, target)[0]

    def _approval_direction_check(self, principal: Principal, intent_type: str, target: str) -> tuple[str | None, dict[str, Any]]:
        """``(refusal or None, the plan)``: the destination is read now (steer or queue) and the authority for THAT destination is judged against it."""
        if "work:submit" not in principal.scopes:
            return (("Your credentials do not include the 'work:submit' scope that sending a direction needs, so \"Approve with direction\" is not available to you. Approve without a direction, "
                     "or ask an administrator for a token with that scope. Nothing was approved."), {"route": None, "approving": []})
        plan = self._approval_direction_plan(intent_type, target)
        return self._plan_authority_refusal(principal, plan), plan

    def _plan_authority_refusal(self, principal: Principal, plan: Mapping[str, Any]) -> str | None:
        if plan["route"] is None:
            return self.NO_REQUEST_WORDS
        if plan["route"] == "steer":
            try:
                what, project, asker = self._target_work("request.direction", str(plan["request_id"]), {})
            except ConductorError:
                return request_authority.not_shared("request")
            viewer = self.viewer(principal)
            if viewer.acts_all or viewer.can(project, asker, "edit"):
                return None
            return (request_authority.refusal(viewer, what=what, level="edit", project=project) if viewer.can_read(project, asker) else request_authority.not_shared(what))
        if plan["work_project_id"] is None:
            return self.NO_REQUEST_WORDS
        refused = self._work_project_refusal(principal, str(plan["work_project_id"]), "edit")
        return None if refused is None else f"{refused[1]} Approve without a direction. Nothing was approved."

    def _direction_guard(self, plan: Mapping[str, Any]) -> Callable[[Any], None]:
        """Run inside the transaction that writes the approval, before it writes anything: the request must still have (or still not have) work left, exactly as the destination was chosen, or nothing is approved."""
        def guard(connection: Any) -> None:
            if plan.get("request_id") and self._requests().work_left(connection, str(plan["request_id"]), set(plan.get("approving") or [])) != bool(plan.get("steps_left")):
                raise ConductorError("The work left for this request changed while your decision was being sent, so the words would go somewhere other than you were shown. Nothing was approved. "
                                     "Look at the request again, then decide.")
        return guard

    def _send_approval_direction(self, principal: Principal, plan: Mapping[str, Any] | None, task_id: str | None, text: str, name: str) -> dict[str, Any]:
        """The second half of an "Approve with direction": steer the request, or queue the words as the project's next instruction.  The approval is already recorded and is never undone by what happens
        here; a direction that cannot be delivered is told plainly (to the person and in the thread) and the approval stands."""
        route = None if plan is None else plan.get("route")
        local = principal.auth_method in LOCAL_AUTH_METHODS
        try:
            if route is None or plan is None or not plan.get("request_id"):
                raise ConductorError(self.NO_REQUEST_WORDS.replace(" Nothing was approved.", ""))
            if route == "steer":
                done = self._requests().direct(principal.principal_id, local, str(plan["request_id"]), text, human=principal.is_human, approved_task=task_id)
                return {"sent": True, "route": "steer", "request_id": plan["request_id"], "direction_id": done.get("direction_id"),
                        "words": "Approved. Your direction was sent to the request; the steps that are left pick it up at their next checkpoint."}
            if not plan.get("work_project_id"):
                raise ConductorError(self.NO_REQUEST_WORDS.replace(" Nothing was approved.", ""))
            refused = self._work_project_refusal(principal, str(plan["work_project_id"]), "edit")
            if refused is not None:
                raise ConductorError(refused[1])
            queued = self.instructions.queue(str(plan["work_project_id"]), text, author_id=member_id_of(self.viewer(principal)), principal_id=principal.principal_id, is_local=local,
                                             actor=principal.principal_id, approved_task=task_id)
            return {"sent": True, "route": "queue", "work_project_id": plan["work_project_id"], "instruction_id": queued.get("instruction_id"),
                    "words": "Approved. Nothing is left to run for this request, so your direction was queued as the project's next instruction."}
        except ConductorError as exc:
            reason = " ".join(str(exc).split())[:400]
        except Exception:  # noqa: BLE001 - the approval stands; the direction's trouble is told, not hidden
            LOG.exception("the direction sent with an approval could not be delivered")
            reason = "The controller could not deliver it; see its log."
        words = f"Approved. Your direction was not sent: {reason} The approval stands, and nothing else was changed."
        self._tell_direction_failed(plan, task_id, name, reason)
        return {"sent": False, "route": route, "words": words}

    def _tell_direction_failed(self, plan: Mapping[str, Any] | None, task_id: str | None, name: str, reason: str) -> None:
        """One controller message in the work project's thread: the approval happened and its direction was not delivered (never raises)."""
        try:
            project = None if plan is None else plan.get("work_project_id")
            if not project:
                return
            refs = {key: str(value) for key, value in (("request", plan.get("request_id")), ("task", task_id)) if value}      # type: ignore[union-attr]
            with self.db.transaction() as connection:
                project_messages_module.append(connection, str(project), "controller", "controller",
                                               project_messages_module.WORDING["approval_direction_failed"].format(objective=project_messages_module.quote(name, 120), reason=project_messages_module.quote(reason, 400)),
                                               f"approval_direction:{CURRENT_INTENT_ID.get() or uuid.uuid4().hex}", refs=refs)
        except Exception:  # noqa: BLE001 - the thread note is a courtesy; the answer the person gets says the same
            LOG.warning("the thread note about an undelivered direction could not be written")

    def _x_acknowledge(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from .runtime_failures import acknowledge_runtime_failures
        controller = self._controller()
        return acknowledge_runtime_failures(controller.db, target=target, actor=self._actor(principal, params), reason=params["reason"],
                                            controller_version=__version__, policy_version=controller.policy.version)

    def _x_cancel(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        # FC-31.2: the real principal and the person's reason are recorded (automation without a reason keeps the fixed words, but is still named)
        who = {"actor": self._actor(principal, params), "reason": params.get("reason"), "actor_kind": "person" if principal.is_human else "automation",
               "actor_name": (lambda account: account.get("name") if account else None)(self.viewer(principal).account)}
        if params.get("attempt_id") is None:
            return self._controller().cancel_task(target, **who)
        with self._attempt_conflict():
            return self._controller().cancel_task(target, attempt_id=params["attempt_id"], **who)

    @staticmethod
    @contextlib.contextmanager
    def _attempt_conflict() -> Iterator[None]:
        """FC-22.3 (D-064): the executor's own check of ``attempt_id`` (made inside its transaction) refuses with ``AttemptMoved``; it is answered as the pipeline's conflict, in the same words."""
        try:
            yield
        except attempt_binding.AttemptMoved as exc:
            raise IntentConflict(str(exc)) from exc

    def _x_hold(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from . import task_holds
        with self._attempt_conflict():
            return task_holds.hold(self._controller(), target, mode=params.get("mode") or task_holds.FINISH_STEP, reason=params.get("reason"), actor=self._actor(principal, params),
                                   attempt_id=params.get("attempt_id"))

    def _folder_gates(self, principal: Principal, repository_id: str) -> None:
        """FC-37.13d2b1: what both folder intents need before anything else, judged under the execution lock: SHADOW mode (a write and its restore are one act there; outside it is a later package), the emergency stop off
        (they change files), and rule 2 today with the account and identity the folder was first imported under.  A setting that cannot be read refuses.  ``FolderWriteRefused`` says what failed and what to do."""
        from .folder_write import FolderWriteRefused, check_bound_folder
        controller = self._controller()
        if controller.settings.rollout_mode != "SHADOW":
            raise FolderWriteRefused("Writing to a person's folder, and putting a write back, are available only in SHADOW mode, and this controller is not in it.", "Ask an administrator.")
        if self._db_flag("emergency_stop"):
            raise FolderWriteRefused("The emergency stop is on, and a write to a folder changes files.", "Clear the emergency stop first, then try again.")
        try:
            folders = self._writable_folders()
        except Exception:      # noqa: BLE001 - fail closed
            raise FolderWriteRefused("The list of folders that may receive work cannot be read now.", "Ask an administrator to run forgecommand setup setting list on the workstation to see what is wrong, then try again.") from None
        check_bound_folder(controller, repository_id, folders, self.viewer(principal))

    def _folder_copies_root(self) -> Path:
        return Path(self._controller().settings.runtime_dir) / "folder-copies"      # (beside the other private stores, wherever ``runtime_dir`` is: a backup does not hold it)

    @staticmethod
    def _folder_text(text: str) -> dict[str, Any]:
        """The report of a finished write, short enough that the stored result is never replaced by a bare digest (the whole report is on the write's record)."""
        return {"text": text[:FOLDER_TEXT_LIMIT], "text_cut": len(text) > FOLDER_TEXT_LIMIT}

    def _x_folder_write(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from . import folder_swap, folder_write
        controller = self._controller()
        actor = self._actor(principal, params)
        rows = self.db.query("SELECT repository_id FROM tasks WHERE task_id=?", (target,))
        if not rows:
            raise folder_write.FolderWriteRefused("There is no such step.", "Check the step's name.")
        self._folder_gates(principal, str(rows[0][0]))
        waiting = folder_write.unwritten_dependencies(controller, target)
        if waiting:
            listed = "; ".join(f"{name} ({why})" for name, why in waiting[:5]) + (f"; and {len(waiting) - 5} more" if len(waiting) > 5 else "")
            raise folder_write.FolderWriteRefused(f"This step builds on earlier steps that are not written to the folder: {listed}.", "Write those first, in order, then write this one.")
        plan = folder_write.plan_write(controller, target, self._writable_folders(), self.viewer(principal))      # (nothing between the plan and the write: a plan is never kept or reused)
        if plan.route == folder_write.BUNDLE_ROUTE:        # (a folder with Git: FC-37.13e hands over a bundle and the commands to take it in; nothing in the person's repository is run or moved)
            from . import folder_bundle
            given = folder_bundle.carry_out(controller, plan, actor, self._folder_copies_root(), controller.settings.workspace_directory())
            if given.state != "DONE":
                raise folder_write.FolderWriteFailed(False, given.write_id, given.report, handed=True)
            return {"write_id": given.write_id, "status": given.state, **self._folder_text(given.report), "left": [], "left_more": 0, "commands": list(given.commands), "branch": given.branch}
        done = folder_swap.carry_out(controller, plan, actor, self._folder_copies_root())
        if done.state != "DONE":
            raise folder_write.FolderWriteFailed(False, done.write_id, done.report)
        return {"write_id": done.write_id, "status": done.state, **self._folder_text(done.report), "left": [], "left_more": 0}

    def _x_folder_restore(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from . import folder_swap, folder_write
        controller = self._controller()
        actor = self._actor(principal, params)
        write_id = params["write_id"]
        rows = self.db.query("SELECT repository_id, route FROM folder_writes WHERE write_id=? AND task_id=?", (write_id, target))
        if not rows:
            raise folder_write.FolderWriteRefused("This step has no write with that name.", "Check the name of the write and of the step.")
        self._folder_gates(principal, str(rows[0][0]))
        done = folder_swap.restore_write(controller, write_id, actor, self._folder_copies_root())
        if done.state != "RESTORE_DONE":
            raise folder_write.FolderWriteFailed(True, done.write_id, done.report, handed=rows[0][1] == folder_write.BUNDLE_ROUTE)
        total = len(done.left)
        newest = self.db.query("SELECT detail_json FROM folder_write_events WHERE write_id=? ORDER BY event_id DESC LIMIT 1", (write_id,))
        try:      # (the record knows how many were left beyond those the result lists)
            detail = json.loads(newest[0][0])
            total = max(total, len(detail["left"]) + int(detail["left_more"]))
        except (IndexError, KeyError, TypeError, ValueError):
            pass
        kept = [item[:FOLDER_LEFT_ITEM] for item in done.left[:FOLDER_LEFT_SHOWN]]
        return {"write_id": done.write_id, "status": done.state, **self._folder_text(done.report), "left": kept, "left_more": total - len(kept)}

    def _x_release_hold(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from . import task_holds
        return task_holds.release(self._controller(), target, reason=params.get("reason"), actor=self._actor(principal, params))

    def _v_release_high_risk(self, target: str, params: dict[str, Any]) -> None:
        from . import task_holds
        _only(params, {"reason", "actor", "step_up"})
        if not PLAN_ID_TEXT.fullmatch(target):
            raise IntentInvalid("The target is the id of the plan whose hold is being released: 1 to 200 letters, digits, dots, colons, underscores or hyphens. Nothing was released.")
        text = _clean_text(params, "reason", required=True, limit=task_holds.MAX_REASON)
        if looks_secret(str(text)):
            raise IntentInvalid("params.reason looks like it contains a password, key or token. It is kept in the audit trail, so it was not used. Take the secret out and say why in words.")

    def _f_release_high_risk(self, target: str, _params: dict[str, Any]) -> dict[str, Any]:
        """The tasks of the plan the template's hold still holds, each with the hold's event id: a release prepared against one state is refused (412) when a task was released, held again or finished
        since, or the plan changed."""
        from . import task_holds
        with self.db.transaction(immediate=False) as connection:
            held = task_holds.template_held_tasks(connection, target)
        return {"plan_id": target[:200], "held_tasks": [[item["task_id"], item["event_id"]] for item in held]}

    def _x_release_high_risk(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Release the template hold on every task of the plan, in one transaction (``task_holds.release_template_high_risk``).  The workstation needs no proof (the result records how).  A signed-in
        session (an administrator's, judged before this) spends a step-up proof of purpose ``plan.release_high_risk`` bound to the digest of the held tasks, this session and this account, first;
        a failure after that says the confirmation was used and nothing was released.  Nobody else gets here: a token or an unknown kind of sign-in is refused."""
        from . import task_holds
        actor = self._actor(principal, params)
        reauth: dict[str, Any] = {"reauthenticated_by": step_up_module.LOCAL, "step_up_id": None}
        if principal.auth_method not in LOCAL_AUTH_METHODS:
            viewer = self.viewer(principal)
            if not principal.is_human or principal.auth_method == "emergency" or viewer.account is None or not viewer.admin or viewer.blocked:      # (the live admin session was judged before this: spec.admin)
                raise IntentForbidden(PLAN_RELEASE_ADMIN_WORDS)
            account_id = str(viewer.account["account_id"])
            digest = self.precondition_digest("plan.release_high_risk", target, params)
            reauth = self._consume_step_up(principal, step_up_module.PLAN_RELEASE, digest, params, {"account_id": account_id}, carry_spent_proof=True)
            self._audit_step_up(principal, "STEP_UP_USED", "a confirmation was used for this high-risk plan release attempt (the intent's outcome says whether it was released)",
                                {"purpose": step_up_module.PLAN_RELEASE, "target": digest, "plan_id": target, "account_id": account_id, **reauth}, "SUCCEEDED")
        try:
            result = task_holds.release_template_high_risk(self._controller(), target, reason=params["reason"], actor=actor)
        except ConductorError as exc:
            if reauth["step_up_id"] is None:
                raise
            raise ConfirmationUsed(f"The plan was not released: {exc} Your confirmation was used and nothing was released. Read the plan again, confirm and release it.", reauth) from exc
        except Exception:
            if reauth["step_up_id"] is None:
                raise
            LOG.exception("a high-risk plan release failed unexpectedly after its confirmation was used")
            raise ConfirmationUsed("The controller could not complete the release. Your confirmation was used and nothing was reported as released; see the controller log, "
                                   "read the plan again, confirm and release it.", reauth) from None
        return {**result, **reauth}

    def _x_changeset_stop(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._requests().change_sets().stop(principal.principal_id, principal.auth_method in LOCAL_AUTH_METHODS, target, human=principal.is_human,
                                                   actor=self._ledger_actor(principal, params), reason=params.get("reason"),
                                                   actor_name=(lambda account: account.get("name") if account else None)(self.viewer(principal).account))

    @property
    def stopped(self) -> Any:
        """Retry-with-directions and the automatic repair of plans that cannot run (Stage 16g)."""
        if self._stopped_cache is None:
            from .stopped_work import StoppedWork
            self._stopped_cache = StoppedWork(controller_provider=self._controller, requests_provider=self._requests, holds_plans=self._holds_plans)
        return self._stopped_cache

    def _x_retry_directions(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        with self._attempt_conflict():
            return self.stopped.retry_with_directions(principal.principal_id, principal.auth_method in LOCAL_AUTH_METHODS, target, params["directions"],
                                                      actor=self._ledger_actor(principal, params), human=principal.is_human,
                                                      **({"attempt_id": params["attempt_id"]} if params.get("attempt_id") else {}),
                                                      **({"extra_round": True} if params.get("extra_round") else {}))

    def recover_plans(self) -> list[dict[str, Any]]:
        """Run the bounded automatic repair of confirmed tasks that stopped on a plan defect (called by the serving loop; never raises)."""
        try:
            return self.stopped.recover()
        except Exception:  # noqa: BLE001 - a repair problem must never stop the controller loop
            LOG.warning("automatic repair of plans that could not run failed")
            return []

    def _x_requalify(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        candidates = params.get("agent_tool_candidates")
        return self.requalifier.start(principal.principal_id, fleet_id=target, **({"agent_tool_candidates": candidates} if candidates else {}))

    def _x_time_limits(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from . import fleet_time_limits
        return fleet_time_limits.change(self.requalifier.controller(), principal.principal_id, fleet_id=target, activation_event_id=params["activation_event_id"],
                                        time_limits=params["time_limits"], ledger_actor=ledger_actor(principal.principal_id), clock=self._clock,
                                        is_administrator=self.registry_intents._is_administrator(principal), hold_seconds=params.get("hold_seconds"), requalifier=self.requalifier)

    def _x_requalify_activate(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.requalifier.activate(principal.principal_id, target, params["plan_digest"])

    def _x_retry_activation(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.requalifier.retry_activation(principal.principal_id, target, params["plan_digest"], params["reason"].strip())

    def _x_requalify_cancel(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self.requalifier.cancel(principal.principal_id, target)

    def _x_work_submit(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        # Every submission is a request (D-023).  Without params.kind it is planned as work at once (the Stage 16 behaviour); the dashboard sends AUTO.
        # FC-30: every request belongs to one work project: the one named (the asker needs the collaborator role in it, judged in _authorize) or a new one the asker owns.  The role never widens
        # repository access: the request is judged by the repository rules exactly as before.
        named = params.get("work_project_id")
        if named:
            project = self.work_projects.get(str(named))
            if project is None:
                raise WorkProjectNotFound("That project is not known to you.")
            if project["state"] == "DELETED":
                raise WorkProjectNotFound("That project is not known to you.")
            if project["state"] == "ARCHIVED":
                raise WorkProjectError(f"{ARCHIVED_WORDS} Nothing was sent.")
            if project["state"] != "ACTIVE":
                raise WorkProjectError("This project is not active, so it takes no new work. Start a new project, or ask its owner to continue it. Nothing was sent.")
        project_id = str(named) if named else new_work_project_id()
        text = params["request"].strip()
        result = self._requests().submit(principal.principal_id, text, params.get("repository_id"), params.get("risk") or "MEDIUM", kind=params.get("kind"),
                                         allow_cloud=bool(params.get("allow_cloud")), is_local=principal.auth_method in LOCAL_AUTH_METHODS, human=principal.is_human, work_project_id=project_id,
                                         **({"group_id": params["group_id"]} if params.get("group_id") else {}),
                                         **({"folder": params["folder"]} if params.get("folder") is not None else {}),
                                         **({"folder_digest": params["folder_digest"]} if params.get("folder_digest") is not None else {}),
                                         **({"group_snapshot": params["group_snapshot"]} if params.get("group_snapshot") else {}),
                                         **({"document_ids": params["document_ids"], "send_anyway": params.get("send_anyway") or []} if params.get("document_ids") else {}))
        try:      # the request file exists; its link to the project is bookkeeping that must never turn that into a failure (the linker repairs a missing row from the file's own field)
            subject = None if named else subject_of(_RequestFiles(self._requests).load(str(result["request_id"])))      # (FC-32.1b: what a new project is started on; the projector fills it in later when the file does not say yet)
            self.work_projects.register_submitted(str(result["request_id"]), project_id, text, member_id_of(self.viewer(principal)), principal.principal_id, subject=subject)
        except Exception:  # noqa: BLE001
            LOG.warning("request %s could not be linked to its work project now; the linker will do it", result.get("request_id"))
        return {**result, "work_project_id": project_id}

    # ------------------------------------------------------------------------------------------- M12: run / objective submit from the workstation
    OBJECTIVE_WORKSTATION_ONLY = ("Only the workstation's own command line can send this, because it names a folder and files on the controller's own disk. "
                                  "Ask for work from the Work page instead. Nothing was changed.")

    @staticmethod
    def _f_objective(target: str, params: dict[str, Any]) -> dict[str, Any]:
        return {"request": "objective"}

    @staticmethod
    def _v_string_list(params: Mapping[str, Any], key: str, limit: int = 64) -> None:
        value = params.get(key, [])
        if not isinstance(value, list) or len(value) > limit or any(not isinstance(item, str) or not item or len(item) > 4096 for item in value):
            raise IntentInvalid(f"params.{key} must be a list of at most {limit} non-empty texts.")

    def _v_objective_run(self, target: str, params: dict[str, Any]) -> None:
        from .run import MAX_PROMPT_CHARS
        from .work_plans import RISKS
        if target != "objective":
            raise IntentInvalid("This intent's target is 'objective'.")
        _only(params, {"prompt", "cwd", "repository", "scopes", "checks", "risk", "local_only", "clarification_answers"})
        _clean_text(params, "prompt", required=True, limit=MAX_PROMPT_CHARS)
        if not isinstance(params.get("cwd"), str) or not params["cwd"].startswith("/") or len(params["cwd"]) > 4096:
            raise IntentInvalid("params.cwd must be the absolute path of the folder the command was run in.")
        _clean_text(params, "repository", required=False, limit=4096)
        for key in ("scopes", "checks", "clarification_answers"):
            self._v_string_list(params, key)
        if params.get("risk", "MEDIUM") not in RISKS:
            raise IntentInvalid(f"params.risk must be one of: {', '.join(RISKS)}.")
        if not isinstance(params.get("local_only", False), bool):
            raise IntentInvalid("params.local_only must be true or false.")

    def _objective_principal(self, principal: Principal) -> None:
        if principal.auth_method not in LOCAL_AUTH_METHODS or not principal.is_human:
            raise IntentForbidden(self.OBJECTIVE_WORKSTATION_ONLY)

    def _p_objective_run(self, principal: Principal, _target: str, params: dict[str, Any]) -> None:
        """The planner call: slow, and nothing is persisted by it (``RunService.prepare``), so it runs before the execution lock; the commit runs under it."""
        self._objective_principal(principal)
        try:
            outcome: Any = self.run_service().prepare(
                params["prompt"], cwd=params["cwd"], repository=params.get("repository"), scopes=list(params.get("scopes", [])), checks=list(params.get("checks", [])),
                risk=params.get("risk", "MEDIUM"), local_only=bool(params.get("local_only", False)), clarification_answers=params.get("clarification_answers"))
        except ConductorError as exc:      # (a refusal in the planner's own words: recorded as this intent's failure by the locked step, not lost as an internal error)
            outcome = exc
        self._local.objective_run = (id(params), outcome)

    def _x_objective_run(self, principal: Principal, _target: str, params: dict[str, Any]) -> dict[str, Any]:
        self._objective_principal(principal)
        stashed = getattr(self._local, "objective_run", None)
        self._local.objective_run = None
        if stashed is None or stashed[0] != id(params):
            raise IntentInvalid("The plan for this request was not made in this call, so nothing was started. Run the command again.")
        outcome = stashed[1]
        if isinstance(outcome, ConductorError):
            raise outcome
        if outcome.prepared is not None:
            outcome = self.run_service().commit(outcome.prepared, actor=self._ledger_actor(principal, params))
        return {"status": outcome.status, "body": outcome.body}

    def _v_objective_submit(self, target: str, params: dict[str, Any]) -> None:
        if target != "objective":
            raise IntentInvalid("This intent's target is 'objective'.")
        _only(params, {"brief", "plan", "risk", "documentation_policy", "priority", "attempt_limit"})
        if not isinstance(params.get("brief"), dict) or (params.get("plan") is not None and not isinstance(params["plan"], dict)):
            raise IntentInvalid("params.brief is the task brief, and params.plan (optional) the plan, each as a JSON object.")
        if params.get("risk", "MEDIUM") not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise IntentInvalid("params.risk must be one of: LOW, MEDIUM, HIGH, CRITICAL.")
        if params.get("documentation_policy", "auto") not in {"auto", "required", "none"}:
            raise IntentInvalid("params.documentation_policy must be auto, required or none.")
        for key, default in (("priority", 100), ("attempt_limit", 3)):
            value = params.get(key, default)
            if not isinstance(value, int) or isinstance(value, bool):
                raise IntentInvalid(f"params.{key} must be a whole number.")

    def _x_objective_submit(self, principal: Principal, _target: str, params: dict[str, Any]) -> dict[str, Any]:
        from .contracts import TaskBrief
        from .orchestration import PlanSpec
        self._objective_principal(principal)
        return self._controller().submit_objective(
            TaskBrief.from_object(params["brief"]), risk_class=params.get("risk", "MEDIUM"), documentation_policy=params.get("documentation_policy", "auto"),
            priority=params.get("priority", 100), attempt_limit=params.get("attempt_limit", 3),
            plan_spec=PlanSpec.from_object(params["plan"]) if params.get("plan") is not None else None, actor=self._ledger_actor(principal, params))

    def _x_work_confirm(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        result = self._work().confirm(principal.principal_id, principal.auth_method in LOCAL_AUTH_METHODS, target, params["plan_digest"], human=principal.is_human)
        try:  # the plan is already confirmed and recorded; linking the request to it is bookkeeping that must never turn that into a failure
            self._requests().note_confirmed(target, result, principal.principal_id, person=principal.is_human)
        except Exception:  # noqa: BLE001
            LOG.warning("the request for plan %s could not be linked to its confirmed plan", target)
        return result

    def _x_work_discard(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        result = self._work().discard(principal.principal_id, principal.auth_method in LOCAL_AUTH_METHODS, target, human=principal.is_human)
        try:
            self._requests().note_discarded(target, principal.principal_id)
        except Exception:  # noqa: BLE001
            LOG.warning("the request for plan %s could not be marked canceled", target)
        return result

    def _f_request(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._requests().facts(target)

    def _f_request_direction(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._requests().direction_facts(target, params.get("attempt_id"))

    def _f_request_agent(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        principal = getattr(self._local, "principal", None)
        if principal is None:
            return {"request_id": target, "questions": []}
        connection = getattr(self._local, "precondition_connection", None)
        questions = self._requests().agent_questions(target, principal.principal_id, principal.auth_method in LOCAL_AUTH_METHODS, principal.is_human,
                                                     connection=connection, authorize=connection is None)
        return {"request_id": target, "questions": questions}

    def _x_request_direction(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        with self._attempt_conflict():
            return self._requests().direct(principal.principal_id, principal.auth_method in LOCAL_AUTH_METHODS, target, params["direction"], interrupt=bool(params.get("interrupt")),
                                           document_ids=params.get("document_ids") or [], send_anyway=params.get("send_anyway") or [], human=principal.is_human,
                                           **({"attempt_id": params["attempt_id"]} if params.get("attempt_id") else {}))

    def _x_request_agent(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._requests().answer_agent_question(target, principal.principal_id, principal.auth_method in LOCAL_AUTH_METHODS, principal.is_human,
                                                      params["question_id"], params["answer"], params["task_id"])

    def _f_request_clear(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._requests().clear_facts(target)

    def _f_request_clear_finished(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        who = getattr(self._local, "principal", None)
        if who is None:   # the workstation's own view: everything
            return self._requests().clear_finished_facts()
        return self._requests().clear_finished_facts(who.principal_id, who.auth_method in LOCAL_AUTH_METHODS, who.is_human)

    def _f_request_allow_cloud(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._requests().allow_cloud_facts(target)

    def _f_request_plan_again(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._requests().plan_again_facts(target)

    def _x_request_plan_again(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._requests().plan_again(principal.principal_id, principal.auth_method in LOCAL_AUTH_METHODS, target, human=principal.is_human)

    def _f_request_revoke_cloud(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._requests().revoke_cloud_facts(target)

    def _x_request_revoke_cloud(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._requests().revoke_cloud(principal.principal_id, principal.auth_method in LOCAL_AUTH_METHODS, target, human=principal.is_human)

    def _f_request_restore(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._requests().restore_facts(target)

    def _x_request_clear(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._requests().clear(principal.principal_id, principal.auth_method in LOCAL_AUTH_METHODS, target, human=principal.is_human)

    def _x_request_clear_finished(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._requests().clear_finished(principal.principal_id, principal.auth_method in LOCAL_AUTH_METHODS, human=principal.is_human)

    def _x_request_allow_cloud(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._requests().allow_cloud(principal.principal_id, principal.auth_method in LOCAL_AUTH_METHODS, target, human=principal.is_human,
                                            **({"folder_digest": params["folder_digest"]} if params.get("folder_digest") is not None else {}))

    def _x_request_restore(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._requests().restore(principal.principal_id, principal.auth_method in LOCAL_AUTH_METHODS, target, human=principal.is_human)

    def _x_request_switch(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._requests().switch_kind(principal.principal_id, principal.auth_method in LOCAL_AUTH_METHODS, target, params["kind"],
                                            params.get("repository_id"), params.get("new_project"), human=principal.is_human, work_project_id=params.get("work_project_id"))

    def _x_request_cancel(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._requests().cancel(principal.principal_id, principal.auth_method in LOCAL_AUTH_METHODS, target, params.get("reason"), human=principal.is_human)

    def _x_abandon(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._controller().abandon_machine(target, actor=self._actor(principal, params), reason=params["reason"])

    def _adapter_session_refusal(self, principal: Principal) -> str | None:
        """PX-1f: from a signed-in session, turning adapters on or off and reading them are an administrator account's.  Any other session (an operator, a disabled account) gets the fixed words."""
        viewer = self.viewer(principal)
        return None if viewer.account is not None and viewer.admin and not viewer.blocked else adapter_web_module.ADMIN_WORDS

    @staticmethod
    def _adapter_principal_known(principal: Principal) -> bool:
        """PX-1f-1 (S7): the one rule for who may reach the adapter intents, reads and step-up: the workstation (``LOCAL_AUTH_METHODS``), a device token (``via == "token"`` and ``auth_method == "token"``)
        or a signed-in session (``via == "session"``).  Any other combination of ``via`` and ``auth_method`` is an unknown identity and fails closed."""
        return principal.auth_method in LOCAL_AUTH_METHODS or (principal.via == "token" and principal.auth_method == "token") or principal.via == "session"

    @staticmethod
    def _adapter_reason_refusal(params: Mapping[str, Any]) -> str | None:
        """PX-1f-1 (S1): a ``reason`` is stored and shown verbatim, so one that contains the request's own ``step_up`` value would copy the confirmation into the records.  Refused before anything is spent."""
        proof, reason = params.get("step_up"), params.get("reason")
        if isinstance(proof, str) and proof and isinstance(reason, str) and proof in reason:
            return "The reason must not contain the confirmation value. Nothing was changed."
        return None

    @classmethod
    def _adapter_enable_early_refusal(cls, principal: Principal, params: Mapping[str, Any], adapter_id: str | None = None, *,
                                      no_proof: Callable[[str | None], str] = adapter_web_module.no_proof_words) -> str | None:
        """PX-1f (a): a session without a step-up proof, and a kind of sign-in that is neither a token granted the scope at the workstation nor a session, are refused with nothing spent."""
        if not cls._adapter_principal_known(principal):
            return adapter_web_module.SIGN_IN_WORDS
        if principal.via == "token" and principal.auth_method == "token":
            return None      # (a proof sent by a token is ignored and never spent)
        if principal.via != "session":
            return adapter_web_module.SIGN_IN_WORDS
        return None if "step_up" in params else no_proof(adapter_id)

    def _adapter_run(self, principal: Principal, call: Callable[[Any], dict[str, Any]], adapter_id: str | None = None,
                     words: Callable[[BaseException, str | None], tuple[str, str]] = adapter_web_module.refusal) -> dict[str, Any]:
        """A lifecycle call for an intent.  For a signed-in session a failure is answered in fixed words chosen by its kind, never in the exception text (which can name a file)."""
        if principal.via != "session":
            return call(self._lifecycle())
        try:
            lifecycle = self._lifecycle()
        except (ConductorError, OSError, ValueError):
            raise ConductorError(adapter_web_module.WORDS["allowlist"][0]) from None
        try:
            return call(lifecycle)
        except ConductorError as exc:
            raise ConductorError(words(exc, adapter_id)[0]) from None

    def _adapter_audit(self, principal: Principal, params: Mapping[str, Any], reauth: Mapping[str, Any] | None = None,
                       part_of: str | None = None) -> Callable[[sqlite3.Connection, dict[str, Any]], None]:
        """PX-1f: the hook that writes ``ADAPTER_ENABLED`` / ``ADAPTER_DISABLED`` inside the transaction that appends the event, so the event never exists without the row that names the person.

        A session records the account (id and name) and the device label; the workstation and a token record the principal.  The reason, the intent id (also the row's correlation) and, for
        enabling, ``reauthenticated_by`` and ``step_up_id`` come with it.  Never a proof, a password or a code."""
        who: dict[str, Any] = {"principal": principal.principal_id}
        if principal.via == "session":
            viewer = self.viewer(principal)
            account = viewer.account
            who = {"account_id": None if account is None else account["account_id"], "account_name": None if account is None else account["name"],
                   "device_label": acc.device_label_in(self.db, principal.principal_id)}

        def write(connection: sqlite3.Connection, event: dict[str, Any]) -> None:
            enabled = event["event_type"] == "ENABLED"
            self.db.audit(connection, actor=principal.principal_id, event_type="ADAPTER_ENABLED" if enabled else "ADAPTER_DISABLED",
                          reason=("an adapter was turned on" if enabled else "an adapter was turned off") + ("" if part_of is None else " as part of a restart"),
                          controller_version=__version__, policy_version="adapter-lifecycle-1",
                          details={"adapter_id": event["adapter_id"], "event_id": event["event_id"], "reason": str(params.get("reason") or "")[:500], "auth_method": principal.auth_method,
                                   "intent_id": CURRENT_INTENT_ID.get(), **({} if part_of is None else {"part_of": part_of}), **who, **(dict(reauth) if reauth else {}), **self._source()},
                          correlation={"outcome_class": "SUCCEEDED"})
        return write

    def _adapter_confirmation(self, principal: Principal, target: str, params: dict[str, Any], *, plan: Callable[[Any], dict[str, Any]], unchanged: str, moved: str, used: str,
                              words: Callable[[BaseException, str | None], tuple[str, str]] = adapter_web_module.refusal) -> dict[str, Any]:
        """Who confirmed turning an adapter on, or restarting it (``reauthenticated_by`` and ``step_up_id``).  The workstation and a token granted the scope there send no proof.  For a session the
        plan is read again and compared with ``confirm`` with nothing spent, then the proof of purpose ``adapter.enable`` bound to that digest is spent."""
        if principal.auth_method in LOCAL_AUTH_METHODS:
            return {"reauthenticated_by": step_up_module.LOCAL, "step_up_id": None}
        if principal.via == "token" and principal.auth_method == "token":
            return {"reauthenticated_by": ADAPTER_TOKEN_REAUTH, "step_up_id": None}
        if not self._adapter_principal_known(principal) or principal.via != "session":
            raise IntentForbidden(adapter_web_module.SIGN_IN_WORDS)      # unknown kinds of sign-in fail closed (never the no-proof token path)
        viewer = self.viewer(principal)
        if viewer.account is None or not viewer.admin or viewer.blocked:
            raise ConductorError(adapter_web_module.ADMIN_WORDS)
        account_id = str(viewer.account["account_id"])
        try:
            current = self._adapter_run(principal, plan, target, words)
        except ConductorError as exc:
            raise ConductorError(f"{exc} {unchanged} and no confirmation was used.") from None
        if current["payload_sha256"] != params["confirm"]:
            raise ConductorError(moved)
        reauth = self._consume_step_up(principal, step_up_module.ADAPTER_ENABLE, params["confirm"], params, {"account_id": account_id}, carry_spent_proof=True)
        self._audit_step_up(principal, "STEP_UP_USED", used, {"purpose": step_up_module.ADAPTER_ENABLE, "target": params["confirm"], "adapter_id": target, "account_id": account_id, **reauth}, "SUCCEEDED")
        return reauth

    def _x_restart(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Turn off, then turn on, as one action: confirmed exactly as turning on is (the proof of purpose ``adapter.enable``, bound to the restart plan's digest), run in one write transaction
        (``AdapterLifecycle.restart``), with an audit row for each half.  When the Turn on half is refused the adapter stays off, and the failure says so."""
        from .adapter_lifecycle import AdapterRestartRefused
        actor = self._actor(principal, params)
        benchmark = params.get("benchmark_run_id")
        reauth = self._adapter_confirmation(
            principal, target, params, plan=lambda lifecycle: lifecycle.restart_plan(target, benchmark_run_id=benchmark), unchanged="Nothing was changed",
            moved=adapter_web_module.RESTART_MOVED_WORDS, words=adapter_web_module.restart_refusal,
            used="a confirmation was used for this adapter restart attempt (the intent's outcome says whether it was restarted)")
        hook = self._adapter_audit(principal, params, reauth, part_of="adapter.restart")
        try:
            result = self._lifecycle().restart(target, confirm=params["confirm"], actor=actor, reason=params["reason"], benchmark_run_id=benchmark, on_append=hook)
        except AdapterRestartRefused as exc:
            if reauth["step_up_id"] is None:
                raise
            if not isinstance(exc.cause, ConductorError):
                LOG.error("a restarted adapter could not be turned on again", exc_info=exc.cause)
            raise ConfirmationUsed(f"Your confirmation was used. {adapter_web_module.restart_off_words(exc.cause, target)}", reauth) from exc
        except ConductorError as exc:
            if reauth["step_up_id"] is None:
                raise
            raise ConfirmationUsed(f"{adapter_web_module.restart_refusal(exc, target)[0]} Your confirmation was used and nothing was changed.", reauth) from exc
        except Exception:
            if reauth["step_up_id"] is None:
                raise
            LOG.exception("an adapter restart failed unexpectedly after its confirmation was used")
            raise ConfirmationUsed("The controller could not complete the restart. Your confirmation was used and nothing was reported as restarted. See the controller log, check whether the "
                                   "adapter is turned on or off, then act on what you see.", reauth) from None
        return {**result, **reauth}

    def _x_enable(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Enabling an adapter binds a module into routing.  The workstation and a device token granted ``adapter:lifecycle`` there enable as before (no proof; the result records how).  A signed-in
        session (PX-1f; an administrator account, judged before this) goes through the order the contract freezes: (c) the plan is read again and its digest must equal ``confirm``, with nothing spent;
        (d) the step-up proof is spent, bound to that digest, this session and this account; (e) ``enable()``, which derives the plan again in its own write transaction.  A failure after (d) says
        that the confirmation was used and nothing was enabled."""
        actor = self._actor(principal, params)
        benchmark = params.get("benchmark_run_id")
        reauth = self._adapter_confirmation(
            principal, target, params, plan=lambda lifecycle: lifecycle.enable_plan(target, benchmark_run_id=benchmark), unchanged="Nothing was enabled",
            moved=adapter_web_module.PLAN_MOVED_WORDS, used="a confirmation was used for this adapter enable attempt (the intent's outcome says whether it was enabled)")
        hook = self._adapter_audit(principal, params, reauth)
        try:
            result = self._adapter_run(principal, lambda lifecycle: lifecycle.enable(target, confirm=params["confirm"], actor=actor, reason=params["reason"], benchmark_run_id=benchmark, on_append=hook), target)
        except ConductorError as exc:
            if reauth["step_up_id"] is None:
                raise
            raise ConfirmationUsed(f"The adapter was not turned on: {exc} Your confirmation was used and nothing was enabled.", reauth) from exc
        except Exception:
            if reauth["step_up_id"] is None:
                raise
            LOG.exception("an adapter enable failed unexpectedly after its confirmation was used")
            raise ConfirmationUsed("The controller could not complete turning on the adapter. Your confirmation was used and nothing was reported as enabled; see the controller log, "
                                   "check the adapter's state, then read its plan again, confirm it and turn it on.", reauth) from None
        return {**result, **reauth}

    def _x_disable(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Disabling needs no step-up (it only takes the adapter out of selection) but writes ``ADAPTER_DISABLED`` naming the person in the same transaction as the event (PX-1f)."""
        actor = self._actor(principal, params)
        hook = self._adapter_audit(principal, params)
        return self._adapter_run(principal, lambda lifecycle: lifecycle.disable(target, actor=actor, reason=params["reason"], on_append=hook), target)

    def _x_approve_local(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """The local publication approval.  The workstation and a device token granted ``publication:approve`` there approve as before (no proof; the result records how).  A signed-in session
        (PX-1g, G3) goes through the order the contract freezes: (c) the stateless plan checks, with nothing spent; (d) the step-up proof is spent, bound to this plan digest, this session and
        this account; (e) the controller approval.  A failure after (d) says that the confirmation was used and nothing was approved."""
        actor = self._ledger_actor(principal, params)
        lock: int | None = None
        approve: Callable[[], dict[str, Any]] = lambda: self._controller().approve_environment_publication_local(params["plan"], confirm=params["confirm"], actor=actor, reason=params["reason"])      # noqa: E731
        if principal.auth_method in LOCAL_AUTH_METHODS:
            reauth: dict[str, Any] = {"reauthenticated_by": step_up_module.LOCAL, "step_up_id": None}
        elif principal.via == "token" and principal.auth_method == "token":
            reauth = {"reauthenticated_by": TOKEN_REAUTH, "step_up_id": None}      # (a proof sent by a token is ignored and never spent)
        elif principal.via != "session":
            raise IntentForbidden(self._PUBLICATION_SIGN_IN_REFUSAL)      # unknown kinds of sign-in fail closed (never the no-proof token path)
        else:
            plan = self._publication_plan_checks(params, actor)
            viewer = self.viewer(principal)
            if viewer.account is None:
                raise ConductorError("This sign-in does not belong to a person's account, so it cannot confirm a publication approval. Nothing was approved.")
            account_id = str(viewer.account["account_id"])
            controller = self._controller()
            try:      # the repository lock is taken before the proof is spent: a busy repository refuses with nothing used (then held through the approval)
                lock = controller._publication_repository_lock(str(plan["repository_id"]))      # noqa: SLF001 - the controller's own non-blocking lock
            except ConductorError:
                raise ConductorError("The controller is checking this repository for another publication right now, so nothing was approved and no confirmation was used. Try again in a moment.") from None
            approve = lambda: controller._approve_environment_publication_local_locked(plan, confirm=params["confirm"], actor=actor, reason=params["reason"])      # noqa: E731, SLF001
            try:
                reauth = self._consume_step_up(principal, step_up_module.PUBLICATION, target, params, {"account_id": account_id})
                self._audit_step_up(principal, "STEP_UP_USED", "a confirmation was used for this approval attempt (the intent's outcome says whether it was approved)",
                                    {"purpose": step_up_module.PUBLICATION, "target": target, "account_id": account_id, **reauth}, "SUCCEEDED")
            except BaseException:
                self._release_publication_lock(lock)
                raise
        try:
            result = approve()
        except ConductorError as exc:
            if reauth["step_up_id"] is None:
                raise
            raise ConfirmationUsed(f"The approval was refused: {str(exc).rstrip('.')}. Your confirmation was used and nothing was approved. "
                                   "If the plan changed or expired, prepare the publication again, then confirm and approve; otherwise fix what is named above first.", reauth) from exc
        except Exception:
            if reauth["step_up_id"] is None:
                raise
            LOG.exception("a publication approval failed unexpectedly after its confirmation was used")
            raise ConfirmationUsed("The controller could not complete the approval. Your confirmation was used and nothing was reported as approved; see the controller log, "
                                   "check the task, then prepare the publication again, confirm and approve.", reauth) from None
        finally:
            self._release_publication_lock(lock)
        return {**result, **reauth}

    _PUBLICATION_SIGN_IN_REFUSAL = "This kind of sign-in cannot approve a publication. Approve it from a signed-in session with a fresh confirmation, or at the workstation. Nothing was approved."

    @staticmethod
    def _release_publication_lock(lock: int | None) -> None:
        if lock is not None:
            fcntl.flock(lock, fcntl.LOCK_UN)
            os.close(lock)

    def _publication_plan_checks(self, params: Mapping[str, Any], actor: str) -> dict[str, Any]:
        """PX-1g (c): the checks that need no proof and no lock, so a malformed, foreign or expired plan never spends a confirmation.  Each is also made again by the controller approval."""
        from .publication import validate_plan
        try:
            plan = validate_plan(params["plan"])
        except ConductorError as exc:
            raise ConductorError(f"The publication plan is not valid ({str(exc).rstrip('.')}), so nothing was approved and no confirmation was used. Prepare the publication again from the Review page.") from None
        if params["confirm"] != plan["plan_digest"] or actor != plan["actor"]:
            raise ConductorError("This plan was not prepared for this sign-in, or the confirmation text is not its digest, so nothing was approved and no confirmation was used. Prepare the publication again from the Review page.")
        try:
            expires = datetime.fromisoformat(str(plan["expires_at"]).replace("Z", "+00:00"))
        except ValueError as exc:
            raise ConductorError("The publication plan's timestamps are malformed, so nothing was approved and no confirmation was used. Prepare the publication again.") from exc
        if expires.tzinfo is None or datetime.now(UTC) > expires:
            raise ConductorError("The publication plan has expired (a plan lasts 60 minutes), so nothing was approved and no confirmation was used. Prepare the publication again, then confirm and approve.")
        nodes = self.db.query("SELECT task_id FROM environment_execution_nodes WHERE execution_id=? AND node_id=?", (plan["execution_id"], plan["node_id"]))
        if len(nodes) != 1 or str(nodes[0]["task_id"]) != str(plan["task_id"]):
            raise ConductorError("This plan does not belong to the task it names, so nothing was approved and no confirmation was used. Prepare the publication again from the task's own Review page.")
        return plan

    # ---- PX-1i: task.finalize_candidate
    FINALIZE_SHOWN_FILES = 50      # (the sheet shows this many changed files and the count; the digest covers all of them)
    _FINALIZE_SIGN_IN_REFUSAL = ("This kind of sign-in cannot finish the result of high-risk work. Finish it from a signed-in session with a fresh confirmation, or at the workstation "
                                 "(" + step_up_module.TASK_FINALIZE_WORKSTATION + "). Nothing was finalized.")

    def _finalize_read(self, target: str) -> tuple[dict[str, Any], list[str]]:
        """What the finalize preview and its digest are bound to, and the full sorted file list: the task, its latest attempt, the risk, and whether the controller's own check
        (the one verification makes) says this changed ACP result awaits its candidate commit.  The person types no path list; the previewed list is the manifest."""
        rows = self.db.query(
            """SELECT t.state,t.risk_class,t.current_attempt,a.attempt_id,a.base_sha,a.result_commit_sha,a.result_packet_json
               FROM tasks t LEFT JOIN attempts a ON a.task_id=t.task_id AND a.attempt_number=t.current_attempt WHERE t.task_id=?""", (target,))
        facts: dict[str, Any] = {"task_id": target, "attempt_id": None, "task_state": None, "risk_class": None, "base_sha": None, "changed_files": [], "changed_file_count": 0,
                                 "changed_files_digest": None, "needs_step_up": False, "eligible": False, "refusal": None}
        if not rows:
            facts["refusal"] = "This step is not known, so there is nothing to finalize."
            return facts, []
        row = rows[0]
        risk = str(row["risk_class"])
        facts.update(attempt_id=row["attempt_id"], task_state=row["state"], risk_class=risk, base_sha=row["base_sha"], needs_step_up=risk not in {"LOW", "MEDIUM"})      # (an unknown class fails closed to "needs a proof")
        try:
            packet = json.loads(row["result_packet_json"] or "null")
        except (TypeError, ValueError):
            packet = None
        raw = packet["changed_files"] if isinstance(packet, dict) and isinstance(packet.get("changed_files"), list) else []
        strings = [item for item in raw if isinstance(item, str) and item]
        malformed = len(strings) != len(raw) or len(set(strings)) != len(strings) or not all(is_canonical_repo_path(item) for item in strings)      # (PX-1i r2, S5 / r3, I10r3: every entry a non-empty string that is already its own canonical repository path, none twice)
        files = sorted(str(item) for item in raw)
        facts.update(changed_files=files[:self.FINALIZE_SHOWN_FILES], changed_file_count=len(files), changed_files_digest=digest_of(files))
        if row["state"] != TaskState.RESULT_PENDING:
            facts["refusal"] = "This step is not waiting for its result to be finalized (its state is " + str(row["state"]) + "), so nothing can be finalized."
        elif malformed:
            facts["refusal"] = "The worker's list of changed files is malformed (an entry that is not a plain repository path, an empty entry, a path written another way such as ./a, a//b, a/../b, an absolute or backslash path, or the same path twice), so there is nothing safe to finalize."
        elif row["attempt_id"] is None or not isinstance(packet, dict) or packet.get("status") != "SUCCESS" or not files:
            facts["refusal"] = "The worker did not report a successful result with changed files, so there is nothing to finalize."
        elif row["result_commit_sha"] not in {"", None, row["base_sha"]}:
            facts["refusal"] = "This result was already finalized (its commit is recorded), so nothing more is needed here."
        elif not self._controller()._awaits_controller_candidate_finalization(row):      # noqa: SLF001 - the controller's own check, the one verification makes
            facts["refusal"] = "The controller does not hold this result for finalization, so nothing can be finalized here."
        else:
            facts["eligible"] = True
        return facts, files

    def _f_finalize_candidate(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        facts, _files = self._finalize_read(target)
        if facts["eligible"]:
            facts["will_happen"] = [
                "The files the worker changed are recorded as one commit by the controller, inside this step's own working copy and write scope.",
                "Checks and review can then run on that commit. Finalizing is not approval: approving the step stays your separate decision.",
                "Nothing is published and nothing is merged.",
            ]
            facts["confirmation"] = ("A fresh confirmation (password or authenticator code) is needed from a signed-in session for this risk class." if facts["needs_step_up"]
                                     else "No confirmation is needed for this risk class.")
        return facts

    def _finalize_reauthorize(self, principal: Principal, target: str, params: Mapping[str, Any], connection: sqlite3.Connection | None = None) -> None:
        """PX-1i r2 (S1): the execution lock is taken after the pre-lock authorization, so an approval or a sign-in revoked in between must stop the finalize here.  The same project-level judgement
        as ``_authorize`` (approve) and the same durable credential facts the admin page uses (without the administrator role); the emergency administrator never finalizes.  Nothing is spent yet.
        PX-1i r3 (I1r3): with ``connection`` (the open write transaction that records the finalization) every read of the judgement goes through that connection, so it is made while SQLite's write
        lock is held: a revocation is either committed before it (and refuses here) or after the finalization."""
        if connection is not None:
            with self.db.reading_through(connection):
                self._finalize_reauthorize(principal, target, params)
            return
        if principal.auth_method == "emergency":
            raise IntentForbidden("The emergency administrator can make admin changes only. Nothing was finalized.")
        if principal.auth_method in LOCAL_AUTH_METHODS:
            return      # (the workstation's own operating-system account: nothing to revoke, and no step-up)
        if principal.token_id is None:
            raise IntentForbidden("This sign-in can no longer be confirmed, so nothing was finalized. Sign in again.")
        why = self._session_validity(principal.token_id, admin=False)
        if why is not None:
            raise IntentForbidden(f"This sign-in no longer qualifies ({why}), so nothing was finalized and no confirmation was used. Sign in again, then finish the result.")
        _kind, need = request_authority.INTENT_ACCESS["task.finalize_candidate"]
        viewer = self.viewer(principal)
        message = request_authority.refusal(viewer, what="request", level="read") if viewer.blocked else None
        if message is None and not viewer.acts_all:
            message = self._project_level_refusal(principal, viewer, "task.finalize_candidate", target, params, need)
        if message is not None:
            raise IntentForbidden(message.rstrip(".") + ". Nothing was finalized and no confirmation was used.")

    def _x_finalize_candidate(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Finalizing under the controller's execution path (PX-1i).  The facts are read again; a moved state refuses with nothing changed.  For HIGH/CRITICAL work a session's step-up proof
        is spent after the stateless checks and before the commit; a failure after it is spent says the confirmation was used and nothing was finalized (PX-1g order)."""
        actor = self._ledger_actor(principal, params)
        self._finalize_reauthorize(principal, target, params)      # (PX-1i r2, S1: the level and the credential are judged again under the lock, before anything is spent)
        facts, files = self._finalize_read(target)
        if not facts["eligible"]:
            raise ConductorError(str(facts["refusal"]).rstrip(".") + ". Nothing was finalized.")
        reauth: dict[str, Any] = {"reauthenticated_by": None, "step_up_id": None}
        if principal.auth_method in LOCAL_AUTH_METHODS:
            reauth = {"reauthenticated_by": step_up_module.LOCAL, "step_up_id": None}
        elif facts["needs_step_up"]:
            if principal.via == "token" and principal.auth_method == "token":
                reauth = {"reauthenticated_by": FINALIZE_TOKEN_REAUTH, "step_up_id": None}      # (mirrors publication.approve_local: a proof a token sends is ignored and never spent)
            elif principal.via != "session":
                raise IntentForbidden(self._FINALIZE_SIGN_IN_REFUSAL)      # unknown kinds of sign-in fail closed
            else:
                viewer = self.viewer(principal)
                if viewer.account is None:
                    raise ConductorError("This sign-in does not belong to a person's account, so it cannot confirm finishing a result. Nothing was finalized.")
                if "step_up" not in params:
                    raise IntentForbidden("Finishing the result of high-risk work from a signed-in session needs a fresh confirmation that it is you. Confirm with your password or authenticator code, "
                                          f"then finish it again. Nothing was finalized. (At the workstation, `{step_up_module.TASK_FINALIZE_WORKSTATION}` needs no confirmation.)")
                account_id = str(viewer.account["account_id"])
                bound = digest_of({"intent_type": "task.finalize_candidate", **self._f_finalize_candidate(target, params)})      # (the digest the person was shown; the proof is bound to it)
                reauth = self._consume_step_up(principal, step_up_module.TASK_FINALIZE, bound, params, {"account_id": account_id})
                self._audit_step_up(principal, "STEP_UP_USED", "a confirmation was used for this finalize attempt (the intent's outcome says whether it was finalized)",
                                    {"purpose": step_up_module.TASK_FINALIZE, "target": bound, "account_id": account_id, **reauth}, "SUCCEEDED")
        try:
            result = self._controller().finalize_candidate(str(facts["attempt_id"]), expected_paths=files, actor=actor,
                                                           authorize=lambda connection: self._finalize_reauthorize(principal, target, params, connection))      # (I1r3: judged again inside the durable effect)
        except ConductorError as exc:
            if reauth["step_up_id"] is None:
                raise
            raise ConfirmationUsed(f"The result was not finalized: {str(exc).rstrip('.')}. Your confirmation was used and nothing was finalized. Look at the result again, then confirm and finish it.", reauth) from exc
        except Exception:
            if reauth["step_up_id"] is None:
                raise
            LOG.exception("a candidate finalization failed unexpectedly after its confirmation was used")
            raise ConfirmationUsed("The controller could not complete the finalization. Your confirmation was used and nothing was reported as finalized; see the controller log, "
                                   "check the step, then confirm and finish it again.", reauth) from None
        return {"finalized": target, "attempt_id": result["attempt_id"], "candidate_sha": result["candidate_sha"], "changed_file_count": len(result["changed_files"]), **reauth}

    def _x_attest(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return self._controller().attest_environment_publication(target, idempotency_key=params.get("idempotency_key") or self._publication_key, attestation=params["attestation"], actor=self._ledger_actor(principal, params), reason=params["reason"])

    def _x_verify(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        # PX-1g-3 (L-a): verifying makes the controller run `git ls-remote` against the registered remote.  Under the air-gapped lock, or when the settings cannot be read
        # (fail closed), only the workstation may do that; this is judged before anything is appended or contacted.
        if principal.auth_method not in LOCAL_AUTH_METHODS and SettingsStore(self.db).current().locked:
            raise IntentForbidden(
                "Verifying a publication makes the controller contact the remote repository, and this controller is locked off the network (or its settings cannot be read), "
                "so it will not do that for a browser or a device. Nothing was contacted and nothing was recorded. "
                f"At the workstation, run `forgecommand publication publish {target}` to verify it.")
        return self._controller().verify_environment_publication(target, idempotency_key=params.get("idempotency_key") or self._publication_key, actor=self._ledger_actor(principal, params), reason=params["reason"])

    # The controller's publication ledger has its own idempotency key; it is the envelope key (per call, thread-confined).
    _local = threading.local()

    @property
    def _publication_key(self) -> str:
        return str(self._local.key)

    # ---- public helpers
    @contextlib.contextmanager
    def _acting_as(self, principal: Principal | None) -> Iterator[None]:
        """The principal whose view the facts of a precondition describe (what "Clear all finished" would clear depends on who asks)."""
        previous = getattr(self._local, "principal", None)
        self._local.principal = principal
        try:
            yield
        finally:
            self._local.principal = previous

    def precondition_digest(self, intent_type: str, target: str, params: dict[str, Any] | None = None, principal: Principal | None = None) -> str:
        """Digest of the target's current state; pass it as ``precondition_digest`` to be refused if the state moved."""
        spec = self._spec(intent_type)
        with self._acting_as(principal):
            return digest_of({"intent_type": intent_type, **spec.facts(target, params or {})})

    def _check_readable(self, principal: Principal, intent_type: str, target: str, params: Mapping[str, Any]) -> None:
        """A precondition describes the state of the target, so it is only given to a reader who may read the target (the same "not shared" for a missing one)."""
        kind, _need = request_authority.INTENT_ACCESS.get(intent_type, ("project", "approve"))
        viewer = self.viewer(principal)
        if viewer.blocked:
            raise IntentForbidden(request_authority.refusal(viewer, what="request", level="read"))
        if kind in ("instruction", "decision"):
            project = None
            found = self.instructions.get(target) if kind == "instruction" else self.decisions.get(target)
            if found is not None:
                project = found["work_project_id"]
            if project is None or not self.work_projects.standing(viewer, project).readable:
                raise IntentNotFound(WORK_PROJECT_NOT_FOUND)
            return
        if kind == "work_project":      # FC-30: the state of a project is given only to a member (or an administrator); a missing project reads the same
            if not self.work_projects.standing(viewer, target).readable:
                raise IntentNotFound("That project is not known to you.")
            return
        if viewer.sees_all:
            return
        if kind == "changeset":   # S8: a set's state, digest and round are given only to a reader of every repository in it; a missing set reads the same
            from . import change_sets
            with self.db.transaction(immediate=False) as connection:
                row = change_sets.set_row(connection, target)
            if row is None or not viewer.can_read(request_authority.GroupProject(tuple(change_sets.snapshot_members(row))), None):
                raise IntentForbidden(request_authority.not_shared("set of work"))
            return
        if kind == "system" and not (viewer.operator or viewer.acts_all):
            raise IntentForbidden("This control changes the whole system, not one project, and this device does not belong to a person's account yet. "
                                  f"An administrator can attach it at the workstation: {acc.attach_command(principal.principal_id, 'Sam')} {request_authority.ATTACH_NOTE}")
        if kind != "project" or (intent_type.startswith("task.") and not principal.is_human and viewer.legacy):
            return        # (before any account exists a service is judged by its scope alone; once accounts exist it reads only the work it asked for, S-X1)
        try:
            what, project, asker = self._target_work(intent_type, target, params)
        except ConductorError:
            raise IntentForbidden(request_authority.not_shared("request")) from None
        if not viewer.can_read(project, asker):
            raise IntentForbidden(request_authority.not_shared(what))

    def precondition(self, intent_type: str, target: str, params: dict[str, Any] | None = None, principal: Principal | None = None) -> dict[str, Any]:
        """Read-only: the current facts, their digest, and whether this intent requires the digest (FR-08).

        With a ``principal`` (a signed-in reader) the target must be one that reader may read, and the facts are that reader's own view."""
        spec = self._spec(intent_type)
        if intent_type in admin_module.KEY_INTENTS and (set(params or {}) & {"value", "code"}):
            raise IntentInvalid("A key's value and a proof code are never sent in a web address. The Admin page sends them only in the body of the request that carries the change out. Nothing was changed.")
        if intent_type in STEP_UP_INTENTS and "step_up" in (params or {}):
            raise IntentInvalid(STEP_UP_NOT_IN_URL)
        if not isinstance(target, str) or not 1 <= len(target) <= 256 or any(ord(ch) < 32 for ch in target):
            raise IntentInvalid("target must be 1 to 256 characters of text.")
        if intent_type in ADAPTER_INTENTS and principal is not None and principal.via == "session" and self._adapter_session_refusal(principal) is not None:
            raise IntentForbidden(adapter_web_module.ADMIN_WORDS)      # PX-1f: the state an adapter intent is bound to is read by an administrator's session only
        if principal is not None and request_authority.INTENT_ACCESS.get(intent_type, ("project", None))[0] in {"admin", "admin_session"}:
            message = self.admin_refusal(principal, need_session=request_authority.INTENT_ACCESS[intent_type][0] == "admin")
            if message is not None:
                raise IntentForbidden(message)
        elif principal is not None and request_authority.INTENT_ACCESS.get(intent_type, ("project", None))[0] == "plan_template":
            message = self._plan_template_refusal(principal, intent_type, target, params or {})      # (a template's state is read only by a person who may change it)
            if message is not None:
                raise IntentForbidden(message)
        elif principal is not None and request_authority.INTENT_ACCESS.get(intent_type, ("project", None))[0] == "registry":
            message = self._registry_refusal(principal, intent_type, target, params or {})      # (the state of a registry item is read only by a person who may change it)
            if message is not None:
                raise IntentForbidden(message)
        elif principal is not None:
            self._check_readable(principal, intent_type, target, params or {})
        with self._acting_as(principal):
            facts = spec.facts(target, params or {})
        return {"schema_version": SCHEMA_VERSION, "intent_type": intent_type, "target": target, "required": spec.human_only,
                "precondition_digest": digest_of({"intent_type": intent_type, **facts}), "facts": facts}

    def _time_limits_preview(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """QTA-d2c: the preview of a LOWER of the active Fleet's case time limits: an administrator with a live session (the emergency administrator makes no Fleet changes), the models that would be
        checked again, and the hold.  It runs ``fleet_time_limits.plan`` (the change's own checks, read-only); a refusal is shown as the preview's blocked words."""
        from . import fleet_requalify, fleet_time_limits
        self._spec("fleet.change_time_limits").validate(target, params)
        if principal is not None:
            if principal.auth_method == "emergency" or not self.registry_intents._is_administrator(principal):
                raise IntentForbidden(fleet_time_limits.LOWER_WORDS + " Sign in as an administrator and start an admin session, or keep every limit at or above today's.")
            if "fleet:requalify" not in principal.scopes:
                raise IntentForbidden("This sign-in cannot change the Fleet's time limits. A person signed in on a device with the full set of actions can.")
        reading = self.precondition("fleet.change_time_limits", target, params, principal=principal)
        controller = self.requalifier.controller()
        hold = params.get("hold_seconds")
        title = "Lower the time limits"
        try:
            if hold is not None:
                self.requalifier.check_hold(hold)
            planned = fleet_time_limits.plan(controller, fleet_id=target, activation_event_id=params["activation_event_id"], time_limits=params["time_limits"],
                                             is_administrator=True, ledger_actor=ledger_actor(principal.principal_id) if principal is not None else "preview", clock=self._clock)
        except fleet_requalify.RequalifyRefused as exc:
            return {"schema_version": SCHEMA_VERSION, "intent_type": "fleet.change_time_limits", "target": target, "precondition_digest": reading["precondition_digest"],
                    "preview": {"title": title, "changes": [], "warnings": [], "blocked": str(exc), "ends_your_session": False, "confirm_label": "Confirm"}}
        before, after = planned["previous_time_limits"], planned["time_limits"]
        changes = [f"{key.replace('_seconds', '').replace('_', ' ').capitalize()}: from {before[key]} s to {after[key]} s" for key in sorted(after) if after[key] != before[key]]
        warnings: list[str] = []
        if planned["requalify"]:
            seconds = fleet_requalify.HOLD_DEFAULT_SECONDS if hold is None else float(hold)
            names = "; ".join(f"{endpoint} ({', '.join(roles)})" for endpoint, roles in planned["requalify"].items())
            changes.append("These models are checked again under the shorter limits: " + names + ".")
            warnings.append(f"New work is paused while they run, at most {seconds / 3600:g} hours. Then you confirm to make the new version active; the current Fleet stays active until then.")
            note, label = "The recorded passes that still fit are carried over.", "Start the requalification"
        else:
            note, label = "Every recorded pass still fits the shorter limits, so no model is checked again.", "Create the version and activate it"
        return {"schema_version": SCHEMA_VERSION, "intent_type": "fleet.change_time_limits", "target": target, "precondition_digest": reading["precondition_digest"],
                "preview": {"title": title, "changes": changes, "warnings": warnings, "note": note, "blocked": None, "ends_your_session": False, "confirm_label": label,
                            "requalify": planned["requalify"], "carried": planned["carried"]}}

    def _retry_activation_preview(self, principal: Principal, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """P10-06: the plan the retry would activate, made now from the recorded results (nothing the page holds is trusted).  A plan that needs a workstation confirmation is shown blocked,
        with the exact commands.  The page sends the plan digest back with the yes; the apply makes the plan again and refuses if it differs."""
        from . import fleet_requalify
        probe = {"plan_digest": "0" * 64, **{key: value for key, value in params.items() if key != "plan_digest"}}
        self._spec("fleet.retry_activation").validate(target, {**probe, "reason": probe.get("reason") or "preview"})
        if principal is not None:
            if not principal.is_human or "fleet:requalify" not in principal.scopes or principal.auth_method == "emergency":
                raise IntentForbidden("This sign-in cannot activate a Fleet. A person signed in on a device with the full set of actions can; or run the activation at the workstation.")
            if self.viewer(principal).blocked:
                raise IntentForbidden("This account is disabled, so it cannot activate a Fleet. Ask an administrator.")
        reading = self.precondition("fleet.retry_activation", target, params, principal=principal)
        title = "Try the activation again"
        try:
            with self._acting_as(principal):
                described = self.requalifier.retry_preview(target)
        except fleet_requalify.RequalifyRefused as exc:
            return {"schema_version": SCHEMA_VERSION, "intent_type": "fleet.retry_activation", "target": target, "precondition_digest": reading["precondition_digest"],
                    "preview": {"title": title, "changes": [], "warnings": [], "blocked": str(exc), "ends_your_session": False, "confirm_label": "Try the activation again"}}
        return {"schema_version": SCHEMA_VERSION, "intent_type": "fleet.retry_activation", "target": target, "precondition_digest": reading["precondition_digest"],
                "preview": {"title": title, "changes": described["changes"], "warnings": ["New work keeps running on the current Fleet until the activation is written."],
                            "blocked": described["blocked"], "ends_your_session": False, "confirm_label": "Activate Fleet " + described["fleet_id"], "plan_digest": described["plan_digest"]}}

    def preview(self, principal: Principal, intent_type: str, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """What an admin change will do, in plain words (before and after), with the digest of the state it was computed from.  Read-only; needs the live session.

        The digest goes into the change's ``precondition_digest``; the pipeline refuses the change with "This changed since you looked" when the state moved."""
        if intent_type in STEP_UP_INTENTS and "step_up" in (params or {}):
            raise IntentInvalid(STEP_UP_NOT_IN_URL)
        if intent_type in {"admin.session.start", "admin.session.end"}:
            reading = self.precondition(intent_type, target, params, principal=principal)
            starting = intent_type == "admin.session.start"
            need, words = ("step_up", "") if not starting or principal is None else self._session_start_need_for(principal)
            return {"schema_version": SCHEMA_VERSION, "intent_type": intent_type, "target": target, "precondition_digest": reading["precondition_digest"],
                    "preview": {"title": "Start an admin session" if starting else "End the admin session",
                                "changes": (["Admin session: none → active on this device, until it has been idle for 15 minutes",
                                             "While it is active, this device can change people, devices and sharing. Every change is shown first and asked for again."] if starting else
                                            ["Admin session: active → ended", "The next admin change needs a new session."]),
                                "warnings": [], "blocked": words if need == "fallback" else None, "ends_your_session": not starting, "confirm_label": "Start the session" if starting else "End the session",
                                **({"step_up": {"purpose": step_up_module.ADMIN_SESSION, "target": step_up_module.ADMIN_SESSION_TARGET} if need == "step_up" else None} if starting else {})}}
        if intent_type in {"share.grant", "share.revoke"}:   # sharing on the admin page is the existing share intents; the page asks here for their preview and digest
            if principal is not None and principal.auth_method == "emergency":
                raise IntentForbidden("The emergency administrator makes admin changes only and cannot share projects. Share from an administrator's device, or at the workstation (forgecommand share grant).")
            if principal is not None:
                message = self.admin_refusal(principal, need_session=True)
                if message is not None:
                    raise IntentForbidden(message)
            self._spec(intent_type).validate(target, params)
            reading = self.precondition(intent_type, target, params, principal=principal)
            before = reading["facts"].get("level")
            who = str(params.get("to", ""))
            if intent_type == "share.grant":
                level = str(params.get("level"))
                changes = [f"Access of {who} to {target}: {before or 'none'} → {level}", f"At the {level} level {who} can {acc.LEVEL_WORDS[level]}."]
                title, confirm, blocked = f"Share {target} with {who}", "Share the project", (f"{who} already has {level} access to {target}." if before == level else None)
            else:
                changes = [f"Access of {who} to {target}: {before or 'none'} → none", f"{who} keeps their own requests and loses access to everyone else's work in the project."]
                title, confirm, blocked = f"Stop sharing {target} with {who}", "Remove the access", (f"{target} is not shared with {who}." if before is None else None)
            return {"schema_version": SCHEMA_VERSION, "intent_type": intent_type, "target": target, "precondition_digest": reading["precondition_digest"],
                    "preview": {"title": title, "changes": changes, "warnings": [], "blocked": blocked, "ends_your_session": False, "confirm_label": confirm}}
        if intent_type in {"plan_template.set", "plan_template.revoke"}:   # FC-21.1: judged from the request's target and the stored template's target
            return self._plan_template_preview(principal, intent_type, target, params)
        if intent_type in REGISTRY_INTENTS:   # FC-20.3: the registry and its assignments, judged from the stored item (an operator, or edit on the item's project)
            if intent_type == "skills.approve_command" and "step_up" in params:
                raise IntentInvalid(STEP_UP_NOT_IN_URL)
            if principal is not None:
                if principal.is_human and REGISTRY_SCOPE not in principal.scopes:
                    raise IntentForbidden("This sign-in cannot change the skill and tool-server registry. A person signed in on a device with the full set of actions can.")
                message = self._registry_refusal(principal, intent_type, target, params)
                if message is not None:
                    raise IntentForbidden(message)
            with self._acting_as(principal):      # (PX-1e: a validator that resolves an upload needs to know whose it is)
                self._spec(intent_type).validate(target, params)
            reading = self.precondition(intent_type, target, params, principal=principal)
            try:
                with self._acting_as(principal):
                    described = self.registry_intents.preview(intent_type, target, params, principal)
            except admin_module.AdminInvalid as exc:
                raise IntentInvalid(str(exc)) from None
            return {"schema_version": SCHEMA_VERSION, "intent_type": intent_type, "target": target, "precondition_digest": reading["precondition_digest"], "preview": described}
        if intent_type in {"jobs.assign", "jobs.qualify"}:   # an operator's job lists (Stage 17b.1): the preview is computed from the stored settings, judged again when it is sent
            self._spec(intent_type).validate(target, params)
            if principal is not None:
                if "jobs:assign" not in principal.scopes or not principal.is_human:
                    raise IntentForbidden("This sign-in cannot change the job lists. An operator signed in on a device with the full set of actions can.")
                viewer = self.viewer(principal)
                if viewer.blocked or not (viewer.operator or viewer.acts_all):
                    raise IntentForbidden("Only an operator or an administrator can change which models a job uses.")
            reading = self.precondition(intent_type, target, params, principal=principal)
            described = self.job_intents.preview_assign(target, params) if intent_type == "jobs.assign" else self.job_intents.preview_qualify(target, params)
            return {"schema_version": SCHEMA_VERSION, "intent_type": intent_type, "target": target, "precondition_digest": reading["precondition_digest"], "preview": described}
        if intent_type in {"cloud.grant", "cloud.revoke"}:   # repository cloud access: an administrator, or an operator holding the approve level on each repository
            self._spec(intent_type).validate(target, params)
            grant = intent_type == "cloud.grant"
            message = self._cloud_access_refusal(principal, params, grant=grant)
            if message is not None:
                raise IntentForbidden(message)
            reading = self.precondition(intent_type, target, params, principal=principal)
            plan = self.admin.cloud.plan(self._cloud_names(params), grant=grant)
            blocked = None
            if plan["unknown"]:
                blocked = f"{', '.join(repr(name[:80]) for name in plan['unknown'][:5])} {'is' if len(plan['unknown']) == 1 else 'are'} not registered (see `forgecommand repo list`)."
            elif not plan["change"]:
                blocked = "Every repository named is already " + ("granted cloud access." if grant else "local only.")
            effects: list[str] = []
            if not grant and plan["change"]:   # FC-37.15a: what turning off does to other people's work, and who can turn it back on
                effects.append("This stops later cloud use by unfinished requests in the project, including other people's. Nothing is canceled: those requests use the local route instead, "
                               "and each needs its own new permission, because turning cloud access back on does not revive them. Cloud calls already made stay on record. " + ASSESSMENT_KEEPS_GOING)
                if plan["still_usable"]:
                    effects.append("Some of these were already off, but requests that were allowed cloud can still use it until this is done.")
                viewer = self.viewer(principal)
                if not all(viewer.may_grant_cloud(name) for name in plan["change"]):
                    effects.append("You cannot turn it back on yourself: only the project's owner, someone with approve access to it, or an administrator can.")
            return {"schema_version": SCHEMA_VERSION, "intent_type": intent_type, "target": target, "precondition_digest": reading["precondition_digest"],
                    "preview": {"title": "Let repositories use cloud connections" if grant else "Make repositories local-only again",
                                "changes": [*plan["lines"], *plan["notes"], *effects] or ["Nothing would change."], "warnings": [], "blocked": blocked, "ends_your_session": False,
                                "confirm_label": "Grant cloud access" if grant else "Revoke cloud access"}}
        if intent_type == "machine.service.restart":   # Stage 18c: an administrator or an operator holding the scope; "restart now" is an administrator's
            self._spec(intent_type).validate(target, params)
            if principal is not None:
                if "machine:restart-service" not in principal.scopes or not principal.is_human:
                    raise IntentForbidden("This sign-in cannot ask for a model service to be restarted. An operator or an administrator signed in on a device with the full set of actions can.")
                viewer = self.viewer(principal)
                if viewer.blocked or not (viewer.operator or viewer.acts_all):
                    raise IntentForbidden("Only an operator or an administrator can ask for a model service to be restarted.")
            reading = self.precondition(intent_type, target, params, principal=principal)
            admin = principal is None or bool(self.viewer(principal).admin_view)
            return {"schema_version": SCHEMA_VERSION, "intent_type": intent_type, "target": target, "precondition_digest": reading["precondition_digest"],
                    "preview": self._controller().restart_preview(target, params["service"], admin=admin, now=bool(params.get("now")))}
        if intent_type in {"machine.approve", "machine.refuse"}:   # a decision on an enrolled machine (Stage 18a): an administrator or an operator holding the scope
            self._spec(intent_type).validate(target, params)
            if principal is not None:
                if "machine:approve" not in principal.scopes or not principal.is_human:
                    raise IntentForbidden("This sign-in cannot approve or refuse machines. An operator or an administrator signed in on a device with the full set of actions can.")
                viewer = self.viewer(principal)
                if viewer.blocked or not (viewer.operator or viewer.acts_all):
                    raise IntentForbidden("Only an operator or an administrator can approve or refuse a machine.")
                if intent_type == "machine.approve":
                    self._require_repository_approval(viewer, list(params["repositories"]))
            reading = self.precondition(intent_type, target, params, principal=principal)
            return {"schema_version": SCHEMA_VERSION, "intent_type": intent_type, "target": target, "precondition_digest": reading["precondition_digest"],
                    "preview": self._machine_decision_preview(intent_type, target, params, principal)}
        if intent_type == "fleet.retry_activation":   # P10-06: the plan a retry would activate, from the recorded results
            return self._retry_activation_preview(principal, target, params)
        if intent_type == "fleet.change_time_limits":   # QTA-d2c: what lowering the case time limits would do, from the same judgement the change makes (nothing is written)
            return self._time_limits_preview(principal, target, params)
        if intent_type == settings_import_intent.INTENT:      # FC-UPLOAD-INTENT W2: the staged file's differences, in the command line's words (nothing is written)
            if principal is not None:
                message = self.admin_refusal(principal, need_session=True)
                if message is not None:
                    raise IntentForbidden(message)
            with self._acting_as(principal):
                described = settings_import_intent.preview(self, principal, target, params)
                reading = self.precondition(intent_type, target, params, principal=principal)
            return {"schema_version": SCHEMA_VERSION, "intent_type": intent_type, "target": target, "precondition_digest": reading["precondition_digest"], "preview": described}
        change = self.admin.intents.get(intent_type)
        if change is None:
            raise IntentInvalid(f"{str(intent_type)[:64]!r} is not an admin change.")
        if intent_type in admin_module.KEY_INTENTS and (set(params or {}) & {"value", "code"}):
            raise IntentInvalid("A key's value and a proof code are never sent in a web address. The Admin page sends them only in the body of the request that carries the change out. Nothing was changed.")
        if principal is not None:
            message = self.admin_intent_gate(principal, intent_type, target, params)
            if message is not None:
                raise IntentForbidden(message)
        try:
            change.validate(target, params)
        except admin_module.AdminInvalid as exc:
            raise IntentInvalid(str(exc)) from None
        if principal is not None:
            message = self.admin.extra_refusal(intent_type, params, principal, target)
            if message is not None:
                raise IntentForbidden(message)
        reading = self.precondition(intent_type, target, params, principal=principal)
        with self._acting_as(principal):
            described = change.preview(target, params, principal)
        return {"schema_version": SCHEMA_VERSION, "intent_type": intent_type, "target": target, "precondition_digest": reading["precondition_digest"], "preview": described}

    def recorded_precondition(self, principal: Principal, idempotency_key: str) -> str | None:
        """The precondition digest an earlier request with this key carried, so a retry can replay it unchanged."""
        rows = self.db.query("SELECT precondition_digest FROM controller_intents WHERE principal_id=? AND idempotency_key=?", (principal.principal_id, idempotency_key))
        return rows[0][0] if rows and rows[0][0] else None

    def request_digest(self, envelope: Mapping[str, Any]) -> str:
        params = envelope["params"]
        if str(envelope["intent_type"]).startswith(("account.", "admin.keys.")) and isinstance(params, Mapping):
            # A password, a code or a key's value is never part of what is stored: a digest of it could be guessed offline.  Only the fact that it was sent is.
            params = {key: ("[secret]" if key in SECRET_PARAMS else value) for key, value in params.items()}
        elif envelope["intent_type"] == SET_CHECK_INTENT and isinstance(params, Mapping):
            # P8-04 b1b: a check's program is never stored, even as a digest of the whole request that could be guessed from a short command: it is replaced by the digest of the program alone, and the
            # single-use proof is left out, so a replay with the same key and the same program needs no second proof and a different program is the existing conflict.
            params = {key: (check_catalog_module.argv_sha256(value) if key == "argv" and check_catalog_module.argv_valid(value) else value) for key, value in params.items() if key != "step_up"}
        elif str(envelope["intent_type"]) in STEP_UP_INTENTS and isinstance(params, Mapping) and "step_up" in params:
            params = {key: ("[proof]" if key == "step_up" else value) for key, value in params.items()}          # (FC-25.2: a single-use proof is not part of what a replay is bound to)
        return digest_of({
            "schema_version": SCHEMA_VERSION, "intent_type": envelope["intent_type"], "target": envelope["target"],
            "params": params, "precondition_digest": envelope.get("precondition_digest"),
        })

    def new_envelope(
        self, intent_type: str, target: str, params: dict[str, Any] | None = None, *, idempotency_key: str | None = None,
        lifetime_seconds: int = 300, precondition_digest: str | None = None,
    ) -> dict[str, Any]:
        now = self._now()
        envelope: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION, "intent_type": intent_type, "target": target, "params": params or {},
            "idempotency_key": idempotency_key or "cli-" + uuid.uuid4().hex,
            "issued_at": _iso(now), "expires_at": _iso(now + timedelta(seconds=lifetime_seconds)),
        }
        if precondition_digest is not None:
            envelope["precondition_digest"] = precondition_digest
        return envelope

    def _spec(self, intent_type: str) -> IntentSpec:
        spec = self.specs.get(intent_type)
        if spec is None:
            raise IntentInvalid(f"Unknown intent type {str(intent_type)[:64]!r}. Supported: {', '.join(sorted(self.specs))}.")
        return spec

    # ---- what the authenticated API offers a signed-in dashboard (D-022)
    # ---- documents (Stage 17c, D-036): uploads and downloads are not intents (the body is the file), but they follow the same rules about who may do them
    # ---- FC-UPLOAD-INTENT: one file carried by an intent.  The file is staged first (POST /api/v1/uploads); the intent then names it (``upload_id`` and ``upload_sha256``).
    def uploads(self) -> Any:
        """The staging store under the controller's runtime directory (one shared instance)."""
        from . import uploads as uploads_module
        return uploads_module.for_runtime(self._controller().settings.runtime_dir)

    def _drop_session_uploads(self, session_id: str) -> None:
        try:
            self.uploads().drop_session(cred.SESSION_TOKEN_PREFIX + session_id)
        except Exception:  # noqa: BLE001 - leftovers are removed by the next sweep; ending a session must not fail because of them
            LOG.warning("the uploads of an ended session could not be removed yet")

    def _upload_refusal(self, principal: Principal, purpose: str) -> str | None:
        """The plain reason this principal could not submit the intent named ``purpose`` right now, or ``None``: a signed-in person (a password sign-in, not a token, not read-only, not the emergency
        administrator) who holds the intent's scope and, for an admin intent, a live admin session.  A consumer's own finer rules run when its intent is submitted."""
        spec = self.specs.get(purpose)
        if spec is None:
            return "This kind of upload is not accepted here yet. Nothing was received."
        if principal.auth_method == "emergency":
            return "The emergency administrator cannot upload files. Nothing was received."
        if not principal.is_human or principal.via != "session" or not principal.token_id:
            return "Only a person signed in with a password can upload a file; an access token or an automation principal cannot. Sign in as a person, then upload the file again."
        if not (set(principal.scopes) - {"read", "hub:read"}):
            return "This sign-in is read-only, so it may not upload files. Sign in with an account that is not read-only, or ask an administrator."
        if spec.scope not in principal.scopes:
            return f"This sign-in does not hold the {spec.scope!r} permission that {purpose} needs, so nothing was received. Ask an administrator."
        viewer = self.viewer(principal)
        if viewer.blocked or viewer.account is None:
            return request_authority.refusal(viewer, what="request", level="read") if viewer.blocked else "This device does not belong to a person's account, so it cannot upload files. Nothing was received."
        kind = request_authority.INTENT_ACCESS.get(purpose, ("project", "approve"))[0]
        if spec.admin or kind in {"admin", "admin_session"}:
            return self.admin_refusal(principal, need_session=True)
        if purpose == "skills.add":      # PX-1e: a person who could add a skill now: an operator or administrator (installation-wide), or the edit level on some project (a skill limited to it)
            message = self._registry_refusal(principal, purpose, "stage", {"scope": "deployment"})
            if message is not None and not any(viewer.can(project, None, "edit") for project in self._project_ids()):
                return message
        return None

    def require_stage(self, principal: Principal, purpose_name: Any, length: int) -> tuple[Any, str]:
        """Judged before the body is read: a registered purpose for an intent that exists, who may (D6), how much, and room (quota, free disk).  Returns ``(ticket, account id)``; the caller must
        ``stage_upload`` or ``uploads().release(ticket)``."""
        from . import uploads as uploads_module
        purpose = uploads_module.purpose_named(purpose_name)
        if purpose is None:
            raise IntentInvalid(uploads_module.NOT_ACCEPTED)
        message = self._upload_refusal(principal, purpose.name)
        if message is not None:
            raise IntentForbidden(message)
        held = self.viewer(principal).account
        if held is None:
            raise IntentForbidden("This device does not belong to a person's account, so it cannot upload files. Nothing was received.")
        account = str(held["account_id"])
        largest = max((item.limit for item in list(uploads_module.PURPOSES.values()) + list(uploads_module._TEST_PURPOSES.values()) if self._upload_refusal(principal, item.name) is None), default=purpose.limit)  # noqa: SLF001 - same-package private reuse: the upload purposes table (part 57 join)
        try:
            return self.uploads().admit(account=account, session=str(principal.token_id), purpose=purpose, length=length, largest_for_person=largest), account
        except uploads_module.UploadRefused as exc:
            raise self._upload_error(exc) from None

    @staticmethod
    def _upload_error(exc: Any) -> IntentError:
        return {"forbidden": IntentForbidden, "too_large": IntentTooLarge, "unavailable": IntentUnavailable}.get(exc.kind, IntentInvalid)(str(exc))

    def stage_upload(self, principal: Principal, ticket: Any, account: str, name_header: str | None, chunks: Any, *, source: str | None = None) -> dict[str, Any]:
        """Stage the body (the route reads it as ``chunks``), then audit one line: account, purpose, size, SHA-256 and outcome (never the content or the name)."""
        from . import uploads as uploads_module
        name = None
        if name_header is not None:
            from urllib.parse import unquote
            try:
                name = unquote(name_header, errors="strict") if name_header.isascii() else None
            except UnicodeDecodeError:
                name = None
        try:
            answer = self.uploads().stage(ticket, name, chunks)
        except uploads_module.UploadRefused as exc:
            self._audit_upload(principal, account, ticket.purpose.name, ticket.length, None, "REFUSED", source, ticket.upload_id)
            raise self._upload_error(exc) from None
        except BaseException:
            self._audit_upload(principal, account, ticket.purpose.name, ticket.length, None, "FAILED", source, ticket.upload_id)
            raise
        self._audit_upload(principal, account, answer["purpose"], answer["size"], answer["sha256"], "STAGED", source, answer["upload_id"])
        return {"schema_version": SCHEMA_VERSION, **answer}

    def _audit_upload(self, principal: Principal, account: str, purpose: str, size: int | None, sha256: str | None, outcome: str, source: str | None, upload_id: str | None = None) -> None:
        from . import uploads as uploads_module
        try:
            with self.db.transaction() as connection:
                self.db.audit(connection, actor=principal.principal_id, event_type="UPLOAD_" + outcome, reason=f"a file was uploaded for {purpose}: {outcome.lower()}", controller_version=__version__,
                              policy_version="uploads-1", details={**uploads_module.audit_details(account, purpose, size, sha256, outcome, upload_id), "auth_method": principal.auth_method, **({"source_address": source} if source else {})},
                              correlation={"outcome_class": "SUCCEEDED" if outcome == "STAGED" else "DENIED"})
        except Exception:  # noqa: BLE001 - recording must never change the answer
            LOG.warning("an upload could not be recorded")

    def upload_for(self, purpose: str, params: Mapping[str, Any]) -> Any:
        """For a consumer's validate, preview and execute: the upload ``params`` names (``upload_id``, ``upload_sha256``), only when it is the acting person's own account and session, for ``purpose``,
        unexpired, and its bytes still hash to the recorded and the named digest.  Anything else is ``IntentInvalid`` with one sentence."""
        from . import uploads as uploads_module
        principal = getattr(self._local, "principal", None)
        viewer = self.viewer(principal) if principal is not None else None
        if principal is None or viewer is None or viewer.account is None or not principal.token_id:
            raise IntentInvalid(uploads_module.UNAVAILABLE)
        try:
            return self.uploads().resolve(account=str(viewer.account["account_id"]), session=str(principal.token_id), purpose=purpose, upload_id=params.get("upload_id"), sha256=params.get("upload_sha256"))
        except uploads_module.UploadUnavailable:
            raise IntentInvalid(uploads_module.UNAVAILABLE) from None

    def read_upload(self, resolved: Any) -> bytes:
        """The staged bytes (at most 1 MiB) of a resolved upload, re-checked against its SHA-256."""
        from . import uploads as uploads_module
        try:
            return self.uploads().read(resolved)
        except uploads_module.UploadUnavailable:
            raise IntentInvalid(uploads_module.UNAVAILABLE) from None

    def spend_upload(self, resolved: Any) -> None:
        """Spend an upload after ONE successful confirm (call it only after the change was applied).  A refused confirm never calls it, so the upload stays until it expires."""
        self.uploads().consume(resolved)

    def require_upload(self, principal: Principal, length: int) -> None:
        """Judged before the body is read: only a person who can submit work may upload, and never a file larger than the limit."""
        from . import documents as docs
        if not principal.is_human:
            # FC-21.2 (D-060): an automation principal may upload a document for its jobs, only while it holds job:submit and has a plan template in force.  Every limit below still applies.
            if principal.kind != "automation" or principal.auth_method == "emergency" or "job:submit" not in principal.scopes or not self.plan_templates.has_template_in_force(principal.principal_id):
                raise IntentForbidden("Only a person who can ask for work, or an automation principal with the job:submit scope and a plan template in force, may attach documents. "
                                      "Your credentials do not allow it. Ask an administrator for access that can submit work, or a person with approve on the project to confirm a template for you.")
        elif "work:submit" not in principal.scopes:
            raise IntentForbidden("Only a person who can ask for work may attach documents. Your credentials do not allow it. Ask an administrator for access that can submit work.")
        viewer = self.viewer(principal)
        if viewer.blocked:
            raise IntentForbidden(request_authority.refusal(viewer, what="request", level="read"))
        if length < 1:
            raise IntentInvalid("The file is empty, so there is nothing to attach. Choose a file that has content.")
        if length > docs.MAX_DOCUMENT_BYTES:
            raise IntentTooLarge(f"The file is {length} bytes, more than the {docs.MAX_DOCUMENT_BYTES // (1024 * 1024)} MB a document may be, so it was not accepted. "
                                 "Split it into smaller files, or attach only the part that matters.")

    def upload_document(self, principal: Principal, name_header: str | None, declared_type: str | None, data: bytes, *, source: str | None = None) -> dict[str, Any]:
        """Accept one uploaded file for the person.  Returns the answer the page shows (id, name, type, size, digest and the secret-scan result)."""
        from . import documents as docs
        self.require_upload(principal, len(data))
        try:
            name = docs.decode_name_header(name_header)
            return self._requests().documents.upload(principal.principal_id, name, declared_type, data, source=source)
        except docs.DocumentRateLimited as exc:
            raise IntentRateLimited(str(exc), retry_after=exc.retry_after) from exc
        except docs.DocumentRefused as exc:
            raise IntentInvalid(str(exc)) from exc

    def download_document(self, principal: Principal, document_id: str) -> tuple[Any, bytes]:
        """One document's row and bytes for a reader who may read its request (or, before it is attached, for the person who uploaded it).  Anyone else gets "not known"."""
        from . import documents as docs
        documents = self._requests().documents
        row = documents.row(document_id)
        viewer = self.viewer(principal)
        if row["request_id"] is None:
            readable = row["uploader"] == principal.principal_id and not viewer.blocked
        else:
            try:
                job = self.external_jobs.job_for_request(str(row["request_id"]))
                linked = self.db.query("SELECT work_project_id FROM work_project_requests WHERE request_id=?", (str(row["request_id"]),))
                if job is not None:      # FC-21.2: a job's documents are read by the job's readers (its principal, a person who may read what its target covers, an administrator)
                    readable = self.external_jobs.can_read(job, principal.principal_id, principal.is_human, viewer)
                else:
                    # FC-32.3: a document attached to a message of a work project is for that project's members (reader level and up), an administrator and the workstation, whatever their access to the
                    # repository; and, as before, for a reader of the request itself.  Anyone else (a blocked account too) gets the same "not known" a missing document gets.
                    member = bool(linked) and not viewer.blocked and self.work_projects.standing(viewer, str(linked[0][0])).readable
                    record = self._requests()._load(str(row["request_id"]))
                    readable = member or viewer.can_read(record.get("repository_id"), str(record["principal_id"]))
            except ConductorError:
                readable = False
        if not readable:
            raise docs.DocumentRefused(f"Document {document_id} is not known.")
        return row, documents.read_bytes(row)

    @staticmethod
    def _limits_view() -> dict[str, Any]:
        """The limits the dashboard shows and enforces first (the server enforces every one again): action rate, body sizes, request and document sizes."""
        from . import documents as docs, steering
        from .work_plans import MAX_REQUEST_CHARS
        return {"actions_per_minute": ACTIONS_PER_MINUTE, "request_bytes": MAX_NETWORK_BODY_BYTES, "large_request_bytes": MAX_LARGE_BODY_BYTES,
                "request_chars": MAX_REQUEST_CHARS, "direction_chars": steering.MAX_DIRECTION_CHARS, "document_bytes": docs.MAX_DOCUMENT_BYTES,
                "request_document_bytes": docs.MAX_REQUEST_BYTES, "request_documents": docs.MAX_PER_REQUEST}

    def check_rate(self, principal: Principal) -> None:
        """At most ``ACTIONS_PER_MINUTE`` writes per token principal per minute, counted whether or not they are accepted.

        Only token principals are limited: the operator's own local door (command line, control socket) is not a network
        entry point.  A refused request is not audited here (the rate limit exists to stop floods)."""
        if principal.auth_method != "token":
            return
        now = self._monotonic()
        with self._rate_lock:
            if len(self._action_times) >= MAX_TRACKED_PRINCIPALS and principal.principal_id not in self._action_times:
                self._action_times.clear()  # bounded memory; a flood of names only resets the counters
            window = [stamp for stamp in self._action_times.get(principal.principal_id, []) if now - stamp < ACTION_WINDOW_SECONDS]
            if len(window) >= ACTIONS_PER_MINUTE:
                self._action_times[principal.principal_id] = window
                raise IntentRateLimited(f"This access token has sent {ACTIONS_PER_MINUTE} actions in the last minute, which is the limit. Wait a minute, then try again.")
            window.append(now)
            self._action_times[principal.principal_id] = window

    def session(self, principal: Principal) -> dict[str, Any]:
        """Who the token is and what it may do, for the dashboard.  Never the token, its hash, or its id."""
        viewer = self.viewer(principal)

        def role_allows(name: str) -> bool:   # a control for the whole system needs an operator or admin account (or the workstation / no accounts yet)
            kind = request_authority.INTENT_ACCESS.get(name, ("project", None))[0]
            if kind == "admin":      # P9-01 B: an admin change the pages offer (not through the Admin page) is offered to an administrator only; the live session is asked for when it is sent
                return bool(viewer.admin)
            return kind != "system" or viewer.operator or viewer.acts_all
        actions = sorted(name for name, spec in self.specs.items()
                         if spec.scope in principal.scopes and (principal.is_human or not spec.human_only) and name in DASHBOARD_ACTIONS and role_allows(name)
                         and (name not in ADAPTER_INTENTS or (principal.via == "session" and viewer.admin and not viewer.blocked))      # (PX-1f: offered to a full session of an administrator account only; a token granted the scope at the workstation uses the command line)
                         and (name not in LAYOUT_INTENTS or (principal.is_human and principal.auth_method != "emergency")))      # (FC-22.2: a saved layout is a person's own; automation and the emergency session are refused at use, so it is not offered)
        account = None if viewer.account is None else {"name": viewer.account["name"], "role": viewer.account["role"], "state": viewer.account["state"]}
        return {"schema_version": SCHEMA_VERSION, "principal_id": principal.principal_id, "principal_kind": principal.kind,
                "auth_method": principal.auth_method, "scopes": sorted(principal.scopes), "actions": actions, "sign_in": self._sign_in_view(principal),
                "account": account, "accounts_in_use": not viewer.legacy, "admin": viewer.admin_view, "device": self._device_words(principal),
                "admin_page": self.admin_page(principal), "skills_page": self.skills_page(principal), "cloud": self._cloud_view(principal, viewer),
                "limits": self._limits_view(), "groups": self._groups_view(principal, viewer), "project_add": self._project_add_view(principal, viewer)}

    def _project_add_view(self, principal: Principal, viewer: request_authority.Viewer) -> dict[str, bool]:
        """PX-1h-1b: only whether this reader has anywhere to add a project from, for the Work page's entry state.  Never a path, a host or an account id; unknown or unreadable is False."""
        shown = {"folders": False, "web_addresses": False}
        if principal.via != "session" or not principal.is_human or viewer.blocked or viewer.account is None:
            return shown
        try:
            settings = self._controller().settings
            mine = str(viewer.account["account_id"])
            shown["folders"] = any(root.allowed == "everyone" or mine in root.allowed for root in settings.project_roots)
            shown["web_addresses"] = bool(settings.project_git_hosts)
        except Exception:  # noqa: BLE001 - an unreadable setting offers nothing (fail closed)
            return {"folders": False, "web_addresses": False}
        return shown

    def _groups_view(self, principal: Principal, viewer: request_authority.Viewer) -> list[dict[str, Any]]:
        """The groups this person may ask for work across (Stage 17b.3b, D-041): those where they have at least edit access on EVERY member, so the request form offers only what
        will be accepted.  Nothing else about a group is shown to someone who cannot use it."""
        if viewer.blocked or not principal.is_human:
            return []
        try:
            from .group_planning import MAX_GROUP_MEMBERS
            from .groups import Groups
            found = []
            for group_id, item in sorted(Groups(self.db).state().items()):
                members = sorted(item["members"])
                if 1 <= len(members) <= MAX_GROUP_MEMBERS and viewer.may_ask_all(members):
                    snapshot = Groups(self.db).snapshot(group_id)
                    found.append({"group_id": group_id, "label": str(item.get("label") or group_id), "members": members,
                                  "created_event": snapshot["created_event"]})
            return found[:50]
        except Exception:  # noqa: BLE001 - an unreadable group ledger offers no group
            return []

    def jobs_view(self, principal: Principal) -> dict[str, Any] | None:
        """GET /api/v1/job-lists: the Status page's "Jobs and their model lists" card, for a person who may change the job lists (otherwise ``None``: they see the Status items).  No program path, no secret."""
        return self.job_intents.view(principal, self.viewer(principal), self.reading(principal))

    def _cloud_view(self, principal: Principal, viewer: request_authority.Viewer) -> dict[str, Any]:
        """What the Work page needs to offer the cloud choice (F-065): the cloud state, whether a cloud route and a local planner are configured, whether this person may let a
        new project or which existing repositories use cloud connections, and the per-project on/off control.  The server judges every one of them again when it is used.
        Anything unreadable shows no choice."""
        out: dict[str, Any] = {"state": "unreadable", "route": False, "local_planner": False, "planner_tool": False, "can_new": False, "grantable": [], "requestable": [], "granted": [], "projects": [], "states": {}, "new_projects_default": "local"}
        try:
            controller = self._controller()
            access = self.admin.cloud
            record = access.settings.current()
            state = record.state
            out.update(state=state, local_planner=local_planner_configured(controller, self.run_service()), planner_tool=_first_planner_is_tool(self.run_service()),
                       new_projects_default=record.new_projects_default)
            if state == "unreadable" or viewer.blocked or not principal.is_human:
                return out
            granted = access.granted_ids()
            registered = sorted(controller.registry.repositories)
            # FC-37.15a: anyone who may ask for work in a project may turn its cloud access off, also when a person's newer request choice keeps it usable ("stoppable")
            # and also while connections are off or locked (a dormant choice resumes when they come back).  Turning ON stays with ``may_grant_cloud``.
            stoppable = access.stoppable_ids(registered)
            may = {name: viewer.may_grant_cloud(name) for name in registered}
            stop = {name for name in registered if (name in granted or name in stoppable) and viewer.may_turn_off_cloud(name)}
            # The project view and the start screen show one project's state to everyone who can see it, so a person who may neither turn it on nor off still reads "on" or "off".
            # Only projects this person may read get an entry (the rule the project list uses), so no name or state of a private project leaves, and nothing counts the hidden ones.
            readable = viewer.readable_projects(registered)
            out.update(states={name: {"granted": name in granted, "can_grant": may[name] and state == "on", "can_stop": name in stop} for name in [name for name in registered if name in readable][:500]})
            if state != "on":
                out.update(projects=[{"repository_id": name, "granted": name in granted, "active": False, "stoppable": name in stoppable, "can_grant": False} for name in registered if name in stop][:200])
                return out
            active = self._active_projects()
            # The per-project control lists the projects with recent or running work, and any other project whose cloud access is still on (so it can be turned off);
            # a project with no recent work and no cloud access is left out, however many there are.  Projects that can be stopped come first so the cut never drops one.
            shown = [name for name in registered if (may[name] and (name in active or name in granted)) or name in stop]
            shown.sort(key=lambda name: name not in granted and name not in stoppable)
            out.update(route=cloud_route_configured(controller, self.run_service()), can_new=viewer.may_grant_cloud(None, new_project=True, asker=principal.principal_id),
                       grantable=[name for name in registered if name not in granted and may[name]],
                       requestable=[name for name in registered if may[name]],
                       granted=[name for name in registered if name in granted and may[name]],      # FC-CLOUD-DEFAULT: the page pre-ticks cloud for these
                       projects=[{"repository_id": name, "granted": name in granted, "active": name in active, "stoppable": name in stoppable, "can_grant": may[name]} for name in shown][:200],
                       active_days=ACTIVE_PROJECT_DAYS)
        except Exception:  # noqa: BLE001 - unreadable state shows no choice
            out.update(route=False, can_new=False, grantable=[], requestable=[], granted=[], projects=[], states={})
        return out

    def _active_projects(self) -> set[str]:
        """Projects with work in progress (a step that is queued, running or being checked) or with a step or request changed in the last ``ACTIVE_PROJECT_DAYS`` days.  A step
        waiting for a person's decision counts only while it changed recently: in SHADOW mode an approved step keeps waiting for ever."""
        since = (datetime.now(UTC) - timedelta(days=ACTIVE_PROJECT_DAYS)).isoformat()
        settled = sorted(state.value for state in (*TERMINAL_STATES, TaskState.HUMAN_APPROVAL_REQUIRED, TaskState.PUBLICATION_REVIEW_REQUIRED))
        marks = ",".join("?" for _ in settled)
        rows = self.db.query(f"SELECT DISTINCT repository_id FROM tasks WHERE state NOT IN ({marks}) OR updated_at>=?", (*settled, since))
        found = {str(row["repository_id"]) for row in rows}
        try:
            found |= self.requests.recent_projects(since)
        except Exception:  # noqa: BLE001 - unreadable request records add nothing; the steps still count
            pass
        return found

    def account_view(self, principal: Principal) -> dict[str, Any]:
        """GET /api/v1/account: how the person behind this request signs in: password, authenticator and sessions.  No hash, no code, no seed, no credential."""
        viewer = self.viewer(principal)
        view: dict[str, Any] = {"schema_version": SCHEMA_VERSION, "account": None if viewer.account is None else {"name": viewer.account["name"], "role": viewer.account["role"],
                                                                                                              "state": viewer.account["state"]},
                                "sign_in": self._sign_in_view(principal), "password": None, "authenticator": None, "sessions": [], "provider": False,
                                "rules": {"password_min": cred.PASSWORD_MIN, "password_max": cred.PASSWORD_MAX}}
        if viewer.account is None or viewer.blocked:
            return view
        status = self.credentials.status_of(viewer.account["account_id"])
        view["provider"] = bool(self.db.query("SELECT 1 FROM oidc_identities WHERE account_id=?", (viewer.account["account_id"],)))   # signs in through the identity provider (Stage 17a.5)
        view["password"] = {"set": status["has_password"], "set_at": status["password_set_at"]}
        view["authenticator"] = status["authenticator"]
        view["sessions"] = self.credentials.sessions_of(viewer.account["account_id"], current=self._current_session_id(principal))
        return view

    def _sign_in_view(self, principal: Principal) -> dict[str, Any]:
        """How this request signed in, for the account page: a password session (with its limits) or an access token.  Never a credential."""
        if principal.via != "session" or not principal.token_id:
            return {"kind": "token"}
        rows = self.db.query("SELECT * FROM password_sessions WHERE session_id=?", (self._current_session_id(principal),))
        if not rows:
            return {"kind": "password", "session_id": self._current_session_id(principal)}
        view = self.credentials._session_view(rows[0], self._current_session_id(principal))
        return {"kind": "oidc" if view["method"] == "oidc" else "password", **view}

    def _device_words(self, principal: Principal) -> str:
        if principal.via == "session" and principal.token_id:
            rows = self.db.query("SELECT device_label FROM password_sessions WHERE session_id=?", (self._current_session_id(principal),))
            if rows:
                return str(rows[0]["device_label"])
        return acc.device_label(principal.principal_id)

    def _item_task(self, item: Mapping[str, Any]) -> str | None:
        """The task an attention item is about, from its machine fields (never from the words: its "Task" fact is the step's name, which is a person's text)."""
        if item.get("kind") in {"APPROVAL", "REWORK_DECISION"}:
            return str(item.get("subject"))
        task = item.get("task_id")
        return str(task) if task else None

    def _task_reader(self, viewer: request_authority.Viewer) -> Callable[[str], bool]:
        """``task id -> may this reader read it``; an unknown task and a reader who may read nothing answer no."""
        resolve = self._requests().task_resolver()

        def reads(task_id: str) -> bool:
            project, asker = resolve(task_id)
            return project is not None and not viewer.blocked and viewer.can_read(project, asker)
        return reads

    def _restrict_attention(self, view: dict[str, Any], viewer: request_authority.Viewer) -> None:
        """Keep only the items this reader may see, with only the choices its level allows.  Whatever cannot be placed is left out (fail closed)."""
        resolve = self._requests().task_resolver()
        kept = []
        for item in view["items"]:
            kind = item.get("kind")
            task_id = self._item_task(item)
            project, asker = None, None
            if kind == "WORK_PLAN":
                try:
                    from .work_plans import project_of
                    record = self._work()._load(str(item.get("subject")))
                    project, asker = project_of(record), str(record["principal_id"])
                except ConductorError:
                    continue
            elif kind == "REQUEST_CHOICE":   # HO-WEB-09: judged on the request's project and the person who asked
                try:
                    record = self._requests().known_record(str(item.get("subject")))
                    project, asker = record.get("repository_id"), str(record["principal_id"])
                except ConductorError:
                    continue
            elif kind == "CHANGE_SET":   # a set of work across a group: judged on every member of the set as it was when the work was asked for
                from . import change_sets
                with self._controller().db.transaction(immediate=False) as connection:
                    row = change_sets.set_row(connection, str(item.get("subject")))
                if row is None:
                    continue
                project, asker = request_authority.GroupProject(tuple(change_sets.snapshot_members(row))), None
            elif task_id is not None:
                project, asker = resolve(task_id)
                if project is None:
                    continue
            elif kind == "FOLDER_COPY_UNCONFIRMED":   # RC-F2b: the person who allowed the shared folder, and administrators
                from . import attention
                with self._controller().db.transaction(immediate=False) as connection:
                    if not attention.folder_copy_visible(connection, str(item.get("subject")), principal_id=viewer.principal_id, is_admin=bool(viewer.admin or viewer.acts_all)):
                        continue
            elif kind not in {"EMERGENCY_STOP", "QUALIFICATION", "CONFIGURATION_BLOCKED", "TOKEN_EXPIRY"} and not str(item.get("subject")).startswith("health:"):
                continue
            if task_id is not None or kind in {"WORK_PLAN", "CHANGE_SET", "REQUEST_CHOICE"}:
                if not viewer.can_read(project, asker):
                    continue
                item["choices"] = [choice for choice in item.get("choices") or [] if self._choice_allowed(viewer, choice, project, asker)]
            elif not (viewer.operator or viewer.acts_all):
                item["choices"] = []
            kept.append(item)
        view["items"] = kept
        view["count"] = len(kept)

    @staticmethod
    def _attention_who(viewer: request_authority.Viewer, before: list[Mapping[str, Any]], after: list[Mapping[str, Any]]) -> str:
        """Whose attention an item needs, for this reader: ``viewer`` (this reader can make the decision), ``operator`` (only a control for the whole system, which an operator or an
        administrator may use) or ``administrator`` (a level this reader lacks, or a change at the workstation).  Cancelling work does not count as the decision an item waits for."""
        named = [str(choice["intent"]) for choice in before if choice.get("intent")]
        wanted = [name for name in named if name not in {"task.cancel", "request.cancel"}] or named
        if not wanted:
            return "viewer" if (viewer.admin or viewer.acts_all) else "administrator"
        if any(choice.get("intent") in wanted for choice in after):
            return "viewer"
        if all(request_authority.INTENT_ACCESS.get(name, ("project", "approve"))[0] == "system" for name in wanted):
            return "operator"
        return "administrator"

    @staticmethod
    def _choice_allowed(viewer: request_authority.Viewer, choice: Mapping[str, Any], project: str | None, asker: str | None) -> bool:
        kind, need = request_authority.INTENT_ACCESS.get(str(choice.get("intent")), ("project", "approve"))
        if kind == "system":
            return viewer.operator or viewer.acts_all
        return kind not in {"project", "changeset"} or (need is not None and viewer.can(project, asker, need))

    def attention_view(self, principal: Principal | None = None) -> dict[str, Any]:
        """The decision model (D-019) as the dashboard shows it: items with their choices and digests, plus unconfirmed work plans.

        With a ``principal`` (a signed-in reader) only the items about work that reader may read are listed, each with only the choices its level allows."""
        from . import attention
        controller = self._controller()
        viewer = None if principal is None else self.viewer(principal)
        may_name = None if viewer is None or viewer.sees_all else self._task_reader(viewer)      # (ECO-D-224: an item every reader gets names a step only to its readers)
        items = attention.list_items(controller, service=self, now=self._now(), dashboard=True, may_name=may_name, show_branch=viewer is None or bool(viewer.admin))      # (RC-WORK-WHERE: only an administrator reads the branch name)
        view = attention.listing(items, controller)
        if principal is not None:
            original = {id(item): list(item.get("choices") or []) for item in view["items"]}
            if not viewer.sees_all:
                if viewer.blocked:
                    raise IntentForbidden(request_authority.refusal(viewer, what="request", level="read"))
                self._restrict_attention(view, viewer)
            for item in view["items"]:   # F-102: whose attention each item needs, so the page can say so (additive; the page never guesses)
                item["needs"] = {"who": self._attention_who(viewer, original.get(id(item), []), item.get("choices") or [])}
                if len(item.get("choices") or []) < len(original.get(id(item), [])):      # a choice was left out for this reader's level, so an empty list is not proof of a change at the workstation
                    item["needs"]["withheld"] = True
        if principal is not None:      # FC-33.2: "Approve with direction" is offered only to a person who may also steer the request (or queue in its project)
            for item in view["items"]:
                item["choices"] = [choice for choice in item.get("choices") or []
                                   if not choice.get("with_direction") or self._approval_direction_refusal(principal, str(choice.get("intent")), str(choice.get("target"))) is None]
        for item in view["items"]:  # a remote reader sees decisions, not where files live on the workstation
            summary = item.get("summary")
            if isinstance(summary, dict) and "diff" in summary:
                summary["diff"] = {"available": summary["diff"] is not None}
                summary.pop("candidate_worktree", None)
            item["evidence"] = [entry for entry in item.get("evidence") or [] if entry.get("label") != "Candidate worktree"]
        return {"schema_version": SCHEMA_VERSION, **view}

    def check_task_readable(self, principal: Principal, task_id: str) -> None:
        """Refuse (the same as an unknown task) when this reader may not read the task's project's work."""
        viewer = self.viewer(principal)
        if viewer.sees_all and not viewer.blocked:
            return
        project, asker = self._requests().task_access(task_id) if not viewer.blocked else (None, None)
        if project is None or not viewer.can_read(project, asker):
            raise ConductorError(f"Task {task_id} is not known.")

    def capabilities_projects(self, principal: Principal) -> dict[str, Any]:
        """GET /api/v1/capabilities/projects (FC-20.6): the skills and tool connections limited to a project, for each project this reader may read, marked editable when the reader may edit it.

        A project the reader may not read is not named, so a reader with no access learns nothing about it.  ``editable`` only decides whether the Work page offers the actions; every action is
        judged again from the stored item when it is sent (``_registry_refusal``).  Reading only; no program, address, key or package content (``capability_views``)."""
        from . import capability_views
        viewer = self.viewer(principal)
        if viewer.blocked:
            raise IntentForbidden(request_authority.refusal(viewer, what="request", level="read"))
        names = [str(row[0]) for row in self.db.query("SELECT repository_id FROM repositories ORDER BY repository_id")]
        editor = bool(principal.is_human and REGISTRY_SCOPE in principal.scopes and principal.auth_method != "emergency")
        return capability_views.projects(self.db, self.admin.settings.current(), names, can_read=lambda project: viewer.can_read(project, None),
                                         can_edit=lambda project: editor and viewer.can(project, None, "edit"), store=self.skill_store(),
                                         own_edit=lambda project: editor and viewer.own_level(project) >= request_authority.EDIT)      # (ECO-D-215)

    def agent_map(self, principal: Principal, query: Mapping[str, str]) -> dict[str, Any]:
        """GET /api/v1/agent-map (FC-22.1, D-062): who is doing what, for what this reader may read (``agent_map``).

        The Status page rule (D-033) decides every task: one the reader may not read is only a shape, with an id that is new in every answer.  A project the reader may not read is "not
        known", exactly like a project that does not exist.  Reading only: nothing is started, changed or contacted."""
        from . import agent_map
        viewer = self.viewer(principal)
        if viewer.blocked:
            raise IntentForbidden(request_authority.refusal(viewer, what="request", level="read"))
        now = self._now()
        try:
            filter_name, since, project = agent_map.parse_query(query, now)
            schema = agent_map.parse_schema(query)      # FC-33.3 (D-109): 1.0 unless the client asks for 1.1
        except agent_map.AgentMapInvalid as exc:
            raise IntentInvalid(str(exc)) from exc
        reading = self.reading(principal)
        if project is not None and not ((reading.sees_all or reading.project_ok(project)) and self.db.query("SELECT 1 FROM repositories WHERE repository_id=?", (project,))):
            raise IntentNotFound("That project is not known to you.")
        try:
            from .config import Settings
            settings: Any = Settings.from_root(self.root)
        except (ConductorError, OSError, ValueError):
            settings = None
        records = agent_map.load(self.db, settings, project=project, filter=filter_name, since=since, now=now, replans=self._requests().pending_replans)
        answer = agent_map.build(records, reading, filter=filter_name, since=since, now=now, project=project, schema=schema)
        if viewer.admin:      # P9-01 B: only an administrator is offered "Declare the run ended", so only they are told which steps qualify
            from .request_flow import declarable_run
            with self.db.transaction(immediate=False) as connection:
                for node in answer.get("nodes", []):
                    if node.get("kind") == "task" and not node.get("anonymous") and node.get("state") in {"LEASED", "RUNNING", "RESULT_PENDING", "CANCEL_REQUESTED"}:
                        runner = declarable_run(self._controller(), connection, str(node.get("task_id")), int(node.get("attempt_number") or 0), str(node["state"]))
                        if runner is not None:
                            node["declare_ended_runner"] = runner
        known = sorted(str(row["repository_id"]) for row in self.db.query("SELECT repository_id FROM repositories ORDER BY repository_id"))      # FC-22.6: the picker lists every project the reader may read, with or without work in view
        readable = sorted(viewer.readable_projects(known))
        answer["projects"], answer["projects_truncated"] = readable[:agent_map.MAX_PROJECTS], len(readable) > agent_map.MAX_PROJECTS
        return answer

    def task_capabilities(self, principal: Principal, task_id: str) -> dict[str, Any]:
        """GET /api/v1/tasks/<id>/capabilities (FC-20.6): what the latest attempt of a step was given (``capability_views.task_capabilities``).  A task this reader may not read is "not known",
        exactly as for its diff; nothing of the task's packet other than the frozen skills and connections is returned."""
        from . import capability_views
        self.check_task_readable(principal, task_id)
        return capability_views.task_capabilities(self.db, task_id)

    _ADAPTER_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")

    def _adapter_reader(self, principal: Principal) -> None:
        """PX-1f: who may read adapters: a human who is not the emergency administrator, holding ``adapter:lifecycle``, at the system level.  From a session that is an administrator account;
        a device token granted the scope at the workstation needs an active operator or administrator account (as for the intents).  The read counts against the per-principal limit and
        writes nothing, so a refusal is not audited."""
        if not principal.is_human or principal.auth_method == "emergency" or "adapter:lifecycle" not in principal.scopes:
            raise IntentForbidden(adapter_web_module.SCOPE_WORDS)
        if not self._adapter_principal_known(principal):
            raise IntentForbidden(adapter_web_module.SIGN_IN_WORDS)
        self.check_rate(principal)
        viewer = self.viewer(principal)
        if principal.via == "session":
            if self._adapter_session_refusal(principal) is not None:
                raise IntentForbidden(adapter_web_module.ADMIN_WORDS)
        elif viewer.blocked:
            raise IntentForbidden(request_authority.refusal(viewer, what="request", level="read"))
        elif not viewer.operator:
            raise IntentForbidden(adapter_web_module.NO_ACCOUNT_WORDS)

    @staticmethod
    def _adapter_read_error(exc: BaseException, adapter_id: str | None = None,
                            refusal: Callable[[BaseException, str | None], tuple[str, str]] = adapter_web_module.refusal) -> IntentError:
        words, status_class = refusal(exc, adapter_id)
        return {"missing": IntentNotFound, "conflict": IntentConflict, "invalid": IntentInvalid}.get(status_class, IntentUnavailable)(words)

    def _adapter_read(self, call: Callable[[Any], dict[str, Any]], adapter_id: str | None = None,
                      refusal: Callable[[BaseException, str | None], tuple[str, str]] = adapter_web_module.refusal) -> dict[str, Any]:
        """A metadata-only lifecycle read for the web (it never runs adapter code): refusals are fixed words by kind (the allowlist and module errors name files, so no exception text is passed on)."""
        try:
            lifecycle = self._adapter_metadata()
        except (ConductorError, OSError, ValueError):
            raise IntentUnavailable(adapter_web_module.WORDS["allowlist"][0]) from None
        try:
            return call(lifecycle)
        except IntentError:
            raise
        except ConductorError as exc:
            raise self._adapter_read_error(exc, adapter_id, refusal) from None
        except (OSError, ValueError, KeyError, TypeError):
            raise IntentUnavailable(adapter_web_module.WORDS["other"][0]) from None

    def adapters_view(self, principal: Principal) -> dict[str, Any]:
        """GET /api/v1/adapters (PX-1f): every registered adapter with its state, conformance outcome and who changed it (never the raw session id), what serves each role now, and the note that the planner role is
        not used by routing today.  Reading only: nothing is written, no remote is contacted, no conformance runs, the execution lock is not taken."""
        self._adapter_reader(principal)
        return {"schema_version": SCHEMA_VERSION, **self._adapter_read(lambda lifecycle: adapter_web_module.adapters_view(self.db, lifecycle))}

    def adapter_enable_plan(self, principal: Principal, adapter_id: str, options: Mapping[str, str]) -> dict[str, Any]:
        """GET /api/v1/adapters/{id}/enable-plan[?benchmark_run_id=] (PX-1f): the enablement plan the person checks before confirming (the same plan and digest ``adapter enable <id> --plan`` prints), the
        ``precondition_digest`` for ``adapter.enable``, and the routing effect (informational, outside the digest).  Same gate and limits as the list; every refusal is fixed words with the next step."""
        return self._adapter_plan_read(principal, adapter_id, options, "adapter.enable", adapter_web_module.plan_view, adapter_web_module.refusal)

    def adapter_restart_plan(self, principal: Principal, adapter_id: str, options: Mapping[str, str]) -> dict[str, Any]:
        """GET /api/v1/adapters/{id}/restart-plan[?benchmark_run_id=]: ``adapter_enable_plan`` for restarting a turned-on adapter, with the ``precondition_digest`` for ``adapter.restart``.
        A restart that would be refused is answered here, and nothing is changed or spent."""
        return self._adapter_plan_read(principal, adapter_id, options, "adapter.restart", adapter_web_module.restart_view, adapter_web_module.restart_refusal)

    def _adapter_plan_read(self, principal: Principal, adapter_id: str, options: Mapping[str, str], intent_type: str,
                           build: Callable[[Any, str, str | None], dict[str, Any]], refusal: Callable[[BaseException, str | None], tuple[str, str]]) -> dict[str, Any]:
        self._adapter_reader(principal)
        if not isinstance(adapter_id, str) or self._ADAPTER_ID.fullmatch(adapter_id) is None:
            raise IntentInvalid("An adapter id is 1 to 128 letters, digits and . _ : -. Nothing was read.")
        benchmark = options.get("benchmark_run_id")
        if benchmark is not None and (not 1 <= len(benchmark) <= 128 or any(ord(ch) < 33 for ch in benchmark)):
            raise IntentInvalid("benchmark_run_id is 1 to 128 characters without spaces or control characters. Nothing was read.")

        def read(lifecycle: Any) -> dict[str, Any]:
            view = build(lifecycle, adapter_id, benchmark)
            return {**view, "precondition_digest": self.precondition_digest(intent_type, adapter_id, {}, principal)}
        return {"schema_version": SCHEMA_VERSION, "adapter_id": adapter_id, **self._adapter_read(read, adapter_id, refusal)}

    _EXPECTED_SHA = re.compile(r"(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|ABSENT)\Z")

    def publication_plan(self, principal: Principal, task_id: str, options: Mapping[str, str]) -> dict[str, Any]:
        """GET /api/v1/tasks/<id>/publication-plan?ref=<full ref>&expected_ref_sha=<40 or 64 hex | ABSENT> (PX-1g, G1): the plan a signed-in person checks before confirming a local publication approval.

        Reading only; nothing is written and no remote is contacted (the person states the commit the remote branch is at, ``git ls-remote <remote> <ref>``, or ABSENT for a new branch).  The
        controller finds the task's one environment node itself; the remote is the repository's registered authoritative remote; the actor is the asker, so only the asker's session can approve this plan.
        Gate: ``publication:approve``, a human who is not the emergency administrator, and the intent's own project right (approve) on the task; a task the asker may not read answers like a missing one.
        It counts against the per-principal action limit, takes the publication repository lock without waiting, and never runs under the execution lock."""
        if not principal.is_human or principal.auth_method == "emergency" or "publication:approve" not in principal.scopes:
            raise IntentForbidden("This sign-in cannot prepare a publication. A person signed in on a device with the full set of actions can; a read-only sign-in, automation and the emergency administrator cannot. "
                                  f"The workstation can approve at its command line ({step_up_module.PUBLICATION_WORKSTATION}). Nothing was prepared.")
        self.check_rate(principal)
        unknown = f"Task {task_id} is not known."
        viewer = self.viewer(principal)
        if viewer.blocked:
            raise IntentForbidden(request_authority.refusal(viewer, what="request", level="read"))
        try:
            what, project, asker = self._target_work("publication.approve_local", task_id, {"plan": {"task_id": task_id}})
        except ConductorError:
            raise ConductorError(unknown) from None
        if not viewer.acts_all:
            if not viewer.can_read(project, asker):
                raise ConductorError(unknown)
            if not viewer.can(project, asker, "approve"):
                raise IntentForbidden(request_authority.refusal(viewer, what=what, level="approve", project=project))
        ref, expected = options.get("ref"), options.get("expected_ref_sha")
        if not isinstance(ref, str) or not 1 <= len(ref) <= 200 or any(ord(ch) < 33 for ch in ref):
            raise IntentInvalid("ref is the full name of the branch to publish to, for example refs/heads/my-change. Nothing was prepared.")
        if not isinstance(expected, str) or self._EXPECTED_SHA.fullmatch(expected) is None:
            raise IntentInvalid("expected_ref_sha is the commit the remote branch is at now (40 or 64 hexadecimal characters; `git ls-remote <remote> <ref>` shows it), or ABSENT for a branch that does not exist yet. Nothing was prepared.")
        rows = self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))
        if self.db.query("SELECT 1 FROM environment_publication_intents WHERE task_id=?", (task_id,)):
            raise ConductorError("This work is already approved for publishing, so there is nothing to prepare. Its publishing commands are on this page. Nothing was prepared.")
        if not rows or rows[0]["state"] != "HUMAN_APPROVAL_REQUIRED":
            raise ConductorError(f"This work is not waiting for your approval (it is {rows[0]['state'] if rows else 'unknown'}), so no publication was prepared.")
        nodes = self.db.query("SELECT execution_id,node_id,repository_id FROM environment_execution_nodes WHERE task_id=? AND node_kind='repository'", (task_id,))
        if len(nodes) != 1:
            raise ConductorError("This task does not belong to exactly one environment execution that can be published from here, so no publication was prepared. Use the workstation command line "
                                 f"({step_up_module.PUBLICATION_WORKSTATION}) after an administrator has checked it.")
        node = nodes[0]
        controller = self._controller()
        try:
            remote = controller.registry.get(str(node["repository_id"])).authoritative_remote
        except ConductorError:
            raise ConductorError("This task's repository is not registered any more, so no publication was prepared. Ask an administrator to check the repository registration.") from None
        try:
            lock = controller._publication_repository_lock(str(node["repository_id"]))      # noqa: SLF001 - the same non-blocking lock the approval takes, so a plan is never read while an approval inspects the repository
        except ConductorError:
            raise IntentBusy("The controller is checking this repository for another publication right now. Nothing was prepared. Try again in a moment.") from None
        try:
            plan = controller.environment_publication_plan(str(node["execution_id"]), str(node["node_id"]), remote=remote, ref=ref, expected_ref_sha=expected, actor=self._ledger_actor(principal, {}))
        except ConductorError as exc:
            raise self._publication_plan_refusal(exc) from None
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
            os.close(lock)
        worst = self.new_envelope("publication.approve_local", plan["plan_digest"], {"plan": plan, "confirm": plan["plan_digest"], "reason": "\U0001F600" * 300, "step_up": "s" * 64},
                                  precondition_digest="0" * 64)
        return {"schema_version": SCHEMA_VERSION, "task_id": task_id, "plan": plan,
                "precondition_digest": self.precondition_digest("publication.approve_local", plan["plan_digest"], {"plan": {"task_id": task_id}}, principal),
                "plan_bytes": len(canonical_bytes(plan)), "fits_web_approval": len(canonical_bytes(worst)) <= MAX_NETWORK_BODY_BYTES}

    @staticmethod
    def _publication_plan_refusal(exc: ConductorError) -> ConductorError:
        """What failed, why it matters and what to do, for a refusal of the plan builder (nothing was written)."""
        text = str(exc)
        if "non-default branch" in text or "target ref" in text:
            return IntentInvalid("The target branch must be written in full (refs/heads/<name>) and must not be the repository's default branch: the controller never publishes there. Choose another branch name. Nothing was prepared.")
        if "expected ref SHA" in text:
            return IntentInvalid("The commit the remote branch is at now must be 40 or 64 hexadecimal characters, or ABSENT for a new branch (`git ls-remote <remote> <ref>` shows it). Nothing was prepared.")
        if text in {"publication remote does not match the registered authoritative remote", "publication remote URL does not match registered authority"}:
            return ConductorError("The remote this project's checkout points to is not the one registered for the project, so no publication was prepared. Ask an administrator to check the repository registration.")
        return ConductorError(f"The controller could not prepare this publication: {text.rstrip('.')}. Nothing was written. Check that the work is verified, reviewed and integrated, then try again.")

    def review_diff(self, task_id: str, *, max_lines: int = 400, offset: int = 0) -> dict[str, Any]:
        """The controller's own diff for the verified candidate of a task, bounded and pageable.  Read-only."""
        from . import attention
        controller = self._controller()
        with controller.db.transaction(immediate=False) as connection:
            summary = attention.approval_summary(connection, controller.settings, task_id, registry=controller.registry, git=controller.git)
        text, pointer = attention.full_diff(controller.git, summary)
        return {"schema_version": SCHEMA_VERSION, "task_id": task_id, **diff_page(text, offset=offset, max_lines=max_lines), "pointer": pointer}

    # ---- who may do this to that (D-033): the level an intent needs on the project of its target
    def _target_work(self, intent_type: str, target: str, params: Mapping[str, Any]) -> tuple[str, str | None, str | None]:
        """(what it is, its project, the device that asked for it) for the request, plan, task or publication an intent names.

        Raises ``ConductorError`` when the target is not known; the caller treats that exactly like a target the reader may not read."""
        from .work_plans import project_of
        if intent_type.startswith("request."):
            record = self._requests()._load(target)
            return "request", project_of(record), str(record["principal_id"])
        if intent_type in {"work.confirm", "work.discard"}:
            record = self._work()._load(target)
            return "plan", project_of(record), str(record["principal_id"])
        if intent_type == "publication.approve_local":
            plan = params.get("plan") if isinstance(params.get("plan"), dict) else {}
            task_id = str(plan.get("task_id") or "")
        elif intent_type in {"publication.attest", "publication.verify"}:
            rows = self.db.query("SELECT task_id FROM environment_publication_intents WHERE intent_id=?", (target,))
            if not rows:
                raise ConductorError("not known")
            task_id = str(rows[0]["task_id"])
        else:
            task_id = target
        project, asker = self._requests().task_access(task_id)
        if project is None:
            raise ConductorError("not known")
        from . import change_sets, dependency_state
        with self.db.transaction(immediate=False) as connection:
            member = dependency_state.set_member(connection, task_id)
            row = change_sets.set_row(connection, member["set_id"]) if member is not None else None
        if row is not None:   # D-041: a step of work across a group is judged against the whole group, and having asked for the work adds nothing
            return "task", request_authority.GroupProject(tuple(change_sets.snapshot_members(row))), None
        return "task", project, asker

    def _authorize(self, principal: Principal, env: Mapping[str, Any], spec: IntentSpec) -> None:
        """Judge the level this person has on the target's project, next to the scope check (the scope says what a device may do at all; the level says what
        this person may do on this project).  Refuses with a plain message, audited like any refused intent.  Everything fails closed."""
        intent_type = env["intent_type"]
        kind, need = request_authority.INTENT_ACCESS.get(intent_type, ("project", "approve"))
        if principal.auth_method == "emergency" and not spec.admin:
            message = "The emergency administrator can make admin changes only. Nothing was done."
            self._refuse(principal, env, "forbidden", message)
            raise IntentForbidden(message)
        if intent_type in ADAPTER_INTENTS and not self._adapter_principal_known(principal):      # PX-1f-1 (S7): an unknown kind of sign-in fails closed for disabling as for enabling
            self._refuse(principal, env, "forbidden", adapter_web_module.SIGN_IN_WORDS)
            raise IntentForbidden(adapter_web_module.SIGN_IN_WORDS)
        if intent_type in ADAPTER_INTENTS and principal.via == "session" and self._adapter_session_refusal(principal) is not None:      # PX-1f: from a session, adapters are an administrator's (tokens and the workstation are judged as before)
            self._refuse(principal, env, "forbidden", adapter_web_module.ADMIN_WORDS)
            raise IntentForbidden(adapter_web_module.ADMIN_WORDS)
        if kind in {"admin", "admin_session"}:
            message = self.admin_intent_gate(principal, intent_type, env["target"], env["params"], need_session=kind == "admin")
            if message is None and kind == "admin":
                message = self.admin.extra_refusal(intent_type, env["params"], principal, env["target"])   # e.g. the air-gapped lock is removed only at the workstation or by the emergency admin
            if message is not None:
                self._refuse(principal, env, "forbidden", message)
                raise IntentForbidden(message)
            return
        if kind == "self":
            message = None
            viewer = self.viewer(principal)
            if principal.auth_method in LOCAL_AUTH_METHODS or principal.auth_method == "emergency":
                message = ("This is for a person's own account, signed in on a device or in a browser. At the workstation, use the account commands "
                           "(forgecommand account setup-code, reset-password, sessions).")
            elif viewer.account is None:
                message = ("This device does not belong to a person's account, so it has no account page. "
                           f"An administrator can attach it at the workstation: {acc.attach_command(principal.principal_id, 'Alex')} {request_authority.ATTACH_NOTE}")
            elif viewer.blocked:
                message = request_authority.refusal(viewer, what="request", level="read")
            if message is not None:
                self._refuse(principal, env, "forbidden", message)
                raise IntentForbidden(message)
            return
        if kind == "cloud_access":
            message = self._cloud_access_refusal(principal, env["params"], grant=intent_type == "cloud.grant")
            if message is not None:
                self._refuse(principal, env, "forbidden", message)
                raise IntentForbidden(message)
            return
        if kind == "work_project":      # FC-30: judged by the member's role in the project; a missing project and a non-member read the same.  Linking also needs the actor's own right on the repository (narrowing).
            refused = self._work_project_refusal(principal, env["target"], need or "read")
            if refused is None and intent_type == "work_project.repository_link":
                viewer = self.viewer(principal)
                if not viewer.may_ask(str(env["params"].get("repository_id"))):
                    refused = ("forbidden", request_authority.ask_refusal(viewer, str(env["params"].get("repository_id"))))
            if refused is not None:
                self._refuse(principal, env, *refused)
                raise IntentNotFound(refused[1]) if refused[0] == "not_found" else IntentForbidden(refused[1])
            return
        if kind in ("instruction", "decision"):      # FC-30: judged by the role in the project it belongs to (and, for a decision, by the action it would run); a missing one and a non-member read the same
            refused = self._instruction_refusal(principal, env["target"]) if kind == "instruction" else self._decision_refusal(principal, env["target"], env["params"])
            if refused is not None:
                self._refuse(principal, env, *refused)
                raise IntentNotFound(refused[1]) if refused[0] == "not_found" else IntentForbidden(refused[1])
            return
        if kind == "own_preference":      # FC-30: the signed-in person's own setting; the owner is worked out from who is signed in
            viewer = self.viewer(principal)
            if viewer.blocked:
                message = request_authority.refusal(viewer, what="request", level="read")
                self._refuse(principal, env, "forbidden", message)
                raise IntentForbidden(message)
            return
        if kind == "own_layout":      # FC-22.2: only the person's own presentation; not blocked, and the project is one the person may read (the owner is the signed-in person, never a parameter)
            if not principal.is_human or principal.auth_method == "emergency":
                self._refuse(principal, env, "forbidden", LAYOUT_PEOPLE_ONLY)
                raise IntentForbidden(LAYOUT_PEOPLE_ONLY)
            viewer = self.viewer(principal)
            message = request_authority.refusal(viewer, what="request", level="read") if viewer.blocked else None
            if message is not None:
                self._refuse(principal, env, "forbidden", message)
                raise IntentForbidden(message)
            message = self._layout_project_refusal(principal, ui_layouts.clean_project(env["params"].get("project")))
            if message is not None:
                self._refuse(principal, env, "not_found", message)
                raise IntentNotFound(message)
            if env["intent_type"] == "ui.layout.save" and env["target"] == ui_layouts.PAGE_FOLDERS:      # FC-32.1b: folders name only projects the person may read now (one that is missing and one that is not shared read the same)
                filed = ui_layouts.folder_project_ids(ui_layouts.clean_folders(env["params"]["folders"]))
                try:      # (readable first, so a project the person cannot read is "not known" whatever its state; then an archived project that is not already filed)
                    self.ui_layouts.refuse_unfit(self._layout_owner(principal), filed, self._folder_readable(principal), self.work_projects.archived_among)
                except LayoutInvalid as exc:
                    self._refuse(principal, env, "invalid_intent", str(exc))
                    raise IntentInvalid(str(exc)) from None
            return
        if kind == "job":      # FC-21.2: the scope said job:submit; the template (job.submit) and the job's own principal (job.cancel) are judged by the executor, under the execution lock
            viewer = self.viewer(principal)
            message = request_authority.refusal(viewer, what="request", level="read") if viewer.blocked else None
            if message is not None:
                self._refuse(principal, env, "forbidden", message)
                raise IntentForbidden(message)
            return
        if kind == "plan_template":      # FC-21.1: judged from the request's target and the stored template's target (see _plan_template_refusal)
            message = self._plan_template_refusal(principal, intent_type, env["target"], env["params"])
            if message is not None:
                self._refuse(principal, env, "forbidden", message)
                raise IntentForbidden(message)
            return
        if kind == "registry":      # FC-20.3: judged from the stored item, before and after the change (see _registry_refusal)
            message = self._registry_refusal(principal, intent_type, env["target"], env["params"])
            if message is not None:
                self._refuse(principal, env, "forbidden", message)
                raise IntentForbidden(message)
            return
        if intent_type == "work.submit" and env["params"].get("work_project_id"):      # FC-30: asking for work in a named project needs the collaborator role there, on top of the repository rules below
            refused = self._work_project_refusal(principal, str(env["params"]["work_project_id"]), "edit")
            if refused is not None:
                self._refuse(principal, env, *refused)
                raise IntentNotFound(refused[1]) if refused[0] == "not_found" else IntentForbidden(refused[1])
        viewer = self.viewer(principal)
        message: str | None = None
        if viewer.blocked:
            message = request_authority.refusal(viewer, what="request", level="read")
        elif viewer.acts_all:
            return
        elif kind == "submit":
            message = self._submit_refusal(viewer, env["params"])
        elif kind == "changeset":
            message = self._changeset_refusal(viewer, env["target"], need)
        elif kind in {"stop", "clear_finished"}:
            return
        elif kind == "system":
            if not viewer.operator:
                message = ("This control changes the whole system, not one project, and this device does not belong to a person's account yet. "
                           f"An administrator can attach it at the workstation: {acc.attach_command(principal.principal_id, 'Sam')} {request_authority.ATTACH_NOTE}")
        elif kind == "project_add":      # PX-1h-2b-ii (H1): an operator or admin account on a session; never the workstation, automation, a device token, a read-only sign-in or the emergency administrator
            message = project_add_module.principal_refusal(principal, viewer)
        elif kind == "share":
            if viewer.account is None:
                message = "Only a project's owner or an administrator can share it. This device does not belong to a person's account."
        elif kind == "project":
            message = self._project_level_refusal(principal, viewer, intent_type, env["target"], env["params"], need)
        else:
            message = request_authority.not_shared("request")   # an intent with no rule fails closed
        if message is not None:
            self._refuse(principal, env, "forbidden", message)
            raise IntentForbidden(message)

    def _project_level_refusal(self, principal: Principal, viewer: Any, intent_type: str, target: str, params: Mapping[str, Any], need: str | None) -> str | None:
        """The project-level judgement of ``_authorize`` for a task, plan or request intent (the plain reason, or ``None``); the finalize executor makes it again under the execution lock (PX-1i r2, S1)."""
        if intent_type.startswith("task.") and not principal.is_human and viewer.legacy:
            return None   # before any account exists automation is judged by its scope alone for tasks; once accounts exist it acts only on the work it asked for (S-X1)
        try:
            what, project, asker = self._target_work(intent_type, target, params)
        except ConductorError:
            return request_authority.not_shared("request")
        if need is not None and not viewer.can(project, asker, need):
            return (request_authority.refusal(viewer, what=what, level=need, project=project) if viewer.can_read(project, asker)
                    else request_authority.not_shared(what))
        return None

    def _submit_refusal(self, viewer: Any, params: Mapping[str, Any]) -> str | None:
        """D-042 (F-091): asking for work in an existing project needs edit access to it; D-041: work across a group needs edit access on every member.  A question (an answer in
        words) and a new project keep their rules."""
        repository = params.get("repository_id")
        if not repository and not params.get("group_id") and params.get("folder") is None and params.get("kind") in {None, "WORK"}:      # (a typed folder is judged by its own rule 2, FC-37.13c1)
            registered = sorted(name for name in self._controller().registry.repositories if not is_folder_repository(name))
            repository = registered[0] if len(registered) == 1 else None   # the only registered repository is where planning would put the work (F-091): judge that one
        if repository and params.get("kind") in {None, "WORK"} and not viewer.may_ask(str(repository)):
            return request_authority.ask_refusal(viewer, str(repository))
        group_id = params.get("group_id")
        if group_id:
            from .groups import Groups
            try:
                members = Groups(self.db).snapshot(str(group_id))["members"]
            except ConductorError as exc:
                return str(exc)
            if not viewer.may_ask_all(members):
                return request_authority.ask_group_refusal(viewer, members)
        return None

    def _changeset_refusal(self, viewer: Any, target: str, need: str | None) -> str | None:
        """The level a decision on a set of work needs on EVERY member of the set as it was when the work was asked for; a request's own asker gets nothing extra (D-041)."""
        from . import change_sets
        with self._controller().db.transaction(immediate=False) as connection:
            row = change_sets.set_row(connection, target)
        if row is None:
            return request_authority.not_shared("set of work")
        group = request_authority.GroupProject(tuple(change_sets.snapshot_members(row)))
        if need is None or viewer.level(group, None) >= request_authority.LEVEL_RANK[need]:
            return None
        if not viewer.can_read(group, None) and viewer.account is not None:
            return request_authority.not_shared("set of work")
        return request_authority.group_refusal(viewer, what="set of work", level=need, members=list(group.members))

    # ---- the pipeline
    def validate_envelope(self, envelope: Any) -> dict[str, Any]:
        if not isinstance(envelope, dict):
            raise IntentInvalid("An intent must be a JSON object.")
        missing, extra = sorted(_REQUIRED_KEYS - set(envelope)), sorted(set(envelope) - _ENVELOPE_KEYS)
        if missing or extra:
            raise IntentInvalid("An intent " + ("is missing: " + ", ".join(missing) + ". " if missing else "") + ("It has unsupported field(s): " + ", ".join(extra) + "." if extra else ""))
        if envelope["schema_version"] != SCHEMA_VERSION:
            raise IntentInvalid(f"schema_version must be {SCHEMA_VERSION!r}.")
        if not isinstance(envelope["intent_type"], str):
            raise IntentInvalid("intent_type must be text.")
        if not isinstance(envelope["target"], str) or not 1 <= len(envelope["target"]) <= 256 or any(ord(ch) < 32 for ch in envelope["target"]):
            raise IntentInvalid("target must be 1 to 256 characters of text.")
        if not isinstance(envelope["params"], dict):
            raise IntentInvalid("params must be an object.")
        if not isinstance(envelope["idempotency_key"], str) or not _KEY.fullmatch(envelope["idempotency_key"]):
            raise IntentInvalid("idempotency_key must be 1 to 128 characters: letters, digits, and . _ : -")
        pre = envelope.get("precondition_digest")
        if pre is not None and (not isinstance(pre, str) or not _DIGEST.fullmatch(pre)):
            raise IntentInvalid("precondition_digest must be a 64-character SHA-256 hex digest.")
        issued, expires = _parse_time(envelope["issued_at"], "issued_at"), _parse_time(envelope["expires_at"], "expires_at")
        if expires <= issued or (expires - issued).total_seconds() > MAX_INTENT_LIFETIME_SECONDS:
            raise IntentInvalid(f"expires_at must be after issued_at and at most {MAX_INTENT_LIFETIME_SECONDS // 60} minutes later.")
        if (issued - self._now()).total_seconds() > MAX_FUTURE_SKEW_SECONDS:
            raise IntentInvalid("issued_at is in the future; check this machine's clock.")
        limit = MAX_LARGE_BODY_BYTES if envelope["intent_type"] in LARGE_BODY_INTENTS else MAX_ENVELOPE_BYTES
        if len(canonical_bytes(envelope["params"])) > limit:
            raise IntentInvalid(f"params are larger than {limit} bytes.")
        return envelope

    def submit(self, principal: Principal, envelope: Any, *, source: str | None = None) -> dict[str, Any]:
        """Run the pipeline.  Raises an ``IntentError`` for refusals; returns the outcome (SUCCEEDED or FAILED) otherwise.

        ``source`` is the network address a token request came from; it is recorded in the audit rows beside the principal (D-022)."""
        self._local.source = None if source is None else str(source)[:64]
        try:
            return self._submit(principal, envelope)
        finally:
            self._local.source = None

    def _source(self) -> dict[str, str]:
        source = getattr(self._local, "source", None)
        return {"source_address": source} if source else {}

    def _submit(self, principal: Principal, envelope: Any) -> dict[str, Any]:
        env = self.validate_envelope(envelope)
        spec = self._spec(env["intent_type"])
        # 1. scope and principal kind
        if spec.scope not in principal.scopes:
            self._refuse(principal, env, "forbidden", f"{principal.principal_id} does not hold the {spec.scope!r} scope needed for {env['intent_type']}.")
            raise IntentForbidden(f"Your credentials do not include the {spec.scope!r} scope that {env['intent_type']} needs. Ask an administrator for a token with that scope.")
        if spec.human_only and not principal.is_human:
            self._refuse(principal, env, "forbidden", "this decision needs a human principal")
            raise IntentForbidden(f"{env['intent_type']} is a human decision (approving changed work or publication, or restoring dispatch authority), so it needs a human principal. Automation principals cannot do this; ask a person to do it.")
        if spec.human_only and principal.auth_method in LOCAL_AUTH_METHODS:
            # FR-11: a same-uid process is not necessarily a person.  The legacy herdr-tui worker is launched unsandboxed
            # with a shell as this same user, so while it is the configured transport a local or socket identity cannot
            # stand for a human decision.  A human token over the authenticated API (or the acp transport) still can.
            transport = self._configured_transport()
            if transport != "acp":
                detail = "could not be determined" if transport is None else f"is {transport!r}"
                self._refuse(principal, env, "forbidden", f"local human-only decision refused while the execution transport {detail}")
                raise IntentForbidden(
                    f"{env['intent_type']} needs a human decision, but the configured worker transport {detail}, and that transport can run a worker "
                    "shell as your own user, so this command line cannot prove a person is present. Use a human access token over the "
                    "authenticated API, or switch omp_execution.transport to \"acp\" (sandboxed workers) and restart the controller."
                )
        # 2. schema validation of target and params
        try:
            if isinstance(env["params"], dict) and "position" in env["params"] and env["intent_type"] not in POSITION_BOUND_INTENTS and env["intent_type"] != "admin.policy.set_review_rule":     # (a review rule's own place in its policy, not a step's position)
                raise IntentInvalid(f"{env['intent_type']} does not take params.position (only a step retry, waiver or stop, or a review rule's place, does). Nothing was done.")
            with self._acting_as(principal):      # (FC-UPLOAD-INTENT: a validator that resolves an upload needs to know whose it is)
                spec.validate(env["target"], env["params"])
            label = self._actor_label(principal, env["params"])
        except IntentInvalid as exc:
            self._refuse(principal, env, "invalid_intent", str(exc))
            raise
        # 2b. D-033: the person's level on the target's project (scope said what the device may do at all; this says what this person may do here)
        self._authorize(principal, env, spec)
        if env["intent_type"] in {"task.approve", "changeset.approve"} and env["params"].get("directions") is not None:      # FC-33.2: approving with direction needs what steering (or queueing) needs as well; judged before anything changes
            message = self._approval_direction_refusal(principal, env["intent_type"], env["target"])
            if message is not None:
                self._refuse(principal, env, "forbidden", message)
                raise IntentForbidden(message)
        try:      # FC-31.2: a person who may cancel is asked to say why (after the access check, so someone who may not cancel is told that first and learns nothing else)
            self._cancel_reason_needed(principal, env)
        except IntentInvalid as exc:
            self._refuse(principal, env, "invalid_intent", str(exc))
            raise
        if spec.human_only and env.get("precondition_digest") is None:
            message = (f"{env['intent_type']} needs a precondition_digest so the decision is bound to the exact state you reviewed. "
                       "Fetch it with GET /api/v1/intents/precondition?type=...&target=... (the command line does this for you), review the state, then resend.")
            self._refuse(principal, env, "precondition_required", message)
            raise IntentInvalid(message)
        if env["intent_type"] == "publication.approve_local" and principal.auth_method not in LOCAL_AUTH_METHODS and not (principal.via == "token" and principal.auth_method == "token") and principal.via != "session":
            self._refuse(principal, env, "forbidden", self._PUBLICATION_SIGN_IN_REFUSAL)      # PX-1g: an unknown kind of sign-in fails closed
            raise IntentForbidden(self._PUBLICATION_SIGN_IN_REFUSAL)
        if env["intent_type"] == "publication.approve_local" and principal.via == "session" and principal.auth_method not in LOCAL_AUTH_METHODS and "step_up" not in env["params"]:
            # PX-1g (a): a signed-in session approves a publication only after confirming with its password or code (a person below the approve level was told "not shared" above, and learns nothing here).
            # Nothing is spent; the proof, once sent, is consumed in the executor after the replay, expiry, precondition and plan checks.
            message = ("Approving a publication from a signed-in session needs a fresh confirmation that it is you. Confirm with your password or authenticator code on the Review page, then approve again. "
                       f"Nothing was approved. (At the workstation, `{step_up_module.PUBLICATION_WORKSTATION}` needs no confirmation.)")
            self._refuse(principal, env, "forbidden", message)
            raise IntentForbidden(message)
        if env["intent_type"] in ADAPTER_INTENTS or env["intent_type"] in STEP_UP_INTENTS:      # (PX-6a-R1 S1, as R-11b1 S1: it only fires when the reason holds that request's own proof, so every step-up intent may use it)
            message = self._adapter_reason_refusal(env["params"])      # PX-1f-1 (S1): before anything is spent, for every principal; the refusal never repeats the value
            if message is not None:
                self._refuse(principal, env, "invalid_intent", message)
                raise IntentInvalid(message)
        if env["intent_type"] in ADAPTER_STEP_UP_INTENTS and principal.auth_method not in LOCAL_AUTH_METHODS:
            message = self._adapter_enable_early_refusal(principal, env["params"], adapter_web_module.adapter_id_or_none(env.get("target")),      # PX-1f (a): nothing is spent; the proof, once sent, is consumed in the executor after the replay, expiry and precondition checks
                                                         no_proof=adapter_web_module.no_restart_proof_words if env["intent_type"] == "adapter.restart" else adapter_web_module.no_proof_words)
            if message is not None:
                self._refuse(principal, env, "forbidden", message)
                raise IntentForbidden(message)
        digest = self.request_digest(env)
        upload = self._upload_meta(principal, env)      # (S7: the staged file this intent names, as facts only: never its content)
        intent_id = "intent-" + uuid.uuid4().hex
        reserved = False
        sent = False      # the outward act (a network prepare) already happened: the locked step must then run, never answer "busy, nothing was done"
        if spec.prepare is not None:       # (a network test of the identity provider or of a tool server: never inside the lock that scheduling shares)
            if env["intent_type"] not in NETWORK_PREPARE_INTENTS:
                spec.prepare(principal, env["target"], env["params"])
            elif self._expiry_or_precondition(env, spec, principal) is None:       # a stale request sends nothing; the locked step answers it
                # FC-37.15r2 (S3): the PENDING row is reserved under the unique (principal, key) before anything is sent; only the request whose insert succeeded sends.
                with self.db.transaction() as connection:
                    reserved = self._insert_pending(connection, principal, env, digest, intent_id, on_conflict_ignore=True) == 1
                if reserved:
                    try:
                        spec.prepare(principal, env["target"], env["params"])
                    except BaseException as exc:      # (the row cannot be deleted: finish it as failed, then let the caller see the same error)
                        self._finish_reserved(intent_id, "FAILED", self._failure_body(exc))
                        raise
                    sent = True
        once: Any = None
        # 3-4. The execution lock is taken first and held through execution (FR-07), so expiry and the precondition
        # are judged against the same state the controller method will act on, not a state from before a queued wait.
        def release_reservation(busy: IntentBusy) -> None:      # busy before anything ran: a row reserved for this request must not stay PENDING (a resend would be told it is "already running")
            if reserved:
                self._finish_reserved(intent_id, "FAILED", self._failure_body(busy))
        with (self._execution_blocking() if sent else self._execution(on_busy=release_reservation)):
            replay: dict[str, Any] | None = None
            refusal: IntentError | None = None
            with self.db.transaction() as connection:
                row = connection.execute(
                    "SELECT intent_id,request_digest,outcome,result_json FROM controller_intents WHERE principal_id=? AND idempotency_key=?",
                    (principal.principal_id, env["idempotency_key"]),
                ).fetchone()
                own = row is not None and reserved and row["intent_id"] == intent_id and row["outcome"] == "PENDING"
                if row is not None and not own:
                    if row["request_digest"] != digest:
                        refusal = IntentConflict("This idempotency key was already used by a different request. Use a new key for a new request, or resend the original request unchanged to get its stored result.")
                    elif row["outcome"] == "PENDING":
                        refusal = IntentConflict("This request is already running, or an earlier attempt was interrupted before it finished. Check the controller state or audit trail, then retry with a new idempotency key.")
                    else:
                        replay = self._render(row["intent_id"], env, row["outcome"], json.loads(row["result_json"]), replayed=True)
                    if refusal is not None:
                        self._audit_refusal(connection, principal, env, digest, refusal, row["intent_id"] if refusal.code == "conflict" else None, upload=upload)
                else:
                    self._local.precondition_connection = connection
                    try:
                        refusal = self._expiry_or_precondition(env, spec, principal)
                    finally:
                        self._local.precondition_connection = None
                    if refusal is not None:
                        self._audit_refusal(connection, principal, env, digest, refusal, None, upload=upload)
                        if own:      # the reserved row is finished with the refusal, so a resend gets the stored answer and nothing was sent
                            self._finish_reserved(intent_id, "FAILED", self._failure_body(refusal), connection=connection)
                    else:
                        if not own:
                            self._insert_pending(connection, principal, env, digest, intent_id)
                        self.db.audit(
                            connection, actor=principal.principal_id, event_type="INTENT_ACCEPTED", reason=f"{env['intent_type']} accepted",
                            controller_version=__version__, policy_version="intent-pipeline-1",
                            details={"intent_type": env["intent_type"], "target": env["target"], "request_digest": digest, "auth_method": principal.auth_method,
                                     "principal_kind": principal.kind, **({"actor_label": label} if label else {}), **({"upload": upload} if upload else {}), **self._source()},
                            correlation={"intent_id": intent_id, "outcome_class": "PENDING"},
                        )
            if refusal is not None:
                raise refusal
            if replay is not None:
                return replay
            # 5. the existing controller method, with the intent correlated into every audit row it writes
            token = CURRENT_INTENT_ID.set(intent_id)
            self._local.key = env["idempotency_key"]
            failure: ConductorError | None = None
            try:
                try:
                    with self._acting_as(principal):      # (FC-UPLOAD-INTENT: an executor that spends an upload resolves it as the person who confirmed)
                        result = spec.execute(principal, env["target"], env["params"])
                    if isinstance(result, dict) and "once" in result:   # a new token: returned to this caller only, never stored, audited or replayed
                        result = dict(result)
                        once = result.pop("once")
                    outcome, body = "SUCCEEDED", self._bounded(result)
                except ConductorError as exc:
                    outcome, body, failure = "FAILED", self._failure_body(exc), exc
                except Exception:
                    LOG.exception("intent %s failed unexpectedly", intent_id)
                    outcome, body = "FAILED", {"error": {"type": "InternalError", "message": "The controller could not complete this request. Nothing was reported as done; see the controller log, then check the target's state before retrying."}}
            finally:
                CURRENT_INTENT_ID.reset(token)
            # (the outcome is committed before the execution lock is released: maintenance, which shares that lock, never sweeps an intent this request is about to record as FAILED)
            # 6. record the outcome once, with its own correlated audit row
            if upload and outcome != "SUCCEEDED":
                body = {**body, "upload": upload}      # (S7: a failed confirm's stored record names the file it tried to use)
            with self.db.transaction() as connection:
                connection.execute(
                    "UPDATE controller_intents SET outcome=?,result_json=?,completed_at=? WHERE intent_id=? AND outcome='PENDING'",
                    (outcome, json.dumps(body, sort_keys=True), _iso(self._now()), intent_id),
                )
                self.db.audit(
                    connection, actor=principal.principal_id, event_type="INTENT_COMPLETED", reason=f"{env['intent_type']} {outcome.lower()}",
                    controller_version=__version__, policy_version="intent-pipeline-1",
                    details={"intent_type": env["intent_type"], "target": env["target"], "request_digest": digest, "outcome": outcome, **({"upload": upload} if upload else {}), **self._source()},
                    correlation={"intent_id": intent_id, "outcome_class": "SUCCEEDED" if outcome == "SUCCEEDED" else "FAILED"},
                )
        rendered = self._render(intent_id, env, outcome, body, replayed=False)
        if once is not None and outcome == "SUCCEEDED":
            rendered["once"] = once
        return task_refusals.carry(rendered, failure)      # ECO-D-232: a marked refusal travels beside the answer; nothing of it is stored

    # ---- internals
    @staticmethod
    def _failure_body(exc: BaseException) -> dict[str, Any]:
        """The stored body of a failed or refused intent (FC-32.1e: a refusal may name its cause for pages).  The whole message is redacted first, then
        it gets the one refusal cut (issues row 151), so a cut can never leave part of a secret behind."""
        if isinstance(exc, ConductorError):
            return {"error": {"type": type(exc).__name__, "message": cut_refusal(redact_text(str(exc))),
                              **({"code": exc.detail_code} if isinstance(getattr(exc, "detail_code", None), str) else {}),
                              **(exc.reauth if isinstance(exc, ConfirmationUsed) else {})}}
        return {"error": {"type": "InternalError", "message": "The controller could not complete this request. Nothing was reported as done; see the controller log, then check the target's state before retrying."}}

    def _insert_pending(self, connection: sqlite3.Connection, principal: Principal, env: Mapping[str, Any], digest: str, intent_id: str, *, on_conflict_ignore: bool = False) -> int:
        """The ``PENDING`` row of an intent (rows are never deleted).  With ``on_conflict_ignore`` a row already held under the (principal, key) is left as it is and 0 is returned: the caller did not win."""
        cursor = connection.execute(
            f"""INSERT {"OR IGNORE " if on_conflict_ignore else ""}INTO controller_intents(intent_id,principal_id,principal_kind,auth_method,intent_type,target,request_digest,idempotency_key,
                                              issued_at,expires_at,precondition_digest,created_at,outcome)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'PENDING')""",
            (intent_id, principal.principal_id, principal.kind, "local" if principal.auth_method == "emergency" else principal.auth_method,   # (schema 39 allows three methods; the emergency admin is the workstation, named by its principal id and by the audit row)
             env["intent_type"], env["target"], digest, env["idempotency_key"],
             _iso(_parse_time(env["issued_at"], "issued_at")), _iso(_parse_time(env["expires_at"], "expires_at")), env.get("precondition_digest"), _iso(self._now())),
        )
        return cursor.rowcount

    def _finish_reserved(self, intent_id: str, outcome: str, body: dict[str, Any], *, connection: sqlite3.Connection | None = None) -> None:
        """Finish a reserved row once (it is only ever updated while it is ``PENDING``)."""
        def write(link: sqlite3.Connection) -> None:
            link.execute("UPDATE controller_intents SET outcome=?,result_json=?,completed_at=? WHERE intent_id=? AND outcome='PENDING'",
                         (outcome, json.dumps(body, sort_keys=True), _iso(self._now()), intent_id))
        if connection is not None:
            write(connection)
            return
        with self.db.transaction() as own:
            write(own)

    def _expiry_or_precondition(self, env: Mapping[str, Any], spec: IntentSpec, principal: Principal | None = None) -> IntentError | None:
        if self._now() >= _parse_time(env["expires_at"], "expires_at"):
            return IntentExpired("This request expired before the controller handled it, so nothing was done. Create a fresh request (an intent is valid for at most 10 minutes).")
        if env["intent_type"] == "ui.layout.save" and principal is not None:
            try:
                stale = self._layout_stale(principal, env)
            except ConductorError:
                stale = None      # (the save itself judges the version again, inside its own transaction)
            if stale is not None:
                return stale
        expected = env.get("precondition_digest")
        self._local.checked_facts = None
        if expected is not None:
            try:
                with self._acting_as(principal):
                    facts = spec.facts(env["target"], env["params"])
                    self._local.checked_facts = facts
                    current = digest_of({"intent_type": env["intent_type"], **facts})
            except ConductorError as exc:
                refused = IntentPreconditionFailed(f"The current state of {env['target']} could not be read ({str(exc)[:200]}), so the precondition cannot be checked and nothing was done.")
                return task_refusals.for_target(self.db, refused, "state_unreadable", env["intent_type"], env["target"])      # ECO-D-232
            if current != expected:
                refused = IntentPreconditionFailed(
                    f"{env['target']} changed since this request was prepared, so nothing was done. Look at its current state, then send the request again "
                    f"with precondition_digest {current} if it is still what you want."
                )
                return task_refusals.for_target(self.db, refused, "state_changed", env["intent_type"], env["target"])
        moved = self._attempt_moved(env)
        if moved is not None:
            return IntentConflict(moved)
        return None

    def _attempt_moved(self, env: Mapping[str, Any]) -> str | None:
        """FC-22.3 (D-064): the plain refusal when a command names an attempt that is not the task's current one any more, else None.  Judged under the execution lock, before the intent is accepted,
        so a stale click is a 409 that changes nothing; the executors judge it again inside their own transactions."""
        attempt_id = env["params"].get("attempt_id") if isinstance(env.get("params"), dict) else None
        if attempt_id is None or env["intent_type"] not in attempt_binding.ATTEMPT_BOUND_INTENTS:
            return None
        try:
            with self.db.transaction(immediate=False) as connection:
                task_id = attempt_binding.task_of_attempt(connection, attempt_id) if env["intent_type"] == "request.direction" else env["target"]
                if task_id is None:
                    return attempt_binding.moved_words(attempt_id, None)
                attempt_binding.check(connection, task_id, attempt_id)
        except attempt_binding.AttemptMoved as exc:
            return str(exc)
        return None

    @staticmethod
    def _bounded(result: Any) -> dict[str, Any]:
        body = json.loads(json.dumps({"result": result}, sort_keys=True, default=str))
        encoded = json.dumps(body, sort_keys=True).encode()
        if len(encoded) > MAX_RESULT_BYTES:
            return {"result": {"truncated": True, "result_sha256": hashlib.sha256(encoded).hexdigest(), "bytes": len(encoded)}}
        return body

    @staticmethod
    def _render(intent_id: str, env: Mapping[str, Any], outcome: str, body: Mapping[str, Any], *, replayed: bool) -> dict[str, Any]:
        out: dict[str, Any] = {"schema_version": SCHEMA_VERSION, "intent_id": intent_id, "intent_type": env["intent_type"], "target": env["target"],
                               "outcome": outcome, "idempotent_replay": replayed}
        out.update(body)
        if replayed and isinstance(body.get("result"), dict) and body["result"].get("secret_shown_once"):
            out["secret_note"] = "The secret was shown once, when this request first succeeded, and is not kept anywhere, so it cannot be shown again. If it was lost, issue a new one."
        return out

    def _upload_meta(self, principal: Principal, env: Mapping[str, Any]) -> dict[str, Any] | None:
        """The facts of the staged upload an intent names (``upload_id``, purpose, size, SHA-256 and display name), only when it is this person's own and this session's; else ``None``.  Never content."""
        params = env.get("params")
        if not isinstance(params, dict) or not isinstance(params.get("upload_id"), str):
            return None
        try:
            viewer = self.viewer(principal)
            if viewer.account is None or not principal.token_id:
                return None
            return self.uploads().describe(account=str(viewer.account["account_id"]), session=str(principal.token_id), upload_id=params["upload_id"])
        except Exception:  # noqa: BLE001 - the record is an aid; it must never change the intent's answer
            return None

    def _audit_refusal(self, connection: Any, principal: Principal, env: Mapping[str, Any], digest: str, error: IntentError, related_intent: str | None, *, upload: dict[str, Any] | None = None) -> None:
        if self._skip_refusal_audit(connection, principal, env):
            return
        self.db.audit(
            connection, actor=principal.principal_id, event_type="INTENT_REFUSED", reason=str(error)[:500],
            controller_version=__version__, policy_version="intent-pipeline-1",
            details={"intent_type": env["intent_type"], "target": env["target"], "request_digest": digest, "refusal": error.code,
                     "auth_method": principal.auth_method, "principal_kind": principal.kind, **({"upload": upload} if upload else {}), **self._source()},
            correlation={"outcome_class": "DENIED", **({"intent_id": related_intent} if related_intent else {})},
        )

    def _skip_refusal_audit(self, connection: Any, principal: Principal, env: Mapping[str, Any]) -> bool:
        """True when this principal has exhausted its refusal-audit budget; the first suppression leaves one marker row."""
        allowed, first = self._refusal_allowed(principal.principal_id)
        if allowed:
            return False
        if first:
            self.db.audit(
                connection, actor=principal.principal_id, event_type="INTENT_REFUSALS_RATE_LIMITED",
                reason="further refused requests from this principal are not individually audited until its budget refills",
                controller_version=__version__, policy_version="intent-pipeline-1",
                details={"auth_method": principal.auth_method, "principal_kind": principal.kind}, correlation={"outcome_class": "DENIED"},
            )
        return True

    def _refuse(self, principal: Principal, env: Mapping[str, Any], code: str, message: str) -> None:
        with self.db.transaction() as connection:
            if self._skip_refusal_audit(connection, principal, env):
                return
            self.db.audit(
                connection, actor=principal.principal_id, event_type="INTENT_REFUSED", reason=message[:500],
                controller_version=__version__, policy_version="intent-pipeline-1",
                details={"intent_type": str(env.get("intent_type"))[:64], "target": str(env.get("target"))[:256], "refusal": code,
                         "auth_method": principal.auth_method, "principal_kind": principal.kind, **self._source()},
                correlation={"outcome_class": "DENIED"},
            )
