"""The controller's own client of a security-assessment service (FC-27.1, D-076, ECO-D-013).

The **controller is the only caller**.  An agent's sandbox has no network and a key never enters a runtime (D-054); direct agent tool calls wait for FC-20.4b.  The client reads a connection entry
of the setting ``security.assessment_connections`` (``assessment_connections``) and makes six calls to the service's API, under ``<url>/v1/``:

================  ======  ================================  =====================================================================
call              method  path                              scope the key needs
================  ======  ================================  =====================================================================
``list_targets``  GET     ``/v1/targets/``                  ``targets:read``
``list_tools``    GET     ``/v1/tools/``                    ``tools:read``
``submit_run``    POST    ``/v1/test-runs/``                ``runs:write`` (with an ``Idempotency-Key`` header)
``run_status``    GET     ``/v1/test-runs/{id}``            ``runs:read``
``run_report``    GET     ``/v1/test-runs/{id}/report``     ``reports:read`` (``include_raw_output=false``: summaries and findings only)
``run_cancel``    POST    ``/v1/test-runs/{id}/cancel``     ``runs:write`` (no body; the key's user must be a tester or an administrator; FC-37.15e)
================  ======  ================================  =====================================================================

It copies the outbound approach of the tool-server probe (``mcp_probe``, FC-20.5b, D-057), and shares its address rules:

* **Where it may connect.**  Link-local (cloud metadata), unspecified, multicast, broadcast and reserved addresses are refused before any connection and before any key is read.  A target is
  *local* only when every address its host resolves to is loopback or private; anything else is a *cloud* target: it needs https and the repository's cloud decision (``CloudAccess.decision``,
  read immediately before **each** request: per project for a project-scoped connection, deployment-wide otherwise), and is refused, with nothing sent, otherwise.  The connection is made to the
  addresses that were checked (pinned: no second name lookup), a redirect is never followed, and an answer is read to at most 1 MiB.
* **The key.**  ``KeyStore.resolve(key, host=...)`` is called just before each request that carries it, so a key bound to another host is refused before its value is read, and a rotation takes
  effect at once.  It is sent as the ``X-API-Key`` header (the API-key header of the service's OpenAPI snapshot), and over plain ``http`` only to this machine.  The version request carries no key.
* **What is sent.**  No request body or project data is sent: the version check and the status or report read carry the run's id and the stored key.
* **The version.**  Before the first keyed request of a call the client reads the service's API version from ``GET /v1/health`` (``{"status": ..., "version": "2.1.0"}``, a route that needs no key),
  and accepts only major version 2, 3 or 4 (:data:`API_MAJORS`; FC-27.4: major 4 (accounts and sessions, findings, the run queue) changes nothing the client reads; ECO-D-017: major 3 hides archived targets from the list unless ``?include_archived=true`` is given, and refuses a run on one with ``409``):
  a key is never sent to a service whose version is not accepted.  A client asks once and keeps the verified version for its later calls.  Unknown fields are ignored everywhere.
* **The report.**  ``schema_version`` of ``/report`` must be ``1.1`` or ``1.1.<n>``; anything else is a plain refusal ("report schema not supported").  Evidence is taken from the report only, and
  each tool's ``image_digest`` is kept.
* **Untrusted answers.**  Every answer is bounded and parsed into fixed fields with fixed limits; nothing a server says is returned beyond them, and what it says is never part of the fixed words.
  The one exception is the reason a service gives for refusing a run's configuration: at most five problems of at most 200 plain characters each, with anything that looks like a secret replaced.
* **Outcomes.**  Every failure maps to one code of a closed set with fixed words (:data:`CODES`).  Nothing is logged, and no key value, response body or header is ever returned or kept.

No model or provider name appears here; the service is named only in documentation.
"""
from __future__ import annotations

import contextvars
import hashlib
import json
import re
import time
from dataclasses import dataclass, replace
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit

from . import https_client as http
from . import mcp_probe
from .assessment_connections import SEVERITIES, TARGET_ID, forbidden_key_path, projects_of
from .cloud_access import CloudAccess
from .key_store import KeyUnavailable
from .oidc import DNS_TIMEOUT_SECONDS
from .security import looks_secret

API_MAJORS = (2, 3, 4)        # (the accepted API major versions; any other is VERSION_UNSUPPORTED and no key is sent)
ARCHIVED_DETAIL = "Target is archived"          # (the exact text of the service's 409 for a run on an archived target; compared, never shown or stored)
INCLUDE_ARCHIVED = "?include_archived=true"          # (asked of major 3 and later, which hides archived targets otherwise)
VERSION_PATH = "/v1/health"
TARGETS_PATH = "/v1/targets/"
TOOLS_PATH = "/v1/tools/"
RUNS_PATH = "/v1/test-runs/"
KEY_HEADER = "X-API-Key"
IDEMPOTENCY_HEADER = "Idempotency-Key"
TOTAL_SECONDS = 30.0
ERROR_BODY_BYTES = 16 * 1024
MAX_TARGETS = 500
MAX_TOOLS = 200
MAX_REPORT_TOOLS = 100
MAX_PROBLEMS = 5
MAX_PROBLEM_CHARS = 200
MAX_TEXT_CHARS = 200
REPORT_SCHEMA = re.compile(r"^1\.1(?:\.[0-9]{1,6})?$")
API_VERSION = re.compile(r"^([0-9]{1,4})\.([0-9]{1,5})\.([0-9]{1,6})(?:[-+][A-Za-z0-9.-]{1,32})?$")
RUN_ID = TARGET_ID
IDEMPOTENCY_KEY = re.compile(r"^[\x21-\x7e]{1,255}$")
RUN_STATUSES = ("pending", "running", "completed", "failed", "cancelled")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_KEYLIKE = re.compile(r"[A-Za-z0-9_+/=-]{20,}")
MIN_SECRET_PIECE = 8
_RESOLVED_KEY: contextvars.ContextVar[str | None] = contextvars.ContextVar("assessment_resolved_key", default=None)     # (the key value of the call in progress, for redaction only)

# The outcomes: a closed set.  Each has fixed plain words; nothing a server said is ever part of them.
OK = "OK"
UNREACHABLE = "UNREACHABLE"
TIMEOUT = "TIMEOUT"
CERTIFICATE = "CERTIFICATE"
AUTH_REFUSED = "AUTH_REFUSED"
NOT_FOUND = "NOT_FOUND"
CONFLICT = "CONFLICT"
TARGET_ARCHIVED = "TARGET_ARCHIVED"      # (FC-27.3: beyond the interface's list, as ECO-D-017 / TS-23 adds archiving: the service refuses a new run on an archived target)
INVALID_CONFIG = "INVALID_CONFIG"
VERSION_UNSUPPORTED = "VERSION_UNSUPPORTED"
TOO_LARGE = "TOO_LARGE"
CLOUD_REFUSED = "CLOUD_REFUSED"
ADDRESS_REFUSED = "ADDRESS_REFUSED"
KEY_UNUSABLE = "KEY_UNUSABLE"          # (beyond the interface's list, as in the tool-server probe: the stored key could not be used for this address, so nothing was sent)
CONNECTION_CHANGED = "CONNECTION_CHANGED"        # (FC-37.15r1: beyond the interface's list: the connection no longer points at the service this run was sent to, so nothing was sent)
ALREADY_ENDED = "ALREADY_ENDED"        # (FC-37.15e: beyond the interface's list: the service answers 400 to a stop of a run that has already ended; this call only)
UNEXPECTED = "UNEXPECTED"              # (beyond the interface's list: an error status, a redirect or a body that is not the documented shape)
CODES = (OK, UNREACHABLE, TIMEOUT, CERTIFICATE, AUTH_REFUSED, NOT_FOUND, CONFLICT, TARGET_ARCHIVED, INVALID_CONFIG, VERSION_UNSUPPORTED, TOO_LARGE, CLOUD_REFUSED, ADDRESS_REFUSED, KEY_UNUSABLE, ALREADY_ENDED, CONNECTION_CHANGED, UNEXPECTED)
REPORT_SCHEMA_WORDS = "report schema not supported: the controller reads only version 1.1 of the report, so it kept nothing from it"
WORDS = {
    OK: "the service answered as expected",
    UNREACHABLE: "could not reach: the address did not answer (the name did not resolve, or the connection was refused or reset)",
    TIMEOUT: "timed out: the service did not finish answering in time",
    CERTIFICATE: "could not reach: the service's certificate was not accepted",
    AUTH_REFUSED: ("authentication refused: the service answered 401 or 403, so it did not accept the stored key, or the key lacks a permission this call needs "
                   "(runs:write, runs:read, reports:read, targets:read and tools:read)"),
    NOT_FOUND: "not found: the service has no such target or run (or the key may not see it)",
    CONFLICT: "conflict: the service already holds a run for this idempotency key with a different request, so it was not repeated",
    TARGET_ARCHIVED: ("target archived: the service refuses new runs on an archived target, so nothing was started. An administrator can restore the target at the service, "
                      "or the target can be removed from the step or the connection (assessments.change); then try the step again or set it aside"),
    INVALID_CONFIG: "the service refused the run's configuration; nothing was started",
    VERSION_UNSUPPORTED: f"version not supported: the controller works with major version {', '.join(map(str, API_MAJORS[:-1]))} or {API_MAJORS[-1]} of the service's API only, so nothing was sent with the key",
    TOO_LARGE: "an answer was larger than the controller reads, so it kept nothing from it",
    CLOUD_REFUSED: "refused by the cloud policy",
    ADDRESS_REFUSED: "refused: the address is one the controller never contacts",
    KEY_UNUSABLE: "the stored key could not be used for this address, so nothing was sent with it",
    ALREADY_ENDED: "the service says this run has already ended",
    CONNECTION_CHANGED: ("the connection was changed: it no longer points at the service this run was sent to, so the controller sent nothing to it. "
                         "The run may still be going at the service; check it with the service's own tools, or put the connection back to its earlier address"),
    UNEXPECTED: "the service's answer was not what the controller expects (an error status, a redirect, or a body that is not the documented shape)",
}


class _Stop(Exception):
    """Ends one call with an outcome (internal)."""

    def __init__(self, code: str, words: str, problems: tuple[str, ...] = ()) -> None:
        super().__init__(code)
        self.code, self.words, self.problems = code, words, problems


@dataclass(frozen=True)
class Answer:
    """One call's outcome: a code from :data:`CODES`, its fixed words, and (for ``OK``) the parsed fields.  Never holds a key, a header or a response body."""
    code: str
    words: str
    data: Any = None
    problems: tuple[str, ...] = ()
    requests_sent: int = 0
    local: bool | None = None            # whether the service is on this machine or the private network (None: not worked out)
    api_version: str | None = None
    check: str | None = None            # (FC-37.15r1: for a stop whose answer did not match: ``RUN_ID_DIFFERS`` or ``STATUS_NOT_CANCELLED``; fixed words, never what the service said)

    @property
    def ok(self) -> bool:
        return self.code == OK


# ===================================================================================================== where a run was sent
_ISSUER = object()          # (only :func:`issue_proof` holds it)
DEFAULT_PORTS = {"http": 80, "https": 443}
RUN_ID_DIFFERS = "RUN_ID_DIFFERS"
STATUS_NOT_CANCELLED = "STATUS_NOT_CANCELLED"


def address_digest(url: Any) -> str:
    """A digest of a service's normalised address: scheme and host in lower case, the port written out (the scheme's default when none is given) and the path without a trailing ``/``.  Never the address itself.
    Two spellings of the same address have the same digest; another scheme, host, port or path has another (FC-37.15r1)."""
    text = str(url)
    try:
        parts = urlsplit(text)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        port = parts.port or DEFAULT_PORTS.get(scheme, 0)
        normal = f"{scheme}://{'[' + host + ']' if ':' in host else host}:{port}{parts.path.rstrip('/')}"
    except ValueError:
        normal = "unreadable:" + text
    return hashlib.sha256(normal.encode("utf-8")).hexdigest()


class CloudProof:
    """The controller's own record of where a run was sent: the digest of the address it went to (:func:`address_digest`) and whether that service was outside this machine and the private network.

    It is made only by ``assessment_runs.submitted_to_cloud``, from the run's own ``SUBMITTED`` event, through :func:`issue_proof`; the client accepts nothing but an instance (a boolean or any other value is
    refused before anything is sent) and sends nothing when its connection's address is not the one recorded.  An instance cannot be changed, copied into a subclass or made by calling the class."""
    __slots__ = ("address", "cloud")

    def __init__(self, address: str, cloud: bool, *, _issuer: object = None) -> None:
        if _issuer is not _ISSUER:
            raise TypeError("A cloud proof is made only from a run's own record by the assessment runner.")
        object.__setattr__(self, "address", address)
        object.__setattr__(self, "cloud", bool(cloud))

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("A cloud proof cannot be changed.")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("A cloud proof cannot be changed.")

    def __init_subclass__(cls, **kwargs: Any) -> None:
        raise TypeError("A cloud proof cannot be subclassed.")

    def __repr__(self) -> str:
        return f"CloudProof(cloud={self.cloud})"


def issue_proof(address: str, cloud: bool) -> CloudProof:
    """Make a proof from a recorded address digest.  Called only by ``assessment_runs.submitted_to_cloud``."""
    return CloudProof(address, cloud, _issuer=_ISSUER)


# ===================================================================================================== parsing (untrusted answers)
def _plain(value: Any, limit: int = MAX_TEXT_CHARS) -> str | None:
    """A text from the service as plain one-line text of at most ``limit`` characters, or ``None`` when it is not text."""
    if not isinstance(value, str):
        return None
    return _CONTROL.sub(" ", value).strip()[:limit]


def _identifier(value: Any) -> str | None:
    return value if isinstance(value, str) and RUN_ID.fullmatch(value) else None


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 10**9 else 0


def _object(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise _Stop(UNEXPECTED, WORDS[UNEXPECTED]) from None


def _parse_version(document: Any) -> str:
    version = document.get("version") if isinstance(document, dict) else None
    found = API_VERSION.fullmatch(version) if isinstance(version, str) else None
    if found is None:
        raise _Stop(UNEXPECTED, WORDS[UNEXPECTED])
    if int(found.group(1)) not in API_MAJORS:
        raise _Stop(VERSION_UNSUPPORTED, WORDS[VERSION_UNSUPPORTED])
    return f"{found.group(1)}.{found.group(2)}.{found.group(3)}"


def parse_targets(document: Any) -> dict[str, Any]:
    if not isinstance(document, list):
        raise _Stop(UNEXPECTED, WORDS[UNEXPECTED])
    kept, skipped = [], 0
    for item in document:
        found = _identifier(item.get("id")) if isinstance(item, dict) else None
        if found is None:
            skipped += 1
        elif len(kept) < MAX_TARGETS:
            kept.append({"id": found, "name": _plain(item.get("name")) or "", "target_type": _plain(item.get("target_type"), 40) or "",
                         "archived": item.get("archived_at") is not None})          # (any value but null counts, a malformed one too: an unclear answer fails closed)
    return {"targets": kept, "total": len(document), "skipped": skipped}


def parse_tools(document: Any) -> dict[str, Any]:
    if not isinstance(document, list):
        raise _Stop(UNEXPECTED, WORDS[UNEXPECTED])
    kept, skipped = [], 0
    for item in document:
        found = _identifier(item.get("id")) if isinstance(item, dict) else None
        if found is None:
            skipped += 1
        elif len(kept) < MAX_TOOLS:
            kept.append({"id": found, "name": _plain(item.get("name")) or "", "tool_type": _plain(item.get("tool_type"), 60) or "", "is_active": item.get("is_active") is True})
    return {"tools": kept, "total": len(document), "skipped": skipped}


def parse_run(document: Any) -> dict[str, Any]:
    """A run (a created one or a status): its id and status, and the times and the error line the service gave (bounded text)."""
    run_id = _identifier(document.get("id")) if isinstance(document, dict) else None
    status = document.get("status") if isinstance(document, dict) else None
    if run_id is None or status not in RUN_STATUSES:
        raise _Stop(UNEXPECTED, WORDS[UNEXPECTED])
    message = _plain(document.get("error_message"))
    return {"run_id": run_id, "status": status, "target_id": _identifier(document.get("target_id")), "started_at": _plain(document.get("started_at"), 40),
            "completed_at": _plain(document.get("completed_at"), 40), "error_message": None if message is None else ("(not shown)" if looks_secret(message) else message)}


def parse_report(document: Any) -> dict[str, Any]:
    """The report at ``schema_version`` 1.1: the run, the target, one row for each tool (with its identity, ``image_digest`` included) and the totals.  The findings themselves are only counted."""
    if not isinstance(document, dict) or not isinstance(document.get("schema_version"), str) or not REPORT_SCHEMA.fullmatch(document["schema_version"]):
        raise _Stop(VERSION_UNSUPPORTED, REPORT_SCHEMA_WORDS)
    run, target, totals, tools = document.get("test_run"), document.get("target"), document.get("totals"), document.get("tools")
    if not isinstance(run, dict) or not isinstance(target, dict) or not isinstance(totals, dict) or not isinstance(tools, list):
        raise _Stop(UNEXPECTED, WORDS[UNEXPECTED])
    run_id, status = _identifier(run.get("id")), run.get("status")
    if run_id is None or status not in RUN_STATUSES:
        raise _Stop(UNEXPECTED, WORDS[UNEXPECTED])
    rows = []
    for tool in tools[:MAX_REPORT_TOOLS]:
        if not isinstance(tool, dict):
            continue
        identity = tool.get("tool_identity") if isinstance(tool.get("tool_identity"), dict) else {}
        findings = tool.get("findings")
        rows.append({"tool_type": _plain(tool.get("tool_type"), 60) or "", "tool_name": _plain(tool.get("tool_name"), 100) or "", "status": tool.get("status") if tool.get("status") in RUN_STATUSES else None,
                     "success": tool.get("success") is True, "tool_version": _plain(identity.get("tool_version"), 200), "image_ref": _plain(identity.get("image_ref"), 500),
                     "image_digest": _plain(identity.get("image_digest"), 100), "ruleset_identity": _plain(identity.get("ruleset_identity"), 500),
                     "findings": len(findings) if isinstance(findings, list) else 0})
    severities = totals.get("findings_by_severity") if isinstance(totals.get("findings_by_severity"), dict) else {}
    return {"schema_version": document["schema_version"], "run_id": run_id, "status": status, "started_at": _plain(run.get("started_at"), 40), "completed_at": _plain(run.get("completed_at"), 40),
            "target": {"id": _identifier(target.get("id")), "name": _plain(target.get("name")), "target_type": _plain(target.get("target_type"), 40)},
            "tools": rows, "tools_listed": len(tools),
            "totals": {"tools_total": _count(totals.get("tools_total")), "tools_succeeded": _count(totals.get("tools_succeeded")), "tools_failed": _count(totals.get("tools_failed")),
                       "findings_total": _count(totals.get("findings_total")), "findings_by_severity": {name: _count(severities.get(name)) for name in SEVERITIES}}}


def redact(text: str, secret: str | None = None, *, guess: bool = True) -> str:
    """Text from a service with the key taken out: the exact key value, any piece of it of 8 characters or more, anything that looks like a secret, and any long key-like token (20 or more
    characters of letters, digits and ``_ + / = -`` holding a letter and a digit) is replaced.  ``secret`` defaults to the key of the call in progress.  ``guess=False`` takes out the key and its
    pieces only (for fields such as ids and digests, which are long key-like tokens by nature)."""
    secret = secret if secret is not None else _RESOLVED_KEY.get()
    if secret and len(secret) >= MIN_SECRET_PIECE:
        text = text.replace(secret, "(not shown)")
        for start in range(len(secret) - MIN_SECRET_PIECE + 1):
            text = text.replace(secret[start:start + MIN_SECRET_PIECE], "(not shown)")
    if not guess:
        return text
    text = _KEYLIKE.sub(lambda found: "(not shown)" if re.search(r"[A-Za-z]", found.group(0)) and re.search(r"[0-9]", found.group(0)) else found.group(0), text)
    return "(not shown)" if looks_secret(text) else text


def scrub(value: Any, secret: str | None = None) -> Any:
    """``redact`` applied to every text of a parsed answer."""
    if isinstance(value, str):
        return redact(value, secret, guess=False)
    if isinstance(value, dict):
        return {name: scrub(item, secret) for name, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(item, secret) for item in value]
    return value


def _problems(document: Any) -> tuple[str, ...]:
    """The service's reason for refusing a run's configuration, as at most five short plain problems.  The service builds them from field names, never values; anything that looks like a secret is
    replaced anyway."""
    detail = document.get("detail") if isinstance(document, dict) else None
    found: list[str] = []
    if isinstance(detail, str):
        found = [part for part in (_plain(item, MAX_PROBLEM_CHARS) for item in detail.split(";")) if part]
    elif isinstance(detail, list):
        for item in detail:
            if isinstance(item, dict) and isinstance(item.get("loc"), (list, tuple)):
                where = ".".join(str(part)[:40] for part in item["loc"][:6] if isinstance(part, (str, int)) and not isinstance(part, bool))
                kind = _plain(item.get("type"), 60) or "invalid"
                found.append(f"{where}: {kind}"[:MAX_PROBLEM_CHARS])
    return tuple(redact(item) for item in found[:MAX_PROBLEMS]) or ("the service gave no reason",)


# ===================================================================================================== one call
def _failure(kind: str) -> tuple[str, str]:
    if kind == http.CERTIFICATE:
        return CERTIFICATE, WORDS[CERTIFICATE]
    if kind == http.TIMEOUT:
        return TIMEOUT, WORDS[TIMEOUT]
    if kind == http.TOO_LARGE:
        return TOO_LARGE, WORDS[TOO_LARGE]
    if kind == http.REDIRECT:
        return UNEXPECTED, WORDS[UNEXPECTED]
    return UNREACHABLE, WORDS[UNREACHABLE]


class AssessmentClient:
    """The client for one connection entry.  ``keys`` is the key store (or a function that gives it); ``cloud`` the live cloud decision; ``resolver``, ``context`` and ``clock`` are seams for tests.

    Every method returns an :class:`Answer` and never raises for a failure of the service or the network; a caller's own mistake (an id or an idempotency key that is not allowed, a configuration
    that names ``target_id`` or ``callback_url``) raises ``ValueError`` with plain words before anything is sent."""

    def __init__(self, database: Any, keys: Any, entry: Mapping[str, Any], *, cloud: CloudAccess | None = None,
                 resolver: Callable[[str, int, float], Sequence[str]] | None = None, context: Any | None = None, clock: Callable[[], float] = time.monotonic) -> None:
        self.db = database
        self._keys = keys
        self.entry = entry
        self.cloud = cloud or CloudAccess(database)
        self._resolver = resolver
        self._context = context
        self._clock = clock
        self._version: str | None = None     # (the API version this client has verified; a call after a verified one does not ask again)

    # ---- the six calls
    def list_targets(self, *, repository_id: str | None = None) -> Answer:
        """``GET /v1/targets/``: the targets the key may see (id, name, type, whether archived).  Under major 3 and later it asks for the archived ones too (``?include_archived=true``), in the same request.
        ``repository_id`` is the project the listing is for: its own cloud decision is then needed as well, whatever the connection's scope (FC-37.15r1); the connection check, which belongs to no project, gives none."""
        return self._run("GET", TARGETS_PATH, parse_targets, archived=True, repository_id=repository_id)

    def list_tools(self, *, repository_id: str | None = None) -> Answer:
        """``GET /v1/tools/``: the scanners the service offers (id, name, type, whether active).  ``repository_id`` is as for :meth:`list_targets`."""
        return self._run("GET", TOOLS_PATH, parse_tools, repository_id=repository_id)

    def submit_run(self, target_id: str, config: Mapping[str, Any], *, idempotency_key: str, repository_id: str | None = None) -> Answer:
        """``POST /v1/test-runs/`` with ``{"target_id": ..., **config}`` and an ``Idempotency-Key`` header.  The same key and body replays the same run (the service keeps it for 24 hours by default),
        so the caller stores the run id from the first answer; a different body under the same key is ``CONFLICT``.
        ``repository_id`` is the task's project: a new submission needs that project's own cloud decision too, so a deployment-wide connection does not carry a project that is local-only (FC-37.15r1).  The runner always gives it."""
        if not isinstance(target_id, str) or not RUN_ID.fullmatch(target_id):
            raise ValueError("The target id is not a plain id of at most 64 letters, digits and . _ : -. Nothing was sent.")
        if not isinstance(idempotency_key, str) or not IDEMPOTENCY_KEY.fullmatch(idempotency_key):
            raise ValueError("The idempotency key must be 1 to 255 visible ASCII characters. Nothing was sent.")
        if not isinstance(config, Mapping) or forbidden_key_path(config) is not None:
            raise ValueError("The run configuration must be an object that does not name target_id or callback_url at any depth, in any spelling: the controller sets the target and no callback is used. "
                             "Nothing was sent.")
        body = json.dumps({**config, "target_id": target_id}, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return self._run("POST", RUNS_PATH, parse_run, body=body, headers={IDEMPOTENCY_HEADER: idempotency_key}, submit=True, repository_id=repository_id)

    def run_status(self, run_id: str, *, proof: CloudProof | None = None, repository_id: str | None = None) -> Answer:
        """``GET /v1/test-runs/{id}``: the run's status.  ``proof`` is the caller's record, from its own durable store, of where this run was sent (a :class:`CloudProof`, made only by
        ``assessment_runs.submitted_to_cloud``; anything else is refused before anything is sent).  When the connection's address is not the recorded one, nothing is sent (``CONNECTION_CHANGED``).  A proof
        of a cloud service needs only the installation-wide decision (connections on, no lock, settings readable), so a project turned off afterwards does not stop the read; with no proof, or the proof of a
        local service, the project's own decision (``repository_id``, and the connection's scope) is read as well.  No request body or project data is sent: the version check and the read carry the run's id and the stored key."""
        return self._run("GET", RUNS_PATH + self._run_id(run_id), parse_run, proof=proof, repository_id=repository_id)

    def run_report(self, run_id: str, *, proof: CloudProof | None = None, repository_id: str | None = None) -> Answer:
        """``GET /v1/test-runs/{id}/report``: the unified report (schema 1.1) without raw tool output, parsed into fixed fields.  ``proof`` and ``repository_id`` are as for :meth:`run_status`."""
        return self._run("GET", RUNS_PATH + self._run_id(run_id) + "/report?include_raw_output=false", parse_report, proof=proof, repository_id=repository_id)

    def run_cancel(self, run_id: str, *, proof: CloudProof | None = None, repository_id: str | None = None) -> Answer:
        """``POST /v1/test-runs/{id}/cancel``: asks the service to stop a run (no body, no idempotency header, never repeated: a second ask of an ended run is ``ALREADY_ENDED``).  The service ends the run and its unfinished
        results in one step and answers with the run (status ``cancelled``); an answer that names another run, or any other status, is ``UNEXPECTED`` (``check`` says which), never ``OK``.  ``proof`` is as for
        :meth:`run_status`: a stop stays possible after the project's access is turned off (ECO-D-051), and is refused (``CONNECTION_CHANGED``) when the connection was changed."""
        answer = self._run("POST", RUNS_PATH + self._run_id(run_id) + "/cancel", parse_run, proof=proof, repository_id=repository_id, cancel=True)
        if not answer.ok:
            return answer
        if answer.data["run_id"] != run_id:
            return replace(answer, code=UNEXPECTED, words=WORDS[UNEXPECTED], data=None, check=RUN_ID_DIFFERS)
        if answer.data["status"] != "cancelled":
            return replace(answer, code=UNEXPECTED, words=WORDS[UNEXPECTED], data=None, check=STATUS_NOT_CANCELLED)
        return answer

    @staticmethod
    def _run_id(run_id: Any) -> str:
        if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
            raise ValueError("The run id is not a plain id of at most 64 letters, digits and . _ : -. Nothing was sent.")
        return run_id

    def _run(self, method: str, path: str, parse: Callable[[Any], Any], *, body: bytes | None = None, headers: Mapping[str, str] | None = None, submit: bool = False,
             archived: bool = False, proof: CloudProof | None = None, repository_id: str | None = None, cancel: bool = False) -> Answer:
        if proof is not None and not isinstance(proof, CloudProof):          # (a boolean, a lookalike, anything else: refused before anything is sent)
            raise ValueError("The proof of where the run was sent must be the controller's own record of it (a CloudProof), not a flag. Nothing was sent.")
        if repository_id is not None and not isinstance(repository_id, str):
            raise ValueError("The project must be given by its repository id. Nothing was sent.")
        call = _Call(self, proof=proof, repository_id=repository_id)
        token = _RESOLVED_KEY.set(None)
        try:
            return call.execute(method, path, parse, body=body, headers=headers, submit=submit, archived=archived, cancel=cancel)
        except _Stop as stop:
            return Answer(stop.code, stop.words, problems=tuple(redact(item, call.secret) for item in stop.problems), requests_sent=call.sent,
                          local=call.target.local if call.target is not None else None, api_version=call.version)
        finally:
            _RESOLVED_KEY.reset(token)


class _Call:
    """One call of one operation: its deadline, the checked target and the requests it sent."""

    def __init__(self, client: AssessmentClient, *, proof: CloudProof | None = None, repository_id: str | None = None) -> None:
        self.client = client
        self.proof = proof          # (the caller's record of where the run was sent; a read, a report read or a stop of a run only)
        self.repository_id = repository_id
        self.entry = client.entry
        self.base = str(client.entry["url"]).rstrip("/")
        self.key = client.entry.get("auth_key") or None
        self.deadline = client._clock() + TOTAL_SECONDS
        self.target: mcp_probe.Target | None = None
        self.sent = 0
        self.version: str | None = None
        self.secret: str | None = None          # (the resolved key value of this call; used only to take it out of what a service says)

    def _remaining(self) -> float:
        left = self.deadline - self.client._clock()
        if left <= 0:
            raise _Stop(TIMEOUT, WORDS[TIMEOUT])
        return left

    def _gate(self) -> Any:
        """The cloud decision for this connection, read now: every project a project-limited connection names must allow it (the strictest wins), and so must the project the call is for
        (``repository_id``), whatever the connection's scope; a deployment-wide connection with no project given needs the deployment decision only.  A call on the proof of a run that was sent to a cloud
        service (the address already checked to be the recorded one) needs the installation-wide decision only (the connections, the lock, the settings), so it survives the project being turned off."""
        if self.proof is not None and self.proof.cloud:
            return self.client.cloud.decision(None, chosen=True)
        names = list(projects_of(self.entry.get("scope")) or ())
        if self.repository_id is not None and self.repository_id not in names:
            names.append(self.repository_id)
        if not names:
            return self.client.cloud.decision(None, chosen=True)
        decision = None
        for project in names:
            decision = self.client.cloud.decision(project)
            if not decision.allowed:
                return decision
        return decision

    def _tls(self) -> Any:
        if self.client._context is None:
            try:
                self.client._context = http.tls_context(None)
            except http.HttpsFailure:
                raise _Stop(CERTIFICATE, "could not reach: the certificate store could not be loaded") from None
        return self.client._context

    def _before_request(self, keyed: bool) -> dict[str, str]:
        """Everything that must be true immediately before connecting: the time left, the cloud decision (read now), and, for a request that carries the key, the key (resolved now, for this host only)."""
        target = self.target
        assert target is not None
        self._remaining()
        if not target.local:
            decision = self._gate()
            if not decision.allowed:
                after = "Nothing was sent." if self.sent == 0 else "The call stopped there."
                raise _Stop(CLOUD_REFUSED, f"refused by the cloud policy: this address is outside this machine and the private network, so it is a cloud target. {decision.words}. {after}")
            if target.scheme != "https":
                raise _Stop(CLOUD_REFUSED, "refused by the cloud policy: this address is outside this machine and the private network, so it is a cloud target and cloud targets need https. Nothing was sent.")
        headers = {"Accept": "application/json"}
        if keyed:
            if not self.key:
                raise _Stop(KEY_UNUSABLE, "the connection names no stored key, so nothing was sent")
            if target.scheme != "https" and not target.loopback:
                raise _Stop(KEY_UNUSABLE, f"the stored key `{self.key}` was not used: this address is not encrypted and not on this machine, so the key would cross the network unprotected. "
                                          "Use an https address. Nothing was sent.")
            store = self.client._keys() if callable(self.client._keys) else self.client._keys
            try:
                resolved = store.resolve(self.key, host=target.host)
            except KeyUnavailable:
                raise _Stop(KEY_UNUSABLE, f"the stored key `{self.key}` could not be used for this address: it may be bound to another host, or it could not be read. Nothing was sent. "
                                          f"Check it with: forgecommand secrets show {self.key}") from None
            self.secret = resolved.value.reveal()
            _RESOLVED_KEY.set(self.secret)
            headers[KEY_HEADER] = self.secret
        return headers

    def _send(self, method: str, path: str, *, keyed: bool, body: bytes | None = None, headers: Mapping[str, str] | None = None, errors: bool = False) -> http.Response:
        wanted = self._before_request(keyed)
        wanted.update(headers or {})
        if body is not None:
            wanted["Content-Type"] = "application/json"
        target = self.target
        assert target is not None
        try:
            self.sent += 1
            return http.request(self.base + path, method=method, headers=wanted, body=body, allowed_host=target.host, context=self._tls() if target.scheme == "https" else mcp_probe._unused_context(),
                                total_seconds=self._remaining(), pinned=target.addresses, plain_http=target.scheme == "http", error_body_bytes=ERROR_BODY_BYTES if errors else 0,
                                abandon_error_body=(409,) if errors else ())
        except http.HttpsFailure as exc:
            raise _Stop(*_failure(exc.kind)) from None

    @staticmethod
    def _checked(response: http.Response, *, submit: bool, cancel: bool = False) -> Any:
        """The answer's JSON document, or a stop for a status that is not a success (mapped to the closed set)."""
        status = response.status
        if status in (401, 403):
            raise _Stop(AUTH_REFUSED, WORDS[AUTH_REFUSED])
        if status == 404:
            raise _Stop(NOT_FOUND, WORDS[NOT_FOUND])
        if status == 413:
            raise _Stop(TOO_LARGE, WORDS[TOO_LARGE])
        if cancel and status == 400:          # (only a stop: the service refuses to stop a run that has already ended; the body is not read)
            raise _Stop(ALREADY_ENDED, WORDS[ALREADY_ENDED])
        if submit and status == 409:          # (only the service's exact text for an archived target is told apart; the body is bounded, compared and dropped)
            document = _try_object(response.body)
            if isinstance(document, dict) and document.get("detail") == ARCHIVED_DETAIL:
                raise _Stop(TARGET_ARCHIVED, WORDS[TARGET_ARCHIVED])
            raise _Stop(CONFLICT, WORDS[CONFLICT])
        if submit and status in (400, 422):
            raise _Stop(INVALID_CONFIG, WORDS[INVALID_CONFIG], _problems(_try_object(response.body)))
        if status not in (200, 201) or response.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json" or not response.body:
            raise _Stop(UNEXPECTED, WORDS[UNEXPECTED])
        return _object(response.body)

    def _read_version(self) -> None:
        if self.client._version is not None:
            self.version = self.client._version
            return
        response = self._send("GET", VERSION_PATH, keyed=False)
        self.version = self.client._version = _parse_version(self._checked(response, submit=False))

    def execute(self, method: str, path: str, parse: Callable[[Any], Any], *, body: bytes | None, headers: Mapping[str, str] | None, submit: bool,
                archived: bool = False, cancel: bool = False) -> Answer:
        self._remaining()
        if self.proof is not None and self.proof.address != address_digest(self.base):          # (the connection no longer points where the run was sent: nothing is looked up, read or sent)
            raise _Stop(CONNECTION_CHANGED, WORDS[CONNECTION_CHANGED])
        parts = urlsplit(self.base)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise _Stop(UNEXPECTED, WORDS[UNEXPECTED])
        try:
            self.target = mcp_probe.classify(self.base, resolver=self.client._resolver, timeout=min(DNS_TIMEOUT_SECONDS, max(self._remaining(), 0.05)))
        except mcp_probe._Stop as stop:          # (the same address rules as the tool-server probe; its outcomes are mapped to this closed set, the fixed words of a refused address kept)
            code = {mcp_probe.TIMED_OUT: TIMEOUT, mcp_probe.ADDRESS_REFUSED: ADDRESS_REFUSED}.get(stop.outcome, UNREACHABLE)
            raise _Stop(code, stop.words if code == ADDRESS_REFUSED else WORDS[code]) from None
        self._read_version()
        if archived and self.version is not None and int(self.version.split(".")[0]) >= 3:
            path += INCLUDE_ARCHIVED
        response = self._send(method, path, keyed=True, body=body, headers=headers, errors=submit)
        data = scrub(parse(self._checked(response, submit=submit, cancel=cancel)), self.secret)
        return Answer(OK, WORDS[OK], data, requests_sent=self.sent, local=self.target.local, api_version=self.version)


def _try_object(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8")) if raw else None
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None

