#!/usr/bin/env python3
"""A fixture server for job contract v1 (FC-21.3, D-061).

It speaks the wire of ``docs/contracts/job-contract-v1.md`` so that a client of the job API can be built and tested without a ForgeCommand controller: the same routes, status codes, error
bodies, idempotency rules and access rule.  It plans and runs nothing.  A job reaches a status because a script says so (``--script``) or because a test asks for it (the control path,
``--enable-control``); everything else is the contract's own behaviour.

    python3 tests/fixtures/job_contract_server.py --host 127.0.0.1 --port 0 --token SECRET --template pt-0123456789abcdef --enable-control

It prints one line of JSON when it is ready (``{"ready": true, "fixture": "job-contract-v1", "base_url": "http://127.0.0.1:PORT", ...}``) and keeps all state in memory, or, with ``--state-file``, in
one JSON file that survives a restart (FC-21.4, request B4).

**This is a test double, not a controller.**  Every response carries ``X-Fixture: job-contract-v1`` so that it can never be mistaken for the real service.  It listens only on the host it is
given (default 127.0.0.1), uses no database, writes no file except the ``--state-file`` you name, and reads only ``--script``, ``--token-file``, that state file and the contract's own files
(``schemas/``).  It does not enforce rate limits (it answers 429 only when a fault says so), and it does not judge a plan, run a worker or check a repository.  Standard library only.

Options::

    --host HOST                   address to listen on (default 127.0.0.1)
    --port PORT                   port; 0 picks a free one (default 0)
    --token VALUE                 a bearer token with the scopes read and job:submit (repeatable; the first is the principal that owns the templates named by --template)
    --token-file PATH             a file with one such token per line
    --read-only-token VALUE       a bearer token with the scope read only (repeatable)
    --submit-only-token VALUE     a bearer token with the scope job:submit only (repeatable)
    --template ID[:CEILING]       a plan template that the first principal may submit under; CEILING is the highest risk (LOW, MEDIUM, HIGH or CRITICAL; default MEDIUM) (repeatable)
    --script PATH                 a JSON file: {"rules": [{"objective_prefix": "...", "statuses": ["PLANNING", "RUNNING", "SUCCEEDED"]}], "default": ["RUNNING"]}; a job takes the first rule
                                  whose prefix starts its objective, starts at the first status of the sequence, and moves one step on each read of the job (not of its result)
    --enable-control              serve the test-only control paths below (off by default)
    --state-file PATH             keep all state in this JSON file: it is loaded at start (a missing file is a fresh start; a corrupt or unreadable one is refused with a plain message, never reset) and
                                  rewritten atomically after every change, so a stopped and restarted fixture answers status, result and idempotent replays exactly as before (tokens are not stored)
    --fault SPEC                  start with a fault (needs --enable-control; repeatable): JSON such as {"kind": "http_5xx", "count": 2, "match": "job.submit"}, or KIND[:COUNT[:MATCH]]
    --schemas-dir PATH            where job-contract-v1.json, job-status-v1.schema.json and job-result-v1.schema.json are (default: schemas/ of this repository)
    --callback-secret HEX         (addendum 1, FC-28) turn the job-completion callback on for the first principal, signing every delivery with this fixed secret (64 lower-case hex characters); without it
                                  the fixture still advertises the feature, and refuses a callback_url as a controller does for a principal with no callback registration
    --callback-second-secret HEX  a second secret in force, as during a rotation: every delivery then carries two signatures, newest (the first secret) first
    --callback-host HOST          a host the first principal's callback_url may name (repeatable; default 127.0.0.1, localhost and ::1)
    --callback-plain-http         allow a plain http callback_url (a loopback receiver in a test); off by default, as in a controller (the control path can switch it)
    --callback-retry-seconds N    seconds between the four attempts of a delivery (default 1; a controller waits 10, 60 and 300)

Control paths (only with ``--enable-control``; any bearer token; test-only, not part of the contract)::

    POST /fixture/v1/jobs/{job_id}/advance    {"to": "NEEDS_HUMAN", "reason": "...", "needs": ["..."], "stopping": false}   or   {"settle": true}
    POST /fixture/v1/templates                {"template_id": "pt-...", "risk_ceiling": "MEDIUM"}
    POST /fixture/v1/templates/{id}/revoke    {}
    POST /fixture/v1/jobs/{job_id}/files      {"files": [{"path": "docs/a.md", "change": "ADDED", "type": "file", "content_base64": "..."}]}      (or "generate": {"size": N, "byte": "x"} instead of content)
    POST /fixture/v1/jobs/{job_id}/producers  {"producers": [{...one entry of the result's "producers"...}]}      (replaces the entries the fixture makes up)
    GET|POST|DELETE /fixture/v1/faults        list, add ({"kind", "count", "match"}) and clear the faults
    POST /fixture/v1/callbacks                {"plain_http": true, "secrets": ["<hex>", ...]}      (switch plain http for callbacks, and/or replace the secrets in force, newest first, or [] to take the registration away; either key is optional)

A fault is {"kind", "count", "match"}.  ``match`` is an intent type (job.submit), a route id from the index (contract, job, result, files, intents, documents) or "*" (every contract request).  Kinds:

    http_5xx          the next ``count`` matching requests get 503 ``unavailable`` (with Retry-After: 1) and nothing is done
    rate_limited_429  the next ``count`` matching requests get 429 ``rate_limited`` with Retry-After: ``retry_after`` seconds (default 2) and nothing is done
    drop_after_commit the next ``count`` matching requests are fully applied and recorded, then the connection is closed with no response
    in_flight_409     the next ``count`` matching requests are held in flight for ``hold_seconds`` (default 2) before they run; an identical resend of the same key meanwhile gets 409 ``conflict`` (rule I6)
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import hmac
import json
import os
import queue
import urllib.error
import urllib.request
import re
import secrets
import socket
import sys
import tempfile
import threading
import time
import uuid
from datetime import UTC, datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlsplit

FIXTURE = "job-contract-v1"
SCHEMA_VERSION = "1.0"
RISKS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
READ, SUBMIT = "read", "job:submit"
JOB_ID = re.compile(r"^job-[0-9a-f]{16}$")
TEMPLATE_ID = re.compile(r"^pt-[0-9a-f]{16}$")
DOCUMENT_ID = re.compile(r"^doc-[0-9a-f]{16}$")
JOB_ROUTE = re.compile(r"^/api/v1/external-jobs/(job-[0-9a-f]{16})(/result|/files)?$")
CONTRACT_PATH = "/api/v1/external-jobs/contract"
INTENTS_PATH, DOCUMENTS_PATH = "/api/v1/intents", "/api/v1/documents"
CONTROL_JOB = re.compile(r"^/fixture/v1/jobs/(job-[0-9a-f]{16})/advance$")
CONTROL_REVOKE = re.compile(r"^/fixture/v1/templates/(pt-[0-9a-f]{16})/revoke$")
CONTROL_TEMPLATES = "/fixture/v1/templates"
CONTROL_FILES = re.compile(r"^/fixture/v1/jobs/(job-[0-9a-f]{16})/files$")
CONTROL_PRODUCERS = re.compile(r"^/fixture/v1/jobs/(job-[0-9a-f]{16})/producers$")
CONTROL_FAULTS = "/fixture/v1/faults"
CONTROL_CALLBACKS = "/fixture/v1/callbacks"
CALLBACK_SECRET = re.compile(r"^[0-9a-f]{64}$")
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")
CALLBACK_ATTEMPTS, CALLBACK_NEEDS_HUMAN_MAX, CALLBACK_TIMEOUT = 4, 10, 5.0
STATE_VERSION = 1
COMMIT = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
CONTROL_CONTENT_BYTES = 3 * 1024 * 1024      # the most a control request carries for one file (larger files are generated: {"generate": {"size": N}})
GENERATED_BYTES_MAX = 1024 * 1024 * 1024      # (a generated file is never held in memory unless it is served or hashed; one over the hash limit is neither)
FILES_PER_JOB_MAX = 50
FAULT_KINDS = ("http_5xx", "rate_limited_429", "drop_after_commit", "in_flight_409")
FAULT_COUNT_MAX = 1000
CHANGES = ("ADDED", "MODIFIED", "DELETED", "RENAMED", "CHANGED")
FILE_TYPES = ("file", "symlink", "submodule")
ROUTE_IDS = ("contract", "job", "result", "files", "intents", "documents")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f\\]")
DRAIN_LIMIT = 1 << 20
TASK_WORDS = {"RUNNING": "Being worked on", "ACCEPTED": "Done: accepted", "FAILED": "Failed a controller check", "CANCELED": "Canceled", "STALLED": "Stopped making progress",
              "RECONCILE_PENDING": "Reconnecting to the machine", "CANCEL_REQUESTED": "Cancel requested"}
SECRET_LINE = re.compile(r"AKIA[0-9A-Z]{16}|(?i:(password|secret|api_key|token))\s*[=:]\s*\S{8,}")
MEDIA = {".md": "text/markdown", ".txt": "text/plain", ".csv": "text/csv", ".json": "application/json"}


class Refusal(Exception):
    """A request refused before it ran: an HTTP status, a code and a message."""

    def __init__(self, status: int, code: str, message: str, headers: dict[str, str] | None = None) -> None:
        super().__init__(message)
        self.status, self.code, self.message, self.headers = status, code, message, headers or {}


class JobRefused(Exception):
    """A request that was accepted and then refused while running: it answers 422 with outcome FAILED, and nothing was created.  ``kind`` is the answer's ``error.type``."""

    kind = "JobRefused"


class DocumentRefused(JobRefused):
    """A file that cannot be attached (someone else's, already attached, gone): a refusal of the same shape, named as the controller names it."""

    kind = "DocumentRefused"


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def safe_path(value: Any) -> bool:
    """A path inside a repository: relative, with no ``.``, ``..`` or empty part and no control character (the same rule the controller applies)."""
    if not isinstance(value, str) or not value or len(value) > 1024 or _CONTROL_CHARS.search(value) or value.startswith("/"):
        return False
    return all(part not in {"", ".", ".."} for part in value.split("/"))


def file_bytes(item: dict[str, Any]) -> bytes:
    """The bytes of a synthetic file: stored (base64) or generated (``size`` copies of one character)."""
    if "generate" in item:
        return item["generate"]["byte"].encode("ascii") * int(item["generate"]["size"])
    return base64.b64decode(item.get("content_base64") or "")


class DropConnection(Exception):
    """The request was applied and recorded; the connection is closed without a response (the fault ``drop_after_commit``)."""


def parse_time(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not 10 <= len(value) <= 40:
        raise Refusal(400, "invalid_intent", f"{label} must be an ISO 8601 timestamp with a time zone, for example 2026-10-05T12:00:00Z.")
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise Refusal(400, "invalid_intent", f"{label} must be an ISO 8601 timestamp with a time zone, for example 2026-10-05T12:00:00Z.") from None
    if moment.tzinfo is None:
        raise Refusal(400, "invalid_intent", f"{label} must be an ISO 8601 timestamp with a time zone, for example 2026-10-05T12:00:00Z.")
    return moment.astimezone(UTC)


# ====================================================================================================== a small JSON Schema checker (the keywords the contract's schemas use)
def schema_errors(value: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    """Why ``value`` does not satisfy ``schema`` (type, enum, const, pattern, length, items, required, properties, additionalProperties, minimum); empty when it does."""
    errors: list[str] = []
    if "const" in schema and value != schema["const"]:
        return [f"{path}: expected {schema['const']!r}"]
    if "enum" in schema and value not in schema["enum"]:
        return [f"{path}: {value!r} is not one of {schema['enum']}"]
    kinds = schema.get("type")
    if kinds is not None:
        names = kinds if isinstance(kinds, list) else [kinds]
        checks = {"string": lambda v: isinstance(v, str), "object": lambda v: isinstance(v, dict), "array": lambda v: isinstance(v, list), "boolean": lambda v: isinstance(v, bool),
                  "null": lambda v: v is None, "integer": lambda v: isinstance(v, int) and not isinstance(v, bool)}
        if not any(checks[name](value) for name in names):
            return [f"{path}: expected {names}, got {type(value).__name__}"]
    if isinstance(value, str):
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{path}: longer than {schema['maxLength']}")
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: shorter than {schema['minLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{path}: {value!r} does not match {schema['pattern']}")
    if isinstance(value, int) and not isinstance(value, bool) and "minimum" in schema and value < schema["minimum"]:
        errors.append(f"{path}: below {schema['minimum']}")
    if isinstance(value, list):
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{path}: more than {schema['maxItems']} items")
        for index, item in enumerate(value):
            if "items" in schema:
                errors.extend(schema_errors(item, schema["items"], f"{path}[{index}]"))
    if isinstance(value, dict):
        errors.extend(f"{path}: missing {name}" for name in schema.get("required", []) if name not in value)
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            errors.extend(f"{path}: unexpected {name}" for name in value if name not in properties)
        for name, item in value.items():
            if name in properties:
                errors.extend(schema_errors(item, properties[name], f"{path}.{name}"))
    return errors


# ====================================================================================================== the state
class Fixture:
    """Everything the server knows, in memory, behind one lock."""

    def __init__(self, *, tokens: list[tuple[str, frozenset[str]]], templates: dict[str, str], script: dict[str, Any] | None, control: bool, schemas: Path,
                 state_file: Path | None = None, faults: list[dict[str, Any]] | None = None, callback_secrets: list[str] | None = None, callback_hosts: list[str] | None = None,
                 callback_plain_http: bool = False, callback_retry_seconds: float = 1.0) -> None:
        self.lock = threading.RLock()
        self.callback_secrets = list(callback_secrets or [])      # newest first; empty means no callback registration for the first principal
        self.callback_hosts = [item.lower() for item in (callback_hosts or LOOPBACK_HOSTS)]
        self.callback_plain_http = bool(callback_plain_http)
        self.callback_retry = float(callback_retry_seconds)
        self._outbox: queue.Queue[tuple[str, str]] = queue.Queue()
        self._sender: threading.Thread | None = None
        self.state_file = state_file
        self._saved = ""
        self.faults: list[dict[str, Any]] = []
        self.in_flight: dict[tuple[str, str], float] = {}      # (principal, idempotency key) -> when the held original finishes (monotonic seconds)
        self.index = json.loads((schemas / "job-contract-v1.json").read_text(encoding="utf-8"))
        self.status_schema = json.loads((schemas / "job-status-v1.schema.json").read_text(encoding="utf-8"))
        self.result_schema = json.loads((schemas / "job-result-v1.schema.json").read_text(encoding="utf-8"))
        self.versions = list(self.index["supported_contract_versions"])
        self.features = list(self.index.get("features", []))
        self.current = str(self.index["contract_version"])
        self.final = {item["status"] for item in self.index["statuses"] if item["final"]}
        self.statuses = [item["status"] for item in self.index["statuses"]]
        self.transitions: dict[str, list[str]] = self.index["transitions"]
        self.limits: dict[str, Any] = self.index["limits"]
        self.control = control
        self.principals: dict[str, tuple[str, frozenset[str]]] = {}      # token -> (principal id, scopes)
        for number, (token, scopes) in enumerate(tokens, 1):
            self.principals[token] = (f"principal-{number}", scopes)
        self.owner = tokens[0][0] if tokens else ""
        self.templates: dict[str, dict[str, Any]] = {}
        for template_id, ceiling in templates.items():
            self.templates[template_id] = {"ceiling": ceiling, "principal": self.principals[self.owner][0], "revoked": False}
        self.jobs: dict[str, dict[str, Any]] = {}
        self.intents: dict[tuple[str, str], dict[str, Any]] = {}
        self.documents: dict[str, dict[str, Any]] = {}
        self.script = script or {"rules": [], "default": []}
        self.load_state()
        for fault in faults or []:
            self.add_fault(fault)
        for job in self.jobs.values():      # (deliveries that were waiting when a state file was written go out again: delivery is at least once)
            for entry in (job.get("callback") or {}).get("events", []):
                if entry["state"] == "pending":
                    self.enqueue_delivery(job["job_id"], entry["delivery_id"])

    # ---- persistence (--state-file)
    def snapshot(self) -> dict[str, Any]:
        return {"fixture": FIXTURE, "state_version": STATE_VERSION, "jobs": self.jobs, "templates": self.templates, "documents": self.documents,
                "intents": [{"principal": principal, "key": key, **record} for (principal, key), record in self.intents.items()]}

    def load_state(self) -> None:
        """Load the state file if there is one.  A missing file is a fresh start; a file that cannot be read or is not this fixture's state stops the start with a plain message, and is never reset."""
        if self.state_file is None:
            return
        try:
            text = self.state_file.read_text(encoding="utf-8")
        except FileNotFoundError:
            return
        except (OSError, UnicodeDecodeError) as exc:
            raise SystemExit(f"--state-file: {self.state_file} cannot be read ({exc.__class__.__name__}), so the fixture did not start and the file was left as it is. Fix the file's permissions or choose another path.") from None
        try:
            state = json.loads(text)
            if (not isinstance(state, dict) or state.get("fixture") != FIXTURE or state.get("state_version") != STATE_VERSION or not isinstance(state.get("jobs"), dict)
                    or not isinstance(state.get("templates"), dict) or not isinstance(state.get("documents"), dict) or not isinstance(state.get("intents"), list)):
                raise ValueError("not a state file of this fixture")
            for job_id, job in state["jobs"].items():
                if not JOB_ID.fullmatch(job_id) or not isinstance(job, dict) or job.get("job_id") != job_id or "status" not in job:
                    raise ValueError("a job record is damaged")
            intents = {(item["principal"], item["key"]): {"digest": item["digest"], "status": item["status"], "body": item["body"]} for item in state["intents"]}
        except (ValueError, KeyError, TypeError) as exc:
            raise SystemExit(f"--state-file: {self.state_file} is damaged or is not a state file of this fixture ({str(exc)[:120]}), so the fixture did not start and the file was left as it is. "
                             "Restore it from a copy, or delete it yourself to start empty.") from None
        self.jobs, self.intents, self.documents = state["jobs"], intents, state["documents"]
        self.templates.update(state["templates"])
        self._saved = text

    def persist(self) -> None:
        """Write the state if it changed: to a new file in the same directory, flushed to disk, then renamed over the old one (the file is always whole)."""
        if self.state_file is None:
            return
        text = json.dumps(self.snapshot(), sort_keys=True, separators=(",", ":"))
        if text == self._saved:
            return
        handle, name = tempfile.mkstemp(prefix=self.state_file.name + ".", suffix=".tmp", dir=str(self.state_file.parent))
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                stream.write(text)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, self.state_file)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(name)
            raise
        self._saved = text

    # ---- faults
    def add_fault(self, spec: Any) -> dict[str, Any]:
        allowed = {"kind", "count", "match", "retry_after", "hold_seconds"}
        if not isinstance(spec, dict) or not set(spec) <= allowed or spec.get("kind") not in FAULT_KINDS:
            raise Refusal(400, "invalid_request", "Send a fault as {\"kind\": " + "|".join(FAULT_KINDS) + ", \"count\": 1, \"match\": \"job.submit\"} (optional retry_after, hold_seconds).")
        count, match = spec.get("count", 1), spec.get("match", "*")
        retry_after, hold = spec.get("retry_after", 2), spec.get("hold_seconds", 2)
        valid_match = isinstance(match, str) and (match in {"*", *ROUTE_IDS} or match in self.index["intents"])
        if (not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= FAULT_COUNT_MAX or not valid_match or not isinstance(retry_after, int) or isinstance(retry_after, bool)
                or not 1 <= retry_after <= 3600 or not isinstance(hold, (int, float)) or isinstance(hold, bool) or not 0 < hold <= 30):
            raise Refusal(400, "invalid_request", f"A fault needs a count of 1 to {FAULT_COUNT_MAX}, a match that is an intent type, a route id ({', '.join(ROUTE_IDS)}) or *, a retry_after of 1 to 3600 and a hold_seconds up to 30.")
        fault = {"id": "fault-" + secrets.token_hex(4), "kind": spec["kind"], "count": count, "match": match, "retry_after": retry_after, "hold_seconds": hold}
        self.faults.append(fault)
        return fault

    def take_fault(self, route: str, intent_type: str | None, kinds: tuple[str, ...] = FAULT_KINDS) -> dict[str, Any] | None:
        """The first active fault of one of ``kinds`` that matches this request, used once (it is removed when its count runs out)."""
        for fault in self.faults:
            if fault["kind"] in kinds and fault["match"] in {"*", route, intent_type}:
                fault["count"] -= 1
                taken = dict(fault)
                if fault["count"] <= 0:
                    self.faults.remove(fault)
                return taken
        return None

    def fault_refusal(self, fault: dict[str, Any]) -> Refusal:
        if fault["kind"] == "rate_limited_429":
            return Refusal(429, "rate_limited", f"Too many requests, so this one was not handled. Wait {fault['retry_after']} seconds and send it again.", {"Retry-After": str(fault["retry_after"])})
        return Refusal(503, "unavailable", "The controller is temporarily unavailable, so nothing was done. Wait a moment and send the same request again.", {"Retry-After": "1"})
    # ---- who
    def principal(self, header: str | None) -> tuple[str, frozenset[str]]:
        prefix = "Bearer "
        token = header[len(prefix):].strip() if header and header.startswith(prefix) else ""
        found = self.principals.get(token) if token else None
        if found is None:
            raise Refusal(401, "unauthenticated", "A valid access token is required (Authorization: Bearer <token>). The token may be wrong, expired, or revoked.", {"WWW-Authenticate": "Bearer"})
        return found

    def require(self, scopes: frozenset[str], scope: str) -> None:
        if scope not in scopes:
            raise Refusal(403, "forbidden", f"Your credentials do not include the '{scope}' scope that this needs. Ask an administrator for a token with that scope.")

    def refuse_version(self, value: Any, code: str = "unsupported_contract_version") -> None:
        if isinstance(value, str) and value in self.versions:
            return
        shown = value if isinstance(value, str) else json.dumps(value, default=str)
        raise Refusal(400, code, f"The job contract version {shown[:40]!r} is not supported, so nothing was done. This controller supports: {', '.join(self.versions)}. "
                                                           "Send contract_version as one of those (as text), or leave it out to get the default, then try again.")

    # ---- parameters, from the contract's own index
    def check_params(self, spec: dict[str, Any], params: dict[str, Any]) -> None:
        unknown = sorted(set(params) - set(spec))
        if unknown:
            raise Refusal(400, "invalid_intent", "These parameters are not accepted: " + ", ".join(unknown[:5]) + ". Send only: " + ", ".join(sorted(spec)) + ".")
        for name, rule in spec.items():
            if name not in params:
                if rule.get("required"):
                    raise Refusal(400, "invalid_intent", f"params.{name} is required.")
                continue
            value = params[name]
            kind = rule["type"]
            if kind == "string":
                if not isinstance(value, str):
                    raise Refusal(400, "invalid_intent", f"params.{name} must be text.")
                if len(value.strip() if name in {"objective", "reason"} else value) < rule.get("min_length", 0 if not rule.get("required") else 1):
                    raise Refusal(400, "invalid_intent", f"params.{name} must not be empty.")
                if len(value) > rule.get("max_length", 10 ** 9):
                    raise Refusal(400, "invalid_intent", f"params.{name} must be at most {rule['max_length']:,} characters.")
                if "pattern" in rule and not re.fullmatch(rule["pattern"], value):
                    raise Refusal(400, "invalid_intent", f"params.{name} is not in the form {rule['pattern']}.")
                if "enum" in rule and value not in rule["enum"]:
                    raise Refusal(400, "invalid_intent", f"params.{name} must be one of: {', '.join(rule['enum'])}.")
            elif kind == "array":
                if (not isinstance(value, list) or len(value) > rule["max_items"] or any(not isinstance(item, str) or not re.fullmatch(rule["item_pattern"], item) for item in value)
                        or (rule.get("unique") and len(set(value)) != len(value))):
                    raise Refusal(400, "invalid_intent", f"params.{name} must be a list of at most {rule['max_items']} different ids in the form {rule['item_pattern']}.")
        if "callback_url" in params:
            self.check_callback_shape(params["callback_url"])
        if "objective" in params and SECRET_LINE.search(params["objective"]):
            raise Refusal(400, "invalid_intent", "params.objective looks like it holds a secret (a key, token or password), so the job was not accepted and the value is not repeated here. Describe the work without it.")

    # ---- the job-completion callback (addendum 1)
    @staticmethod
    def check_callback_shape(url: str) -> Any:
        """The shape of a callback_url (a fault in the request, so 400): absolute, https or http, a host, no credentials, no fragment, a valid port, and no message repeats the address."""
        bad = Refusal(400, "invalid_intent", "params.callback_url must be an absolute https address of at most 2,048 bytes with no spaces, no fragment (#) and no credentials. The address is not repeated here.")
        if len(url.encode("utf-8")) > 2048 or any(ord(char) <= 32 or ord(char) == 127 or char == "\\" for char in url) or "#" in url:
            raise bad
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            raise bad from None
        if parts.scheme not in ("https", "http") or not parts.hostname or not parts.netloc or parts.username is not None or parts.password is not None or "@" in parts.netloc or port == 0:
            raise bad
        return parts

    def callback_for(self, principal_id: str, url: str) -> dict[str, Any]:
        """The callback record of a job, or a refusal: the first principal is the one with a registration (when a secret is configured), the host must be on the list, and http needs the option."""
        parts = self.check_callback_shape(url)
        owner = self.principals[self.owner][0] if self.owner in self.principals else None
        if principal_id != owner or not self.callback_secrets:
            raise JobRefused("Callbacks are not enabled for this automation principal, so the job was not accepted and nothing was started. An administrator enables them at the controller's own command line; "
                             "until then, leave callback_url out and read the job by polling.")
        if str(parts.hostname).lower() not in self.callback_hosts:
            raise JobRefused("The host of callback_url is not on the list of hosts an administrator allowed for this automation principal, so the job was not accepted and nothing was started. "
                             "Use an allowed host or leave callback_url out.")
        if parts.scheme == "http" and not self.callback_plain_http:
            raise JobRefused("callback_url uses plain http, which is off for this controller or for this automation principal, so the job was not accepted and nothing was started. Use an https address, "
                             "or ask an administrator to allow plain http, or leave callback_url out.")
        return {"url": url, "transport": parts.scheme, "events": [], "last_status": None, "needs": 0, "finished": False}

    def callback_view(self, job: dict[str, Any]) -> dict[str, Any] | None:
        record = job.get("callback")
        if not record:
            return None
        return {"transport": record["transport"], "events": [{key: entry[key] for key in ("event", "delivery_id", "state", "attempts", "last_error", "delivered_at")} for entry in record["events"]]}

    def observe_callback(self, job: dict[str, Any]) -> None:
        """Queue job.finished once when the job is final (and no task is still stopping) and job.needs_human each time it enters NEEDS_HUMAN (at most ten); nothing for any other status."""
        record = job.get("callback")
        if not record or record["finished"]:
            return
        status = job["status"]
        if status in self.final and not job["stopping"]:
            self.queue_event(job, "job.finished", True)
            record["finished"] = True
        elif status == "NEEDS_HUMAN" and record["last_status"] != "NEEDS_HUMAN" and record["needs"] < CALLBACK_NEEDS_HUMAN_MAX:
            record["needs"] += 1
            self.queue_event(job, "job.needs_human", False)
        record["last_status"] = status

    def queue_event(self, job: dict[str, Any], event: str, final: bool) -> None:
        body = json.dumps({"event": event, "job_id": job["job_id"], "status": job["status"], "final": final, "result_url": f"/api/v1/external-jobs/{job['job_id']}", "schema_version": SCHEMA_VERSION},
                          separators=(",", ":"))
        entry = {"event": event, "delivery_id": str(uuid.uuid4()), "state": "pending", "attempts": 0, "last_error": None, "delivered_at": None, "body": body}
        job["callback"]["events"].append(entry)
        self.enqueue_delivery(job["job_id"], entry["delivery_id"])

    def enqueue_delivery(self, job_id: str, delivery_id: str) -> None:
        if self._sender is None:
            self._sender = threading.Thread(target=self._send_loop, name="fixture-callbacks", daemon=True)
            self._sender.start()
        self._outbox.put((job_id, delivery_id))

    def _send_loop(self) -> None:
        while True:
            job_id, delivery_id = self._outbox.get()
            try:
                self._deliver(job_id, delivery_id)
            except Exception:      # noqa: BLE001 - a fixture delivery never stops the fixture
                pass

    def _entry(self, job_id: str, delivery_id: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
        job = self.jobs.get(job_id)
        for entry in (job.get("callback") or {}).get("events", []) if job else []:
            if entry["delivery_id"] == delivery_id:
                return job, entry
        return None

    def _deliver(self, job_id: str, delivery_id: str) -> None:
        """Up to four attempts, the same delivery id and body each time; any 2xx is success; a redirect is not followed and counts as a failure."""
        while True:
            with self.lock:
                found = self._entry(job_id, delivery_id)
                if found is None or found[1]["state"] != "pending":
                    return
                job, entry = found
                if job["callback"]["transport"] == "http" and not self.callback_plain_http:
                    entry.update(state="refused", last_error="http_not_allowed")
                    self.persist()
                    return
                entry["attempts"] += 1
                attempt, url, body, secrets_now = entry["attempts"], job["callback"]["url"], entry["body"].encode(), list(self.callback_secrets)
                self.persist()
            error = self._post(url, body, entry["event"], delivery_id, secrets_now)
            with self.lock:
                if error is None:
                    entry.update(state="delivered", last_error=None, delivered_at=now())
                else:
                    entry["last_error"] = error
                    if attempt >= CALLBACK_ATTEMPTS:
                        entry["state"] = "failed"
                self.persist()
                if error is None or attempt >= CALLBACK_ATTEMPTS:
                    return
            time.sleep(self.callback_retry)

    @staticmethod
    def _post(url: str, body: bytes, event: str, delivery_id: str, secrets_now: list[str]) -> str | None:
        stamp = str(int(time.time()))
        signature = ",".join("sha256=" + hmac.new(secret.encode("ascii"), stamp.encode("ascii") + b"." + body, hashlib.sha256).hexdigest() for secret in secrets_now)
        request = urllib.request.Request(url, data=body, method="POST", headers={"Content-Type": "application/json", "X-ForgeCommand-Event": event, "X-ForgeCommand-Delivery": delivery_id,
                                                                                  "X-ForgeCommand-Timestamp": stamp, "X-ForgeCommand-Signature": signature})

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args: Any, **kwargs: Any) -> None:      # noqa: D401 - never follow
                return None
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        try:
            with opener.open(request, timeout=CALLBACK_TIMEOUT) as response:
                return None if 200 <= response.status < 300 else "http_status"
        except urllib.error.HTTPError as exc:
            return "redirect" if 300 <= exc.code < 400 else "http_status"
        except (TimeoutError, socket.timeout):
            return "timeout"
        except (urllib.error.URLError, OSError):
            return "unreachable"

    def set_callbacks(self, body: Any) -> dict[str, Any]:
        """The control path: switch plain http for callbacks and/or replace the secrets in force (newest first)."""
        if not isinstance(body, dict) or not set(body) <= {"plain_http", "secrets"} or not body:
            raise Refusal(400, "invalid_request", "Send {\"plain_http\": true|false} and/or {\"secrets\": [\"<64 hex>\", ...]}.")
        if "plain_http" in body:
            if not isinstance(body["plain_http"], bool):
                raise Refusal(400, "invalid_request", "plain_http is true or false.")
            self.callback_plain_http = body["plain_http"]
        if "secrets" in body:
            if not isinstance(body["secrets"], list) or len(body["secrets"]) > 3 or any(not isinstance(item, str) or not CALLBACK_SECRET.fullmatch(item) for item in body["secrets"]):
                raise Refusal(400, "invalid_request", "secrets is a list of up to three secrets of 64 lower-case hex characters, newest first (an empty list takes the callback registration away).")
            self.callback_secrets = list(body["secrets"])
        return {"plain_http": self.callback_plain_http, "secrets_in_force": len(self.callback_secrets)}

    # ---- documents
    def has_template(self, principal_id: str) -> bool:
        return any(item["principal"] == principal_id and not item["revoked"] for item in self.templates.values())

    def upload(self, principal_id: str, scopes: frozenset[str], name: str, data: bytes) -> dict[str, Any]:
        if SUBMIT not in scopes or not self.has_template(principal_id):
            raise Refusal(403, "forbidden", "Only a person who can ask for work, or an automation principal with the job:submit scope and a plan template in force, may attach documents. "
                                            "Your credentials do not allow it. Ask an administrator for access that can submit work, or a person with approve on the project to confirm a template for you.")
        if not data:
            raise Refusal(400, "invalid_intent", "The file is empty, so there is nothing to attach. Choose a file that has content.")
        if len(data) > self.limits["document_bytes_max"]:
            raise Refusal(413, "too_large", f"The file is {len(data)} bytes, more than a document may be, so it was not accepted. Split it into smaller files, or attach only the part that matters.")
        suffix = Path(name).suffix.lower()
        if suffix not in MEDIA:
            raise Refusal(400, "invalid_intent", "This file is not one of the kinds that are accepted. Attach text and Markdown files, source code and data files written as UTF-8 text.")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise Refusal(400, "invalid_intent", "This file looks like a program or another binary file, so it was not accepted. Attach text files.") from None
        findings = [{"line": number, "rule": "secret-like value"} for number, line in enumerate(text.splitlines(), 1) if SECRET_LINE.search(line)]
        lines = ", ".join(str(item["line"]) for item in findings)
        scan = ({"findings": findings, "needs_confirmation": True, "status": "findings", "summary": f"{len(findings)} possible secrets found (lines {lines}): secret-like value."} if findings
                else {"findings": [], "needs_confirmation": False, "status": "clean", "summary": "No secrets were found by the controller's checks."})
        document_id = "doc-" + secrets.token_hex(8)
        digest = hashlib.sha256(data).hexdigest()
        self.documents[document_id] = {"owner": principal_id, "attached": False, "findings": bool(findings), "name": name, "digest": digest}
        self.persist()
        return {"digest": digest, "document_id": document_id, "media_type": MEDIA[suffix], "name": name, "scan": scan, "size": len(data)}

    # ---- intents
    def intent(self, principal_id: str, scopes: frozenset[str], envelope: Any) -> tuple[int, dict[str, Any]]:
        if not isinstance(envelope, dict):
            raise Refusal(400, "invalid_intent", "An intent must be a JSON object.")
        spec_envelope = self.index["envelope"]
        required = {name for name, rule in spec_envelope.items() if rule.get("required")}
        missing, extra = sorted(required - set(envelope)), sorted(set(envelope) - set(spec_envelope))
        if missing or extra:
            raise Refusal(400, "invalid_intent", "An intent " + ("is missing: " + ", ".join(missing) + ". " if missing else "") + ("It has unsupported field(s): " + ", ".join(extra) + "." if extra else ""))
        if envelope["schema_version"] != spec_envelope["schema_version"]["const"]:
            raise Refusal(400, "invalid_intent", "schema_version must be '1.0'.")
        if not isinstance(envelope["intent_type"], str):
            raise Refusal(400, "invalid_intent", "intent_type must be text.")
        if not isinstance(envelope["target"], str) or not 1 <= len(envelope["target"]) <= 256 or any(ord(ch) < 32 for ch in envelope["target"]):
            raise Refusal(400, "invalid_intent", "target must be 1 to 256 characters of text.")
        if not isinstance(envelope["params"], dict):
            raise Refusal(400, "invalid_intent", "params must be an object.")
        if not isinstance(envelope["idempotency_key"], str) or not re.fullmatch(spec_envelope["idempotency_key"]["pattern"], envelope["idempotency_key"]):
            raise Refusal(400, "invalid_intent", "idempotency_key must be 1 to 128 characters: letters, digits, and . _ : -")
        pre = envelope.get("precondition_digest")
        if pre is not None and (not isinstance(pre, str) or not re.fullmatch(spec_envelope["precondition_digest"]["pattern"], pre)):
            raise Refusal(400, "invalid_intent", "precondition_digest must be a 64-character SHA-256 hex digest.")
        issued, expires = parse_time(envelope["issued_at"], "issued_at"), parse_time(envelope["expires_at"], "expires_at")
        if expires <= issued or (expires - issued).total_seconds() > spec_envelope["expires_at"]["max_lifetime_seconds"]:
            raise Refusal(400, "invalid_intent", "expires_at must be after issued_at and at most 10 minutes later.")
        if (issued - datetime.now(UTC)).total_seconds() > spec_envelope["issued_at"]["max_future_seconds"]:
            raise Refusal(400, "invalid_intent", "issued_at is in the future; check this machine's clock.")
        kind = envelope["intent_type"]
        spec = self.index["intents"].get(kind)
        if spec is None:
            raise Refusal(400, "invalid_intent", f"Unknown intent type {kind[:64]!r}. Supported: {', '.join(sorted(self.index['intents']))}.")
        self.require(scopes, spec["scope"])
        params = envelope["params"]
        if "contract_version" in params:      # (on an intent the refusal is the ordinary invalid-request one; only a read has its own code)
            self.refuse_version(params["contract_version"], "invalid_intent")
        target_rule = spec["target"]
        if ("const" in target_rule and envelope["target"] != target_rule["const"]) or ("pattern" in target_rule and not re.fullmatch(target_rule["pattern"], envelope["target"])):
            raise Refusal(400, "invalid_intent", f"The target of {kind} is " + (f"'{target_rule['const']}': it starts a new job." if "const" in target_rule else "a job id such as job-0123456789abcdef."))
        self.check_params(spec["params"], params)
        digest = hashlib.sha256(canonical({"intent_type": kind, "target": envelope["target"], "params": params, "precondition_digest": pre}).encode()).hexdigest()
        held_until = self.in_flight.get((principal_id, envelope["idempotency_key"]))
        if held_until is not None and held_until > time.monotonic():
            raise Refusal(409, "conflict", "This idempotency key is being handled by an earlier request that has not finished. Wait a few seconds and send the same request again to get its stored result.")
        stored = self.intents.get((principal_id, envelope["idempotency_key"]))
        if stored is not None:
            if stored["digest"] != digest:
                raise Refusal(409, "conflict", "This idempotency key was already used by a different request. Use a new key for a new request, or resend the original request unchanged to get its stored result.")
            return stored["status"], {**stored["body"], "idempotent_replay": True}
        if datetime.now(UTC) >= expires:
            raise Refusal(410, "expired", "This request expired before the controller handled it, so nothing was done. Create a fresh request (an intent is valid for at most 10 minutes).")
        intent_id = "intent-" + secrets.token_hex(16)
        base = {"idempotent_replay": False, "intent_id": intent_id, "intent_type": kind, "schema_version": SCHEMA_VERSION, "target": envelope["target"]}
        try:
            result = self.submit(principal_id, params) if kind == "job.submit" else self.cancel(principal_id, envelope["target"], params)
            status, body = 200, {**base, "outcome": "SUCCEEDED", "result": result}
        except JobRefused as refused:
            status, body = 422, {**base, "outcome": "FAILED", "error": {"message": str(refused), "type": refused.kind}}
        self.intents[(principal_id, envelope["idempotency_key"])] = {"digest": digest, "status": status, "body": body}
        self.persist()
        return status, body

    def submit(self, principal_id: str, params: dict[str, Any]) -> dict[str, Any]:
        template_id, risk = params["template_id"], params["risk"]
        template = self.templates.get(template_id)
        if template is None:
            raise JobRefused("There is no plan template with that id. Nothing was started.")
        if template["principal"] != principal_id:
            raise JobRefused(f"Template {template_id} is not for this automation principal. Nothing was started. Ask a person with approve on the project to confirm a template for it.")
        if template["revoked"]:
            raise JobRefused(f"Template {template_id} was revoked, so nothing can be submitted under it. Nothing was started. Ask a person with approve on the project to confirm a new template.")
        if RISKS.index(risk) > RISKS.index(template["ceiling"]):
            raise JobRefused(f"This job asks for {risk} risk, but template {template_id} allows at most {template['ceiling']}. Nothing was started. "
                             "Ask a person with approve on the project to confirm a template with a higher ceiling, or lower the job's risk.")
        callback = self.callback_for(principal_id, params["callback_url"]) if "callback_url" in params else None
        document_ids = list(params.get("document_ids") or [])
        for document_id in document_ids:
            document = self.documents.get(document_id)
            if document is None or document["owner"] != principal_id or document["attached"]:
                raise DocumentRefused(f"The file {document_id} is not available to attach: it is someone else's, already attached, removed, or older than 24 hours. Nothing was started. Upload it again and submit again.")
            if document["findings"]:
                raise JobRefused(f"The file {document['name']!r} may contain secrets, and a job cannot send a file with findings because no person is there to approve it. Nothing was started. "
                                 "Remove the secrets from the file, upload it again, and submit the job again.")
        for document_id in document_ids:
            self.documents[document_id]["attached"] = True
        objective = params["objective"].strip()
        sequence = self.sequence_for(objective)
        stamp = now()
        job = {"job_id": "job-" + secrets.token_hex(8), "request_id": "rq-" + secrets.token_hex(8), "plan_id": None, "principal": principal_id, "template_id": template_id, "risk": risk,
               "correlation_id": params.get("correlation_id"), "document_ids": document_ids, "status": "QUEUED", "reason": None, "needs": [], "confirmed": False, "stopping": False,
               "cancel_requested": False, "decisions": [], "created_at": stamp, "updated_at": stamp, "sequence": sequence, "cursor": 0, "commit": secrets.token_hex(20),
               "started_at": None, "completed_at": None, "files": [], "producers": None, "callback": callback}
        self.jobs[job["job_id"]] = job
        self.move(job, sequence[0] if sequence else "RUNNING")
        return {"job_id": job["job_id"], "message": "The job was accepted. ForgeCommand is planning it; follow it with the job's status. The plan is confirmed without a person only if it stays inside the plan template; otherwise it waits for one.",
                "request_id": job["request_id"], "status": job["status"]}

    def cancel(self, principal_id: str, job_id: str, params: dict[str, Any]) -> dict[str, Any]:
        job = self.jobs.get(job_id)
        if job is None or job["principal"] != principal_id:
            raise JobRefused(f"Job {job_id} is not known to you. Check the job id.")
        if job["cancel_requested"]:
            return {"job_id": job_id, "already_cancelled": True, "message": "This job was already canceled, so nothing changed. Its status and what was kept are in the job's result."}
        if job["status"] == "CANCELLED":
            return {"job_id": job_id, "already_cancelled": True, "message": "This job's request was already canceled, so nothing changed."}
        job["cancel_requested"] = True
        job["decisions"].append({"kind": "CANCEL_REQUESTED", "by": principal_id, "at": now(), "words": "The job's automation principal canceled the job."})
        if not job["confirmed"] and job["status"] not in self.final:
            self.move(job, "CANCELLED")
            return {"job_id": job_id, "already_cancelled": False, "stage": "before_confirm", "cancelled_tasks": [], "not_cancelled_tasks": [],
                    "message": "Canceled before anything was started. Nothing was created or changed."}
        stopped = [self.task_id(job)] if job["status"] not in self.final else []      # (a job that is already final keeps its status: nothing is left to stop)
        if stopped:
            self.move(job, "CANCELLED")
        return {"job_id": job_id, "already_cancelled": False, "stage": "after_confirm", "cancelled_tasks": stopped, "not_cancelled_tasks": [],
                "message": f"Cancel requested for {len(stopped)} task(s); work already done is kept and listed in the job's result."}

    # ---- the job's status, from the status the fixture was told to show
    def sequence_for(self, objective: str) -> list[str]:
        for rule in self.script.get("rules", []):
            if objective.startswith(str(rule.get("objective_prefix", ""))):
                return list(rule["statuses"])
        return list(self.script.get("default") or [])

    @staticmethod
    def task_id(job: dict[str, Any]) -> str:
        return f"task-{job['job_id'][4:]}-step-0"

    def move(self, job: dict[str, Any], to: str, *, reason: str | None = None, needs: list[str] | None = None, stopping: bool = False) -> None:
        job["status"], job["updated_at"], job["stopping"] = to, now(), bool(stopping) and to == "CANCELLED"
        job["completed_at"] = job["updated_at"] if to in self.final and not job["stopping"] else None
        if to != "QUEUED" and job["plan_id"] is None:
            job["plan_id"] = "wp-" + secrets.token_hex(8)
        if to in {"RUNNING", "BLOCKED", "SUCCEEDED"} and not job["confirmed"]:
            job["confirmed"] = True
            job["decisions"].append({"kind": "CONFIRMED_BY_TEMPLATE", "by": "controller", "at": now(),
                                     "words": f"The plan stayed inside plan template {job['template_id']} (version 1), so it was confirmed without a person."})
        if job["confirmed"] and job["started_at"] is None:
            job["started_at"] = job["updated_at"]      # (the first attempt starts once the plan is confirmed and the job runs)
        words = {"QUEUED": "The job is waiting to be planned.", "PLANNING": "The controller is preparing a plan for the job.", "RUNNING": None,
                 "NEEDS_HUMAN": "The plan did not pass the plan template, so it waits for a person with approve on the project to confirm or discard it." if not job["confirmed"]
                 else "A task needs a person's approval before the job can go on.",
                 "BLOCKED": "Stopped making progress", "SUCCEEDED": "All 1 task(s) were accepted by the controller.", "FAILED": "1 of 1 task(s) failed the controller's checks.",
                 "CANCELLED": ("1 of 1 task(s) were canceled; the work of the others is kept." if job["confirmed"] else "The job was canceled before anything was started."),
                 "UNKNOWN": "A task is in a state that is not settled (RECONCILE_PENDING), so the job is not reported as anything else. The controller keeps trying to reconcile it; check again shortly."}
        job["reason"] = reason if reason is not None else words[to]
        if to == "NEEDS_HUMAN":
            job["needs"] = (list(needs) if needs else ["The task step-0 would change 'src/**', which is outside what the plan template allows. Nothing was started. Ask for work inside those paths, "
                                                       "or ask a person with approve on the project to confirm a template that allows it."]) if not job["confirmed"] else list(needs or [])
            if not job["confirmed"] and not any(item["kind"] == "HELD_FOR_PERSON" for item in job["decisions"]):
                job["decisions"].append({"kind": "HELD_FOR_PERSON", "by": "controller", "at": now(), "words": " ".join(job["needs"])[:600]})
        else:
            job["needs"] = []
        self.observe_callback(job)

    def tasks(self, job: dict[str, Any]) -> list[dict[str, str]]:
        state = {"RUNNING": "RUNNING", "BLOCKED": "STALLED", "SUCCEEDED": "ACCEPTED", "FAILED": "FAILED", "UNKNOWN": "RECONCILE_PENDING",
                 "CANCELLED": "CANCEL_REQUESTED" if job["stopping"] else "CANCELED"}.get(job["status"])
        if job["status"] == "NEEDS_HUMAN" and job["confirmed"]:
            return [{"task_id": self.task_id(job), "state": "HUMAN_APPROVAL_REQUIRED", "words": "Waiting for a person's approval"}]
        if state is None or (job["status"] in {"CANCELLED", "UNKNOWN", "FAILED"} and not job["confirmed"]):
            return []
        return [{"task_id": self.task_id(job), "state": state, "words": TASK_WORDS[state]}]

    def view(self, job: dict[str, Any]) -> dict[str, Any]:
        body = {"schema_version": SCHEMA_VERSION, "contract_version": self.current, "job": {
            "job_id": job["job_id"], "correlation_id": job["correlation_id"], "template_id": job["template_id"], "template_version": 1, "target": {"kind": "repository", "id": "example-project"},
            "risk": job["risk"], "status": job["status"], "reason": job["reason"], "needs": job["needs"], "request_id": job["request_id"], "plan_id": job["plan_id"], "tasks": self.tasks(job),
            "created_at": job["created_at"], "updated_at": job["updated_at"], "document_ids": job["document_ids"], "started_at": job["started_at"], "completed_at": job["completed_at"],
            "callback": self.callback_view(job)}}
        self.assert_valid(body, self.status_schema)
        return body

    def result(self, job: dict[str, Any]) -> dict[str, Any]:
        status, tasks = job["status"], self.tasks(job)
        did_work = job["confirmed"] and status in {"SUCCEEDED", "CANCELLED"}
        files = [{"path": "docs/guide.md", "change": "CHANGED"}] if did_work else []
        task_id = self.task_id(job)
        if job["files"]:
            files = [{"path": item["path"], "change": item["change"]} for item in job["files"]]
        checks: list[dict[str, str]] = []
        if did_work:
            checks.append({"name": "python3 -m unittest discover -s tests", "outcome": "PASSED"})
        elif status == "FAILED" and job["confirmed"]:
            checks.append({"name": "python3 -m unittest discover -s tests", "outcome": "FAILED"})
        elif tasks:
            checks.append({"name": f"The controller's checks for task {tasks[0]['task_id']}", "outcome": "UNKNOWN" if status == "UNKNOWN" else "NOT_RUN"})
        artifacts = [{"kind": "commit", "ref": job["commit"], "sha256": None}] if did_work or job["files"] else []
        for document_id in job["document_ids"]:
            artifacts.append({"kind": "document", "ref": document_id, "sha256": self.documents[document_id]["digest"]})
        for item in job["files"]:
            if item["change"] != "DELETED":      # (a deleted file has no bytes and so no artifact)
                artifacts.append(self.file_artifact(job, item, task_id))
        cancelled = job["cancel_requested"] or status == "CANCELLED"
        preserved = {"tasks": [item["task_id"] for item in tasks], "attempts": [f"attempt-{job['job_id'][4:]}"] if did_work else [], "commits": [job["commit"]] if did_work else []} if cancelled else None
        risks = [f"Task {item['task_id']}: {item['words']}" for item in tasks if item["state"] in {"STALLED", "FAILED"}]
        summary = ((job["reason"] or {"SUCCEEDED": "The job finished.", "RUNNING": "The job is being worked on."}.get(status, "")) + (" " + " ".join(job["needs"]) if job["needs"] else "")
                   + f" {len(files)} file(s) changed; the controller's checks: {sum(1 for item in checks if item['outcome'] == 'PASSED')} of {len(checks)} passed.")[:2000]
        body = {"schema_version": SCHEMA_VERSION, "contract_version": self.current, "job_id": job["job_id"], "correlation_id": job["correlation_id"], "status": status,
                "final": status in self.final and not job["stopping"], "summary": summary, "files_changed": files, "files_truncated": False, "checks": checks,
                "decisions": sorted(job["decisions"], key=lambda item: item["at"]), "risks": risks, "artifacts": artifacts, "preserved": preserved,
                "started_at": job["started_at"], "completed_at": job["completed_at"], "producers": self.producers(job)}
        self.assert_valid(body, self.result_schema)
        return body

    def file_artifact(self, job: dict[str, Any], item: dict[str, Any], task_id: str) -> dict[str, Any]:
        """The ``file`` artifact of a synthetic file: size and digest of its bytes; a link or a submodule has a type and no digest and no fetch link; a deleted file has no artifact (it is skipped by the caller)."""
        artifact = {"kind": "file", "ref": item["path"], "sha256": item["sha256"], "commit": job["commit"], "task_id": task_id, "size": item["size"], "type": item["type"]}
        if item["type"] == "file" and item["sha256"] is not None:
            artifact["fetch"] = f"/api/v1/external-jobs/{job['job_id']}/files?commit={job['commit']}&path={quote(item['path'], safe='/')}"
        return artifact

    def producers(self, job: dict[str, Any]) -> list[dict[str, Any]]:
        """Who produced the work.  A test may set the entries (control path); otherwise a started job has the entries a controller would record: a planner and one attempt, with example identities."""
        if job["producers"] is not None:
            return job["producers"]
        if job["started_at"] is None:
            return []
        done = job["completed_at"]
        entry = {"task_id": None, "attempt_id": None, "attempt_number": None, "role": "planning", "worker_id": None, "runtime_kind": None, "model_identity": "example-model-1", "provider": None,
                 "runtime_version": None, "machine_id": None, "started_at": None, "completed_at": None, "outcome": "READY"}
        attempt = {**entry, "task_id": self.task_id(job), "attempt_id": f"attempt-{job['job_id'][4:]}", "attempt_number": 1, "role": "implementation", "worker_id": f"worker-{job['job_id'][4:]}",
                   "runtime_kind": "example-runtime", "runtime_version": "1.0.0", "machine_id": "example-machine", "started_at": job["started_at"], "completed_at": done,
                   "outcome": {"SUCCEEDED": "VERIFIED", "FAILED": "FAILED", "CANCELLED": "CANCELED"}.get(job["status"], "RUNNING")}
        return [entry, attempt]

    @staticmethod
    def assert_valid(body: dict[str, Any], schema: dict[str, Any]) -> None:
        problems = schema_errors(body, schema)
        if problems:      # (a bug in the fixture, never a client's doing: say so loudly)
            raise RuntimeError("the fixture built an answer that breaks its own schema: " + "; ".join(problems[:3]))

    def job_of(self, principal_id: str, job_id: str) -> dict[str, Any]:
        job = self.jobs.get(job_id)
        if job is None or job["principal"] != principal_id:
            raise Refusal(404, "not_found", "That job is not known to you. Check the job id.")
        return job

    def read_job(self, principal_id: str, job_id: str, *, result: bool) -> dict[str, Any]:
        job = self.job_of(principal_id, job_id)
        body = self.result(job) if result else self.view(job)
        if not result and job["sequence"] and job["cursor"] + 1 < len(job["sequence"]):      # (a scripted job moves on one step after each read of the job)
            job["cursor"] += 1
            self.move(job, job["sequence"][job["cursor"]])
            self.persist()
        return body

    def read_file(self, principal_id: str, job_id: str, commit: Any, path: Any) -> tuple[bytes, str]:
        """The bytes of a file the job lists, and their digest.  Only a (commit, path) pair among this job's own ``file`` artifacts is served; anything else is the same 404 a job that is not yours gets for
        the job itself; a file over the fetch limit is 413."""
        job = self.job_of(principal_id, job_id)
        unlisted = Refusal(404, "not_found", "That file is not one of this job's produced files. Use the fetch link of a file artifact in the job's result.")
        if not isinstance(commit, str) or not COMMIT.fullmatch(commit) or not safe_path(path) or commit != job["commit"]:
            raise unlisted
        item = next((entry for entry in job["files"] if entry["path"] == path and entry["change"] != "DELETED" and entry["type"] == "file"), None)
        if item is None:
            raise unlisted
        limit = self.limits["result"]["file_fetch_bytes_max"]
        if item["size"] > limit:      # (listed, with a digest unless it is over the hash limit too, and refused either way)
            known = "Its size and SHA-256 are in the job's result; read it from the repository instead." if item["sha256"] else "Its size is in the job's result (it is too large for the controller to hash); read it from the repository instead."
            raise Refusal(413, "too_large", f"This file is {item['size']:,} bytes, more than the {limit:,} bytes the fetch route serves, so it was not sent. {known}")
        if item["sha256"] is None:
            raise unlisted
        return file_bytes(item), item["sha256"]

    # ---- the test-only control paths
    def advance(self, job_id: str, body: Any) -> dict[str, Any]:
        job = self.jobs.get(job_id)
        if job is None:
            raise Refusal(404, "not_found", "That job is not known to this fixture.")
        if not isinstance(body, dict) or not set(body) <= {"to", "reason", "needs", "stopping", "settle"}:
            raise Refusal(400, "invalid_request", "Send {\"to\": STATUS} with optional reason, needs and stopping, or {\"settle\": true}.")
        if body.get("settle") is True:
            job["stopping"] = False
            job["updated_at"] = now()
            job["completed_at"] = job["updated_at"] if job["status"] in self.final else None
            self.observe_callback(job)
            self.persist()
            return {"job_id": job_id, "status": job["status"], "settled": True}
        to = body.get("to")
        if to not in self.statuses:
            raise Refusal(400, "invalid_request", f"'to' must be one of: {', '.join(self.statuses)}.")
        if to not in self.transitions[job["status"]]:
            raise Refusal(409, "conflict", f"A job cannot go from {job['status']} to {to} (the contract allows: {', '.join(self.transitions[job['status']]) or 'nothing, the status is final'}).")
        if body.get("needs") is not None and (not isinstance(body["needs"], list) or any(not isinstance(item, str) for item in body["needs"])):
            raise Refusal(400, "invalid_request", "'needs' must be a list of text.")
        self.move(job, to, reason=body.get("reason"), needs=body.get("needs"), stopping=bool(body.get("stopping")))
        self.persist()
        return {"job_id": job_id, "status": job["status"]}

    def attach_files(self, job_id: str, body: Any) -> dict[str, Any]:
        """Give a job synthetic files (the control path): each has a path, a change kind, a type and its bytes (base64, or generated).  The fixture computes the size and the SHA-256 of what it will serve."""
        job = self.jobs.get(job_id)
        if job is None:
            raise Refusal(404, "not_found", "That job is not known to this fixture.")
        if not isinstance(body, dict) or set(body) != {"files"} or not isinstance(body["files"], list) or len(body["files"]) > FILES_PER_JOB_MAX:
            raise Refusal(400, "invalid_request", f"Send {{\"files\": [...]}} with at most {FILES_PER_JOB_MAX} files.")
        files = []
        for raw in body["files"]:
            if not isinstance(raw, dict) or not set(raw) <= {"path", "change", "type", "content_base64", "generate"} or not safe_path(raw.get("path")):
                raise Refusal(400, "invalid_request", "Each file needs a path (relative, no '..'), a change, and optionally a type and content_base64 or generate.")
            change, kind = raw.get("change", "ADDED"), raw.get("type", "file")
            if change not in CHANGES or kind not in FILE_TYPES:
                raise Refusal(400, "invalid_request", f"change is one of {', '.join(CHANGES)}; type is one of {', '.join(FILE_TYPES)}.")
            item: dict[str, Any] = {"path": raw["path"], "change": change, "type": kind, "size": None, "sha256": None}
            if "generate" in raw:
                gen = raw["generate"]
                if (not isinstance(gen, dict) or not set(gen) <= {"size", "byte"} or not isinstance(gen.get("size"), int) or isinstance(gen.get("size"), bool) or not 0 <= gen["size"] <= GENERATED_BYTES_MAX
                        or not isinstance(gen.get("byte", "x"), str) or len(gen.get("byte", "x")) != 1 or not gen.get("byte", "x").isascii()):
                    raise Refusal(400, "invalid_request", f"generate is {{\"size\": 0..{GENERATED_BYTES_MAX}, \"byte\": \"x\"}}.")
                item["generate"] = {"size": gen["size"], "byte": gen.get("byte", "x")}
            elif "content_base64" in raw:
                try:
                    data = base64.b64decode(raw["content_base64"], validate=True)
                except (ValueError, TypeError):
                    raise Refusal(400, "invalid_request", "content_base64 is not valid base64.") from None
                if len(data) > CONTROL_CONTENT_BYTES:
                    raise Refusal(413, "too_large", f"Send at most {CONTROL_CONTENT_BYTES} bytes as content_base64; use generate for a larger file.")
                item["content_base64"] = raw["content_base64"]
            if change != "DELETED" and kind != "submodule":
                if "generate" in item and item["generate"]["size"] > self.limits["result"]["file_hash_bytes_max"]:
                    item["size"] = item["generate"]["size"]      # (over the hash limit: listed with its size, no digest, no link; never materialized)
                else:
                    data = file_bytes(item)
                    item["size"] = len(data)
                    if kind == "file":
                        item["sha256"] = hashlib.sha256(data).hexdigest()
            files.append(item)
        job["files"] = files
        self.persist()
        return {"job_id": job_id, "files": [{"path": item["path"], "change": item["change"], "type": item["type"], "size": item["size"], "sha256": item["sha256"]} for item in files], "commit": job["commit"]}

    def set_producers(self, job_id: str, body: Any) -> dict[str, Any]:
        job = self.jobs.get(job_id)
        if job is None:
            raise Refusal(404, "not_found", "That job is not known to this fixture.")
        if not isinstance(body, dict) or set(body) != {"producers"} or not isinstance(body["producers"], list):
            raise Refusal(400, "invalid_request", "Send {\"producers\": [...]} with the entries of the result's producers.")
        problems = schema_errors({"producers": body["producers"]}, {"type": "object", "properties": {"producers": self.result_schema["properties"]["producers"]}})
        if problems:
            raise Refusal(400, "invalid_request", "A producers entry does not match the result schema: " + problems[0][:200])
        job["producers"] = body["producers"]
        self.persist()
        return {"job_id": job_id, "producers": len(job["producers"])}

    def register(self, body: Any) -> dict[str, Any]:
        if (not isinstance(body, dict) or not isinstance(body.get("template_id"), str) or not TEMPLATE_ID.fullmatch(body["template_id"])
                or body.get("risk_ceiling", "MEDIUM") not in RISKS or not set(body) <= {"template_id", "risk_ceiling"}):
            raise Refusal(400, "invalid_request", "Send {\"template_id\": \"pt-...\", \"risk_ceiling\": \"LOW|MEDIUM|HIGH|CRITICAL\"}.")
        self.templates[body["template_id"]] = {"ceiling": body.get("risk_ceiling", "MEDIUM"), "principal": self.principals[self.owner][0], "revoked": False}
        self.persist()
        return {"template_id": body["template_id"], "risk_ceiling": self.templates[body["template_id"]]["ceiling"]}

    def revoke(self, template_id: str) -> dict[str, Any]:
        if template_id not in self.templates:
            raise Refusal(404, "not_found", "That template is not known to this fixture.")
        self.templates[template_id]["revoked"] = True
        self.persist()
        return {"template_id": template_id, "revoked": True}


# ====================================================================================================== HTTP
def make_handler(fixture: Fixture) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "job-contract-fixture"
        sys_version = ""

        def log_message(self, *_args: Any) -> None:      # (quiet: the ready line is the only output)
            return

        def end_headers(self) -> None:
            self.send_header("X-Fixture", FIXTURE)
            self.send_header("Cache-Control", "no-store")
            super().end_headers()

        def _json(self, body: dict[str, Any], status: int = 200, headers: dict[str, str] | None = None) -> None:
            data = json.dumps(body, sort_keys=True).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def _bytes(self, data: bytes, digest: str) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-SHA256", digest)
            self.end_headers()
            self.wfile.write(data)

        def _fault(self, route: str, intent_type: str | None = None) -> dict[str, Any] | None:
            """Apply the fault of a request that did nothing yet (a 503 or a 429 is raised); return a fault that acts later (a drop after commit, a request held in flight)."""
            fault = fixture.take_fault(route, intent_type)
            if fault is not None and fault["kind"] in {"http_5xx", "rate_limited_429"}:
                raise fixture.fault_refusal(fault)
            return fault

        def _refuse(self, refusal: Refusal) -> None:
            self._json({"schema_version": SCHEMA_VERSION, "error": refusal.code, "message": refusal.message}, refusal.status, refusal.headers)

        def _body(self, length: int) -> bytes:
            self._consumed = True
            return self.rfile.read(length)

        def _drain(self) -> None:
            """Read and drop a body that nobody has read, so that the connection stays clean (a very large one closes the connection instead)."""
            if getattr(self, "_consumed", False):
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if 0 < length <= DRAIN_LIMIT:
                self.rfile.read(length)
            elif length > DRAIN_LIMIT:
                self.close_connection = True

        def _guard(self, work: Any) -> None:
            self._consumed = False
            try:
                with fixture.lock:
                    try:
                        work()
                    finally:
                        fixture.persist()      # (a no-op unless something changed; every change is also written before its answer is sent)
            except DropConnection:
                self.close_connection = True
                with contextlib.suppress(OSError):
                    self.connection.shutdown(socket.SHUT_RDWR)      # (the request was applied and recorded; the client gets no answer at all)
            except Refusal as refusal:
                self._drain()
                self._refuse(refusal)
            except Exception as exc:  # noqa: BLE001 - a bug in the fixture is reported, never hidden
                self.close_connection = True
                self._json({"schema_version": SCHEMA_VERSION, "error": "internal_error", "message": f"The fixture failed: {str(exc)[:300]}"}, 500)

        def _auth(self) -> tuple[str, frozenset[str]]:
            return fixture.principal(self.headers.get("Authorization"))

        # ---- GET
        def do_GET(self) -> None:  # noqa: N802
            self._guard(self._get)

        def _get(self) -> None:
            parts = urlsplit(self.path)
            path = parts.path
            if self.headers.get("Content-Length") not in (None, "0") or self.headers.get("Transfer-Encoding"):
                raise Refusal(400, "invalid_request", "GET requests cannot include a body.")
            is_job = JOB_ROUTE.fullmatch(path) is not None
            if path == CONTROL_FAULTS:
                self._control_faults("GET")
                return
            if not (is_job or path == CONTRACT_PATH):
                if path.startswith("/api/v1/"):
                    self._auth()      # (as on the controller, an unknown path under /api/v1/ is answered to a signed-in caller only)
                raise Refusal(404, "not_found", "The requested resource is unavailable.")
            principal, scopes = self._auth()
            fixture.require(scopes, READ)
            try:
                query = parse_qs(parts.query, keep_blank_values=True, strict_parsing=True) if parts.query else {}
            except ValueError:
                raise Refusal(400, "invalid_request", "The read-only dashboard request could not be completed.") from None
            match = JOB_ROUTE.fullmatch(path)
            route = "contract" if path == CONTRACT_PATH else {None: "job", "/result": "result", "/files": "files"}[match.group(2)]      # type: ignore[union-attr]
            allowed = {"contract_version", "commit", "path"} if route == "files" else {"contract_version"}
            if set(query) - allowed or any(len(values) != 1 for values in query.values()):
                raise Refusal(400, "invalid_request", "The read-only dashboard request could not be completed.")
            if "contract_version" in query:
                fixture.refuse_version(query["contract_version"][0])
            fault = self._fault(route)
            if path == CONTRACT_PATH:
                def send():
                    return self._json({"schema_version": SCHEMA_VERSION, "supported_contract_versions": fixture.versions, "current": fixture.current, "features": fixture.features})
            elif route == "files":
                fixture.job_of(principal, match.group(1))      # type: ignore[union-attr]   (the same 404 as any read of a job that is not yours, before anything else is said)
                if "commit" not in query or "path" not in query:
                    raise Refusal(400, "invalid_request", "Name the file with ?commit=<commit>&path=<path>, as the fetch link of a file artifact in the job's result does.")
                data, digest = fixture.read_file(principal, match.group(1), query["commit"][0], query["path"][0])      # type: ignore[union-attr]
                def send():
                    return self._bytes(data, digest)
            else:
                body = fixture.read_job(principal, match.group(1), result=route == "result")      # type: ignore[union-attr]
                def send():
                    return self._json(body)
            if fault is not None and fault["kind"] == "drop_after_commit":
                fixture.persist()
                raise DropConnection()      # (the read was handled, and nothing is sent back)
            send()

        # ---- POST
        def do_POST(self) -> None:  # noqa: N802
            self._guard(self._post)

        def _length(self) -> int:
            if self.headers.get("Transfer-Encoding") or self.headers.get("Upgrade"):
                self.close_connection = True
                raise Refusal(400, "invalid_intent", "Chunked or upgraded requests are not supported; send Content-Length and the body.")
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                raise Refusal(400, "invalid_intent", "Content-Length is required.") from None
            if length < 0:
                raise Refusal(400, "invalid_intent", "Content-Length is required.")
            return length

        def _post(self) -> None:
            path = urlsplit(self.path).path
            if path.startswith("/fixture/"):
                self._control(path)
                return
            if path == INTENTS_PATH:
                principal, scopes = self._auth()
                if SUBMIT not in scopes:      # (a credential that can never submit is refused before its body is read)
                    self.close_connection = True
                    raise Refusal(403, "forbidden", "Your credentials do not include the 'job:submit' scope that this needs. Ask an administrator for a token with that scope.")
                if not (self.headers.get("Content-Type") or "").lower().startswith("application/json"):
                    raise Refusal(400, "invalid_intent", "Send the intent as application/json.")
                length = self._length()
                limit = fixture.limits["intent_body_bytes"]
                if length > limit:
                    raise Refusal(413, "too_large", f"The request is {length} bytes, more than the {limit} bytes this entry accepts, so nothing was done. Shorten the text and try again.")
                if length < 2:
                    raise Refusal(400, "invalid_intent", "The request body must be a JSON intent.")
                raw = self._body(length)
                try:
                    envelope = json.loads(raw)
                except (ValueError, UnicodeDecodeError):
                    raise Refusal(400, "invalid_intent", "The request body is not valid JSON.") from None
                intent_type = envelope.get("intent_type") if isinstance(envelope, dict) and isinstance(envelope.get("intent_type"), str) else None
                fault = self._fault("intents", intent_type)
                key = (principal, envelope.get("idempotency_key")) if isinstance(envelope, dict) else None
                if fault is not None and fault["kind"] == "in_flight_409" and key is not None and isinstance(key[1], str):
                    fixture.in_flight[key] = time.monotonic() + float(fault["hold_seconds"])      # type: ignore[index]
                    fixture.lock.release()      # (the request is held in flight: other requests, such as an identical resend, are answered meanwhile)
                    try:
                        time.sleep(float(fault["hold_seconds"]))
                    finally:
                        fixture.lock.acquire()
                        fixture.in_flight.pop(key, None)      # type: ignore[arg-type]
                    fault = None
                status, body = fixture.intent(principal, scopes, envelope)
                if fault is not None and fault["kind"] == "drop_after_commit":
                    raise DropConnection()      # (the intent was applied and recorded; the client gets no answer)
                self._json(body, status)
                return
            if path == DOCUMENTS_PATH:
                principal, scopes = self._auth()
                length = self._length()
                if SUBMIT not in scopes:
                    raise Refusal(403, "forbidden", "Only an automation principal with the job:submit scope and a plan template in force may attach documents. Your credentials do not allow it.")
                if length > fixture.limits["document_bytes_max"]:
                    self.close_connection = True
                    raise Refusal(413, "too_large", "The file is larger than a document may be, so it was not accepted. Split it into smaller files, or attach only the part that matters.")
                data = self._body(length)
                fault = self._fault("documents")
                name = unquote(self.headers.get("X-ForgeCommand-Document-Name") or "")
                if not name or len(name) > fixture.limits["document_name_max"]:
                    raise Refusal(400, "invalid_intent", "Name the file in the header X-ForgeCommand-Document-Name (UTF-8, percent-encoded, at most 200 characters).")
                answer = fixture.upload(principal, scopes, name, data)
                if fault is not None and fault["kind"] == "drop_after_commit":
                    raise DropConnection()
                self._json(answer)
                return
            if path.startswith("/api/v1/"):
                self._auth()
            raise Refusal(404, "not_found", "The requested resource is unavailable.")

        def _control(self, path: str) -> None:
            if not fixture.control:
                raise Refusal(404, "not_found", "The requested resource is unavailable.")
            self._auth()
            length = self._length()
            if length > (CONTROL_CONTENT_BYTES * 4 // 3 + 8192 if CONTROL_FILES.fullmatch(path) else 8192):
                raise Refusal(413, "too_large", "The control request is too large.")
            raw = self._body(length) if length else b"{}"
            try:
                body = json.loads(raw or b"{}")
            except (ValueError, UnicodeDecodeError):
                raise Refusal(400, "invalid_request", "The control request is not valid JSON.") from None
            if (match := CONTROL_JOB.fullmatch(path)) is not None:
                self._json(fixture.advance(match.group(1), body))
            elif path == CONTROL_TEMPLATES:
                self._json(fixture.register(body))
            elif (match := CONTROL_FILES.fullmatch(path)) is not None:
                self._json(fixture.attach_files(match.group(1), body))
            elif (match := CONTROL_PRODUCERS.fullmatch(path)) is not None:
                self._json(fixture.set_producers(match.group(1), body))
            elif path == CONTROL_FAULTS:
                self._control_faults("POST", body)
            elif path == CONTROL_CALLBACKS:
                self._json(fixture.set_callbacks(body))
            elif (match := CONTROL_REVOKE.fullmatch(path)) is not None:
                self._json(fixture.revoke(match.group(1)))
            else:
                raise Refusal(404, "not_found", "The requested resource is unavailable.")

        def _control_faults(self, method: str, body: Any = None) -> None:
            """GET lists the active faults, POST adds one, DELETE clears them all.  Control paths are served only with --enable-control."""
            if not fixture.control:
                raise Refusal(404, "not_found", "The requested resource is unavailable.")
            self._auth()
            if method == "POST":
                added = fixture.add_fault(body)
                self._json({"fault": added, "faults": fixture.faults})
                return
            if method == "DELETE":
                cleared = len(fixture.faults)
                fixture.faults.clear()
                fixture.in_flight.clear()
                self._json({"cleared": cleared, "faults": []})
                return
            self._json({"faults": fixture.faults, "in_flight": sum(1 for until in fixture.in_flight.values() if until > time.monotonic())})

        def do_DELETE(self) -> None:  # noqa: N802
            if urlsplit(self.path).path == CONTROL_FAULTS:
                self._guard(lambda: self._control_faults("DELETE"))
                return
            self._other()

        def _other(self) -> None:
            self._drain()
            self._json({"schema_version": SCHEMA_VERSION, "error": "method_not_allowed", "message": "This method is not allowed here."}, HTTPStatus.METHOD_NOT_ALLOWED, {"Allow": "GET, POST"})

        do_PUT = do_PATCH = _other  # noqa: N815

    return Handler


def load_script(path: Path | None, statuses: dict[str, list[str]]) -> dict[str, Any] | None:
    """The script file, checked: every sequence names known statuses and only moves the way the contract allows."""
    if path is None:
        return None
    script = json.loads(path.read_text(encoding="utf-8"))
    sequences = [list(script.get("default") or [])] + [list(rule["statuses"]) for rule in script.get("rules", [])]
    for sequence in sequences:
        for before, after in zip(sequence, sequence[1:]):
            if before != after and after not in statuses.get(before, []):
                raise SystemExit(f"--script: {before} to {after} is not a move the contract allows")
        if any(item not in statuses for item in sequence):
            raise SystemExit("--script: a sequence names a status the contract does not have")
    return script


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fixture server for job contract v1 (a test double, not a controller).")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--token", action="append", default=[])
    parser.add_argument("--token-file", action="append", default=[])
    parser.add_argument("--read-only-token", action="append", default=[])
    parser.add_argument("--submit-only-token", action="append", default=[])
    parser.add_argument("--template", action="append", default=[])
    parser.add_argument("--script", type=Path)
    parser.add_argument("--enable-control", action="store_true")
    parser.add_argument("--state-file", type=Path)
    parser.add_argument("--fault", action="append", default=[])
    parser.add_argument("--schemas-dir", type=Path, default=Path(__file__).resolve().parents[2] / "schemas")
    parser.add_argument("--callback-secret")
    parser.add_argument("--callback-second-secret")
    parser.add_argument("--callback-host", action="append", default=[])
    parser.add_argument("--callback-plain-http", action="store_true")
    parser.add_argument("--callback-retry-seconds", type=float, default=1.0)
    args = parser.parse_args(argv)
    callback_secrets = [value for value in (args.callback_secret, args.callback_second_secret) if value]
    if args.callback_second_secret and not args.callback_secret:
        parser.error("--callback-second-secret needs --callback-secret (the first is the newest)")
    if any(not CALLBACK_SECRET.fullmatch(value) for value in callback_secrets) or len(set(callback_secrets)) != len(callback_secrets):
        parser.error("--callback-secret and --callback-second-secret must be different and 64 lower-case hex characters each")
    if not 0 < args.callback_retry_seconds <= 60:
        parser.error("--callback-retry-seconds is more than 0 and at most 60")
    full = list(args.token)
    for name in args.token_file:
        full.extend(line.strip() for line in Path(name).read_text(encoding="utf-8").splitlines() if line.strip())
    if not full:
        parser.error("a token is required: give --token VALUE or --token-file PATH (there is no default token)")
    tokens = [(value, frozenset({READ, SUBMIT})) for value in full] + [(value, frozenset({READ})) for value in args.read_only_token] + [(value, frozenset({SUBMIT})) for value in args.submit_only_token]
    if len({token for token, _scopes in tokens}) != len(tokens) or any(len(token) < 8 for token, _scopes in tokens):
        parser.error("every token must be different and at least 8 characters")
    templates: dict[str, str] = {}
    for item in args.template:
        template_id, _sep, ceiling = item.partition(":")
        if not TEMPLATE_ID.fullmatch(template_id) or (ceiling or "MEDIUM") not in RISKS:
            parser.error(f"--template {item!r} must look like pt-0123456789abcdef or pt-0123456789abcdef:HIGH")
        templates[template_id] = ceiling or "MEDIUM"
    index = json.loads((args.schemas_dir / "job-contract-v1.json").read_text(encoding="utf-8"))
    script = load_script(args.script, index["transitions"])
    faults: list[dict[str, Any]] = []
    for item in args.fault:
        try:
            spec = json.loads(item) if item.lstrip().startswith("{") else dict(zip(("kind", "count", "match"), item.split(":", 2)))
            if "count" in spec and isinstance(spec["count"], str):
                spec["count"] = int(spec["count"])
        except ValueError:
            parser.error(f"--fault {item[:60]!r} must be JSON such as {{\"kind\": \"http_5xx\", \"count\": 2}} or KIND[:COUNT[:MATCH]]")
        faults.append(spec)
    if faults and not args.enable_control:
        parser.error("--fault needs --enable-control: faults and the control paths are served only when control is enabled")
    try:
        fixture = Fixture(tokens=tokens, templates=templates, script=script, control=args.enable_control, schemas=args.schemas_dir, state_file=args.state_file, faults=faults, callback_secrets=callback_secrets, callback_hosts=args.callback_host or None,
                          callback_plain_http=args.callback_plain_http, callback_retry_seconds=args.callback_retry_seconds)
    except Refusal as refusal:
        parser.error(f"--fault: {refusal.message}")
    server = ThreadingHTTPServer((args.host, args.port), make_handler(fixture))
    server.daemon_threads = True
    host, port = server.server_address[:2]
    print(json.dumps({"ready": True, "fixture": FIXTURE, "base_url": f"http://{host}:{port}", "host": host, "port": port, "control": args.enable_control,
                      **({"state_file": str(args.state_file)} if args.state_file else {})}), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
