from __future__ import annotations

import contextlib
import functools
import ipaddress
import hashlib
import html
import json
import logging
import os
import re
import select
import signal
import socket
import socketserver
import sqlite3
import ssl
import stat
import struct
import subprocess
import threading
import time
import weakref
from datetime import UTC, datetime, timedelta
from . import operator_commands as oc
from importlib.resources import files
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping
from urllib.parse import parse_qs, unquote, urlsplit

from .admin_policies import SENSITIVE_INTENTS
from .api_origins import OriginHolder
from .policy_admin import SENSITIVE_GET_WORDS
from .config import Settings
from .controller import Controller
from .runtime.omp import transport_adapter_id
from .desktop_notifications import DesktopNotificationPump
from .controller_lock import ControllerLock, acquire_controller_lock
from .machines import LOCAL_MACHINE_ID
from .model_watch import watch_models
from .errors import ConductorError, ConfigurationError
from .web_authority import WebAuthorityError
from .intents import (
    BusyNote, IntentAuthenticationError, IntentBusy, IntentError, IntentForbidden, IntentHostRefused, IntentInvalid, IntentNotFound, IntentRateLimited, IntentRequestInvalid, IntentService, IntentSessionEnded, IntentTimeout, IntentTooLarge, LAYOUT_BODY_BYTES, LAYOUT_INTENTS, MAX_ENVELOPE_BYTES, SELF_SERVICE_INTENTS,
    HUB_ROUTES, LARGE_BODY_INTENTS, MAX_LARGE_BODY_BYTES, MAX_NETWORK_BODY_BYTES, OperatorTokens, POSITION_BOUND_INTENTS, Principal, clean_position, clear_api_listener_record, clear_loopback_record, peer_principal, write_api_listener_record, write_loopback_record,
)
from . import docs_sync, maintenance_state, pages, routes, task_detail, task_refusals, visibility
from . import step_up as step_up_module
from .attempt_binding import ATTEMPT_BOUND_INTENTS, ATTEMPT_ID
from .external_jobs import (CONTRACT_PARAMETER, FILE_PARAMETERS, FILES_SUFFIX, JOB_ROUTE, UNSUPPORTED_CONTRACT_VERSION, FileNotListed, FileTooLarge, contract_document,
                            contract_version_refusal)
from .operator_state import with_sign_in_warnings
from .queries import QueryService


LOG = logging.getLogger("forgecommand")
# A client that closed its end mid-response.  Over the own TLS listener a closed peer surfaces as ssl.SSLEOFError (or a clean close_notify as SSLZeroReturnError), and on some
# platforms a plain socket gives ConnectionAbortedError.  Only these: a handshake or certificate failure is another ssl.SSLError and keeps its own handling (finish_request).
PEER_GONE_ERRORS: tuple[type[OSError], ...] = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, ssl.SSLEOFError, ssl.SSLZeroReturnError)
# FR-09: every listener has its own request slots, connection cap and receive deadline, so a slow client of one
# listener (for example a token holder on the network) can never take the operator's control channel away.
REQUEST_SLOTS_PER_LISTENER = 16
MAX_CONNECTIONS_PER_LISTENER = 64
HANDLER_TIMEOUT_SECONDS = 15
RECEIVE_DEADLINE_SECONDS = 10.0
# M6-AUTH: one client's share.  A client address (other than this machine and a declared proxy, which carry many people) holds at most this many of the connections at once,
# a connection must send its request line and headers within the idle deadline, and on a signed-in listener one credential (or one client with none) holds at most this many request slots.
MAX_CONNECTIONS_PER_CLIENT = 8
HEADER_IDLE_SECONDS = 5.0
REQUEST_SLOTS_PER_PRINCIPAL = 4
REQUEST_SLOTS_PER_CLIENT = 8
REQUEST_SLOTS_WITHOUT_CREDENTIAL = 8
FAIR_SLOT_WAIT_SECONDS = 5.0
MAX_TLS_HANDSHAKES_PER_CLIENT = 4
UNSPECIFIED_BIND_ENVIRONMENT = "FORGECOMMAND_ALLOW_UNSPECIFIED_BIND"
_HOST_HEADER = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\]):([0-9]{1,5})$")
# M6-AUTH: a Host header (or an --api-allow-host entry) may leave the port out; it then means the scheme's default port (443 behind TLS, otherwise 80), as a browser sends it.
_HOST_NAME = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])$")
_PRINTABLE_HOST = re.compile(r"[^A-Za-z0-9.:\[\]-]")
DESKTOP_POLL_INTERVAL_SECONDS = 2.0
WORKER_LISTENER_CREDENTIAL_SECONDS = 6 * 3600
SSH_SESSION_SYNC_SECONDS = 5          # Stage 18c: how often the controller looks for SSH machines that need (or no longer need) a session
CLUSTER_WATCH_SYNC_SECONDS = 10       # Stage 18b: how often the controller looks for clusters that need (or no longer need) a watch thread
WORK_PLAN_SWEEP_SECONDS = 60.0
PLAN_RECOVERY_SECONDS = 5.0
UNATTENDED_RENEWAL_SECONDS = 60.0      # QF-6e2: how often the maintenance cycle asks whether an unattended renewal is due
CALLBACK_TICK_SECONDS = 1.0       # FC-28: how often the serving loop hands due job-callback deliveries to their threads (detection inside it is throttled to 5 s)
ADMIN_SESSION_SWEEP_SECONDS = 30.0
_TASK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_PLAN_ID = re.compile(r"^wp-[0-9a-f]{16}$")
_SET_ID = re.compile(r"^set-[0-9a-f]{16}$")
_REQUEST_ID = re.compile(r"^rq-[0-9a-f]{16}$")
_WORK_PROJECT_ROUTE = re.compile(r"^work-projects(?:/(pj-[0-9a-f]{16})(?:/(messages(?:/search)?|instructions|activity|grants))?)?$")      # FC-30: the list, one project, its messages (a cursor page) and a search of them
_FORWARDED = re.compile(r"^[0-9A-Fa-f:.]{2,45}$")
# One strict policy for every response: scripts and styles only from this server, no framing, no forms, nothing inline.
# Stage 16d adds only what the bundled font and the web manifest need, both from this server: font-src and manifest-src 'self'.
CONTENT_SECURITY_POLICY = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
                           "font-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


# FC-37.3 (D-110): the nine pages that carry the sidebar and safety bar are put together from templates/chrome.html by pages.page(), once, here; a raw page file (marker and all) is never kept or served.
_DASHBOARD_ASSETS = {name: files("forgecommand").joinpath("templates", f"dashboard.{name}").read_bytes() for name in ("css", "js")}
DASHBOARD = pages.page("dashboard")
# The per-request review page (D-023): a static shell like the dashboard; it holds no data and reads everything through the authenticated API.
_REVIEW_ASSETS = {name: files("forgecommand").joinpath("templates", f"review.{name}").read_bytes() for name in ("js",)}
REVIEW = pages.page("review")
# Stage 16c (D-024): the Status page and the safety-bar script every page loads.  Static shells like the others; every number arrives through the authenticated API.
_STATUS_ASSETS = {name: files("forgecommand").joinpath("templates", f"status.{name}").read_bytes() for name in ("js",)}
STATUS = pages.page("status")
_AGENT_MAP_ASSETS = {name: files("forgecommand").joinpath("templates", f"agent-map.{name}").read_bytes() for name in ("js", "css")}      # FC-22.2: the Agent Map page; served on the signed-in listeners only
AGENT_MAP = pages.page("agent-map")
_SHELL_JS = files("forgecommand").joinpath("templates", "shell.js").read_bytes()
_DOCS_ASSETS = {name: files("forgecommand").joinpath("templates", f"docs.{name}").read_bytes() for name in ("js",)}      # FC-31.0: the Docs page, a static shell like the others
DOCS_PAGE = pages.page("docs")
_FLEET_JS = files("forgecommand").joinpath("templates", "fleet.js").read_bytes()      # FC-43d2a: the Fleet code Status (and next Admin) shares
_SIDEBAR_JS = files("forgecommand").joinpath("templates", "sidebar.js").read_bytes()      # FC-31.0: the sidebar every page but sign-in carries (the person, Sign out, your projects, the menu on a narrow screen)
# Stage 17a.2 (D-028): the admin page.  A static shell like the others; everything on it arrives through the authenticated API (or, at the workstation, the emergency admin's session).
_ADMIN_ASSETS = {name: files("forgecommand").joinpath("templates", f"admin.{name}").read_bytes() for name in ("js",)}
ADMIN = pages.page("admin")
# Stage 17a.4 (D-035): the sign-in page and the account page.  Static shells like the others; the sign-in page holds no data at all, and the account page reads everything
# through the authenticated API.
_SIGN_IN_ASSETS = {name: files("forgecommand").joinpath("templates", f"sign-in.{name}").read_bytes() for name in ("html", "js")}
SIGN_IN_PAGE = _SIGN_IN_ASSETS["html"].decode("utf-8")
_ACCOUNT_ASSETS = {name: files("forgecommand").joinpath("templates", f"account.{name}").read_bytes() for name in ("js",)}
ACCOUNT_PAGE = pages.page("account")
_SKILLS_ASSETS = {name: files("forgecommand").joinpath("templates", f"skills.{name}").read_bytes() for name in ("js",)}      # FC-25.2: the skills page for operators (its data is read, and changed, through the API, which judges every request)
SKILLS_PAGE = pages.page("skills")
_ENVIRONMENTS_ASSETS = {name: files("forgecommand").joinpath("templates", f"environments.{name}").read_bytes() for name in ("js",)}      # FC-PX-9 W3: the Environments page for administrators (every read and change goes through the API, which judges each request)
ENVIRONMENTS_PAGE = pages.page("environments")
# FC-37.1 (U1): what the read-only loopback listener (the one with no sign-in) shows in place of the Work page.  A static statement with no script and no read: it says projects need a sign-in
# and how to reach a listener that has one.  It carries no link to the sign-in page, because that page cannot sign anyone in on this listener.
PROJECTS_NEED_SIGN_IN_PAGE = files("forgecommand").joinpath("templates", "projects-need-sign-in.html").read_bytes().decode("utf-8")


def _statement(subject: str, title: str, heading: str, holds: str, how: str) -> str:
    """FC-37.5b: the same statement for another page on the listener with no sign-in, made from the projects one by exact replacement; a phrase that does not occur exactly once is an error at import."""
    text = PROJECTS_NEED_SIGN_IN_PAGE
    for old, new in (("<title>ForgeCommand: Projects need sign-in", f"<title>ForgeCommand: {title}"), ("<h1>Projects need sign-in", f"<h1>{title}"),
                     ("Sign in at a signed-in address to see your projects", heading), ("It holds no projects or messages", holds), ("To see your projects, open", how)):
        if text.count(old) != 1:
            raise ValueError(f"the {subject} statement: {old!r} does not occur exactly once in projects-need-sign-in.html")
        text = text.replace(old, new)
    return text


ACCOUNT_NEEDS_SIGN_IN_PAGE = _statement("account", "Your account needs sign-in", "Sign in at a signed-in address to see your account", "It holds no accounts", "To see your account, open")
DOCS_NEED_SIGN_IN_PAGE = _statement("docs", "Documents need sign-in", "Sign in at a signed-in address to read the documents", "It holds no documents", "To read the documents, open")
SKILLS_NEED_SIGN_IN_PAGE = _statement("skills", "Skills need sign-in", "Sign in at a signed-in address to see your skills", "It holds no skills", "To see your skills, open")
REVIEW_NEEDS_SIGN_IN_PAGE = _statement("review", "Review needs sign-in", "Sign in at a signed-in address to review requests", "It holds no requests", "To review a request, open")      # UX-11: /review and one request of it on the listener with no sign-in
ENVIRONMENTS_NEED_SIGN_IN_PAGE = _statement("environments", "Environments need sign-in", "Sign in at a signed-in address to see the environments", "It holds no environments", "To see the environments, open")
ADMIN_NEEDS_SIGN_IN_PAGE = _statement("admin", "Administration needs sign-in", "Sign in at a signed-in address to administer this controller", "It holds no administration", "To administer this controller, open")
# P1-02: when the running controller has a signed-in address, the statement pages name it in place of the general advice (the page text is otherwise static).
_STATEMENT_HOW_UNKNOWN = ("Your administrator can tell you what it is (for example <code>https://forge.example.test/</code>). To start one, run <code class=\"nowrap\">forgecommand setup api-listener --plan</code> "
                          "on the machine that runs the controller. It shows what would change and changes nothing; the command it prints turns the sign-in listener on.")
# HO-WEB-01: what a browser is shown at an address this listener does not serve.  It holds nothing about the controller, so it needs no sign-in.
NOT_FOUND_PAGE = (b'<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
                  b'<title>ForgeCommand - Page not found</title><link rel="stylesheet" href="/assets/dashboard.css"></head>'
                  b'<body><main><h1>There is no page at this address</h1><p>The address may be mistyped or out of date. You are not signed out.</p>'
                  b'<p><a class="button-link" href="/work">Go to Work</a></p></main></body></html>\n')
# R61-ADMIN-REFUSAL-PAGE: what a browser of a signed-in reader who is not an administrator is shown at an administrators' feed (403).  A bare statement page like the one above it,
# with no chrome: fixed bytes that hold nothing from the request or the reader.  A script still gets the JSON refusal.
ADMIN_REFUSAL_PAGE = files("forgecommand").joinpath("templates", "admin-refusal.html").read_bytes()
# R45-API-BROWSER-PAGE: what a browser that opens an API address with no credential is shown (401, WWW-Authenticate kept).  Fixed bytes, nothing from the request.  The
# listener with sign-in links to the sign-in page; a listener with no sign-in gets the same page without that link.  A script still gets the JSON refusal.
API_NEEDS_SIGN_IN_PAGE = files("forgecommand").joinpath("templates", "api-needs-sign-in.html").read_bytes()
_API_SIGN_IN_LINK = b' <a href="/sign-in">Go to the sign-in page</a>'
if API_NEEDS_SIGN_IN_PAGE.count(_API_SIGN_IN_LINK) != 1 or API_NEEDS_SIGN_IN_PAGE.count(b"/sign-in") != 1:
    raise ValueError("the sign-in link does not occur exactly once in api-needs-sign-in.html")
API_NO_SIGN_IN_PAGE = API_NEEDS_SIGN_IN_PAGE.replace(_API_SIGN_IN_LINK, b"")
# R46: what a browser is shown on a listener with no sign-in when it opens an /api/v1/ address nothing serves (404).  Fixed bytes, nothing from the request; a script, any
# other method and a request that carries a credential still get the JSON 404.
API_NOT_FOUND_PAGE = files("forgecommand").joinpath("templates", "api-not-found.html").read_bytes()
_STATEMENT_PAGE_NAMES = frozenset({"PROJECTS_NEED_SIGN_IN_PAGE", "ACCOUNT_NEEDS_SIGN_IN_PAGE", "SKILLS_NEED_SIGN_IN_PAGE", "DOCS_NEED_SIGN_IN_PAGE", "ADMIN_NEEDS_SIGN_IN_PAGE", "ENVIRONMENTS_NEED_SIGN_IN_PAGE", "REVIEW_NEEDS_SIGN_IN_PAGE"})
if PROJECTS_NEED_SIGN_IN_PAGE.count(_STATEMENT_HOW_UNKNOWN) != 1:
    raise ValueError("the statement pages' advice sentence does not occur exactly once in projects-need-sign-in.html")


def statement_page_body(body: bytes, address: str | None) -> bytes:
    """The statement page with the signed-in address named and linked (escaped in the link and in the text), or unchanged when none is known."""
    if address is None:
        return body
    shown = html.escape(address)
    named = f'It is <a href="{html.escape(address, quote=True)}"><code>{shown}</code></a>; sign in there with your account.'
    return body.decode("utf-8").replace(_STATEMENT_HOW_UNKNOWN, named).encode("utf-8")


SIGN_IN_PATH = "/api/v1/sign-in"
SIGN_OUT_PATH = "/api/v1/sign-out"
# What the sign-in page may be opened with: the identity provider's way back (RFC 6749 and 9207) and the page's own `next`.  Every one is ignored by the server; the page reads them in the
# browser and removes them from the address at once.  Anything else on /sign-in is refused like any unknown query parameter.
SIGN_IN_PAGE_PARAMETERS = frozenset({"code", "state", "error", "error_description", "error_uri", "iss", "session_state", "next"})
OIDC_START_PATH = "/api/v1/sign-in/oidc/start"   # Stage 17a.5: a GET that needs no sign-in (it starts one); `?check=true` only says whether the provider button is shown
OIDC_TEST_PATH = "/api/v1/sign-in/oidc/test"   # Stage 17a.5: the control socket only; the workstation command line asks the running controller to test a provider setting (so `systemd:` secrets work)
SKILL_ADAPT_PATH = "/api/v1/skills/adapt"   # FC-24: the control socket only; the workstation command line asks the running controller to plan (prepare) and then start (commit with the digest) the work of adapting a skill
STEP_UP_PATH = "/api/v1/step-up"   # FC-25.2: POST confirms one approval with the account's own password and/or authenticator code and returns a single-use proof
KEYS_CONTROL_PATH = "/api/v1/keys/control"   # Stage 17b.2: the control socket only; the workstation command line asks the running controller to do a key operation that reads a systemd credential
CONTROL_SOCKET_RECORD = "control-socket.json"
WORKER_LISTENER_RECORD = "worker-listener.json"
DOCS_ADD_PATH = "/api/v1/docs"   # FC-40.1d1: POST adds one Markdown document (raw body, path in X-ForgeCommand-Document-Path)
DOCUMENTS_PATH = "/api/v1/documents"   # Stage 17c (D-036): POST uploads one file (raw body), GET /api/v1/documents/<id> downloads one
UPLOADS_PATH = "/api/v1/uploads"   # FC-UPLOAD-INTENT: POST stages one file (raw body) that an intent then names
DOCUMENT_UPLOAD_DEADLINE_SECONDS = 120.0   # a 10 MB file needs longer than the 10 seconds a small request gets
MAX_UPLOADS_AT_ONCE = 4                    # uploads hold a slot for up to two minutes, so they have their own small set and never take the shared request slots
MAX_UPLOADS_PER_PERSON = 2
# Stage 18a (D-037): the live activity of one attempt, as a page of JSON and as a Server-Sent Events stream.  A stream is a long-lived request, so it has its own small limits
# and never holds one of the listener's ordinary request slots.
_ACTIVITY_ROUTE = re.compile(r"^/api/v1/attempts/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})/activity(/stream)?$")
ACTIVITY_STREAM_SECONDS = 600.0          # a stream ends cleanly after ten minutes; the page connects again where it left off (Last-Event-ID)
ACTIVITY_POLL_SECONDS = 1.0
ACTIVITY_KEEPALIVE_SECONDS = 15.0
ACTIVITY_RECHECK_SECONDS = 30.0          # access is judged again this often while a stream is open
ACTIVITY_FINISHED_GRACE_SECONDS = 5.0    # a stream of a finished attempt ends this long after its last event
MAX_ACTIVITY_STREAMS_PER_LISTENER = 16
MAX_ACTIVITY_STREAMS_PER_PERSON = 4
_ATTEMPT_RUNNING = frozenset({"CREATED", "DISPATCHING", "LEASED", "RUNNING"})
MAX_SIGN_IN_BODY_BYTES = 4096
EMERGENCY_SESSION_HEADER = "X-ForgeCommand-Emergency-Session"
_FORWARDING_HEADERS = frozenset({"forwarded", "x-real-ip"})
# Stage 16d (D-025): the theme script and the ChainFire Labs brand assets.  An explicit allowlist of URL path -> (file inside the package,
# content type, Cache-Control): no path is ever built from the request, so there is nothing to traverse.  They hold no data and are served
# without a token like the other page assets; the icons and font change only with a release, so browsers may keep them for 30 days.
_BRAND_CACHE = "public, max-age=2592000"
_STATIC_ASSET_FILES = {
    "/assets/theme.js": ("theme.js", "application/javascript; charset=utf-8", "no-store"),
    "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json", "public, max-age=86400"),
    "/assets/fonts/InterVariable.woff2": ("assets/fonts/InterVariable.woff2", "font/woff2", _BRAND_CACHE),
    "/assets/fonts/Inter-OFL.txt": ("assets/fonts/Inter-OFL.txt", "text/plain; charset=utf-8", _BRAND_CACHE),
    "/assets/brand/chainfire-icon.svg": ("assets/brand/chainfire-icon.svg", "image/svg+xml", _BRAND_CACHE),
    "/assets/brand/favicon.ico": ("assets/brand/favicon.ico", "image/x-icon", _BRAND_CACHE),
    **{f"/assets/brand/{name}.png": (f"assets/brand/{name}.png", "image/png", _BRAND_CACHE)
       for name in ("favicon-16", "favicon-32", "favicon-48", "apple-touch-icon", "icon-192", "icon-512", "icon-maskable-512")},
}
_STATIC_ASSETS = {path: (files("forgecommand").joinpath("templates", *name.split("/")).read_bytes(), kind, cache)
                  for path, (name, kind, cache) in _STATIC_ASSET_FILES.items()}
HUB_ONLY_WORDS = ("This credential is a hub token: it may read only the counts-only activity summary (GET /api/v1/activity) and /health, and nothing else. "
                  "Ask an administrator for a token with the scope this needs.")
# FC-37.5a3: what a page or asset row (routes.py) answers with.  The row names its body; the name is the key here, and a row whose name is missing fails when the handler is built.
# The page shells and their assets hold no data, so they load before a token can be sent (the row's floor is none).
_HTML, _JAVASCRIPT, _CSS, _JSON = "text/html; charset=utf-8", "application/javascript; charset=utf-8", "text/css; charset=utf-8", "application/json; charset=utf-8"
_ROUTE_BODIES: dict[str, tuple[bytes, str, str]] = {      # name -> (body, content type, Cache-Control)
    **{name: (page.encode(), _HTML, "no-store") for name, page in (
        ("STATUS", STATUS), ("DASHBOARD", DASHBOARD), ("PROJECTS_NEED_SIGN_IN_PAGE", PROJECTS_NEED_SIGN_IN_PAGE), ("ACCOUNT_NEEDS_SIGN_IN_PAGE", ACCOUNT_NEEDS_SIGN_IN_PAGE), ("SKILLS_NEED_SIGN_IN_PAGE", SKILLS_NEED_SIGN_IN_PAGE), ("DOCS_NEED_SIGN_IN_PAGE", DOCS_NEED_SIGN_IN_PAGE), ("ENVIRONMENTS_NEED_SIGN_IN_PAGE", ENVIRONMENTS_NEED_SIGN_IN_PAGE), ("REVIEW_NEEDS_SIGN_IN_PAGE", REVIEW_NEEDS_SIGN_IN_PAGE), ("ENVIRONMENTS_PAGE", ENVIRONMENTS_PAGE), ("ADMIN_NEEDS_SIGN_IN_PAGE", ADMIN_NEEDS_SIGN_IN_PAGE), ("REVIEW", REVIEW), ("SIGN_IN_PAGE", SIGN_IN_PAGE), ("ADMIN", ADMIN),
        ("ACCOUNT_PAGE", ACCOUNT_PAGE), ("SKILLS_PAGE", SKILLS_PAGE), ("DOCS_PAGE", DOCS_PAGE), ("AGENT_MAP", AGENT_MAP))},
    **{name: (body, kind, "no-store") for name, body, kind in (
        ("_SKILLS_ASSETS[js]", _SKILLS_ASSETS["js"], _JAVASCRIPT), ("_DASHBOARD_ASSETS[css]", _DASHBOARD_ASSETS["css"], _CSS), ("_DASHBOARD_ASSETS[js]", _DASHBOARD_ASSETS["js"], _JAVASCRIPT),
        ("_STATUS_ASSETS[js]", _STATUS_ASSETS["js"], _JAVASCRIPT), ("_SHELL_JS", _SHELL_JS, _JAVASCRIPT), ("_SIDEBAR_JS", _SIDEBAR_JS, _JAVASCRIPT), ("_FLEET_JS", _FLEET_JS, _JAVASCRIPT), ("_DOCS_ASSETS[js]", _DOCS_ASSETS["js"], _JAVASCRIPT),
        ("_ADMIN_ASSETS[js]", _ADMIN_ASSETS["js"], _JAVASCRIPT), ("_SIGN_IN_ASSETS[js]", _SIGN_IN_ASSETS["js"], _JAVASCRIPT),
        ("_ACCOUNT_ASSETS[js]", _ACCOUNT_ASSETS["js"], _JAVASCRIPT), ("_AGENT_MAP_ASSETS[js]", _AGENT_MAP_ASSETS["js"], _JAVASCRIPT), ("_AGENT_MAP_ASSETS[css]", _AGENT_MAP_ASSETS["css"], _CSS),
        ("_REVIEW_ASSETS[js]", _REVIEW_ASSETS["js"], _JAVASCRIPT), ("_ENVIRONMENTS_ASSETS[js]", _ENVIRONMENTS_ASSETS["js"], _JAVASCRIPT))},
    **{f"_STATIC_ASSETS[{path}]": entry for path, entry in _STATIC_ASSETS.items()},
}
MAX_EMERGENCY_BODY_BYTES = 2048
EMERGENCY_LINK_READS = frozenset({"/api/v1/admin/overview", "/api/v1/admin/preview"})      # FC-EMERGENCY-EXEC: the only reads an emergency session made through a one-time link may make on the signed-in listener


def _integer(query: dict[str, list[str]], name: str, default: int) -> int:
    raw = query.get(name, [str(default)])[0]
    try:
        return int(raw)
    except ValueError as exc:
        raise ConductorError(f"{name} must be an integer") from exc


def _restore_guides(requalifier: Any) -> dict[str, list[str]]:
    """R21: the steps to restore a model server after a change that is neither activated nor rolled back; the requalification read never fails over them."""
    from .model_change import pending_restore_guides
    try:
        return pending_restore_guides(requalifier.controller().settings)
    except (ConductorError, OSError):
        LOG.warning("the model restore steps could not be read")
        return {}


def _agent_tool_view(controller: Any) -> dict[str, Any]:
    """FC-48g1: the Admin card's agent tool state, read on its own read-only connection; a failure is a plain ``error`` entry, never a healthy answer."""
    from .database import CURRENT_SCHEMA_VERSION, read_only_connection
    from .doctor import agent_tool_view
    try:
        previous: Any = None
        life = controller.fleet_lifecycle
        active = life.active_activation()
        if active is not None:
            try:
                previous = life.previous_activation(str(active["fleet_id"]))
            except ConductorError as exc:
                previous = str(exc)[:400]
        with read_only_connection(Path(controller.settings.database), expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            return agent_tool_view(connection, controller.settings, previous)
    except Exception:  # noqa: BLE001 - unknown state is never reported as healthy
        return agent_tool_view(None, None)   # (its own failure path: a plain error and empty lists)


def _unavailable_as_json(read: Callable[..., None]) -> Callable[..., None]:
    """A signed-in read (D-022) whose controller-side refusal becomes the JSON answer: a thing that is not known is 404, one that cannot be read now is 422.  A refusal that is already an
    intent error (a bad id, a forbidden reader) passes through to be answered as one."""
    @functools.wraps(read)
    def answer(self: Any, *arguments: Any) -> None:
        try:
            read(self, *arguments)
        except IntentError:
            raise
        except ConductorError as exc:
            unknown = "is not known" in str(exc)
            self._json({"schema_version": "1.0", "error": "not_found" if unknown else "unavailable", "message": str(exc)[:400]},
                       HTTPStatus.NOT_FOUND if unknown else HTTPStatus.UNPROCESSABLE_ENTITY)
    return answer


def _task_detail_or_unavailable(intents: IntentService, task_id: str) -> dict[str, Any]:
    """One task in full (ECO-D-231), for a reader already judged to be an administrator.  If it cannot be built the answer says only that, so the summary is still served and no
    failure message can name a location."""
    try:
        try:
            settings: Settings | None = Settings.from_root(intents.root)
        except (ConductorError, OSError, ValueError):
            settings = None
        return task_detail.build(intents.db, task_id, settings=settings)
    except (ConductorError, OSError, ValueError, sqlite3.Error):
        return {"unavailable": True}


def _task_refusal_field(intents: IntentService, principal: Principal, refused: object) -> dict[str, str] | None:
    """ECO-D-232: the ``task_refusal`` of a refused or failed request whose refusal is marked, for an administrator only (``Viewer.admin``); ``None`` for everyone else.  When the reader
    cannot be judged there is no field, and the refusal is answered as it is."""
    found = task_refusals.field(refused)
    if found is None:
        return None
    try:
        return found if intents.viewer(principal).admin else None
    except (ConductorError, OSError, sqlite3.Error):
        return None


def resolve_handlers(handler_class: type, rows: tuple[routes.Route, ...], projections: set[str]) -> tuple[dict[str, Callable[..., None]], dict[str, Callable[..., None]]]:
    """FC-37.5a3: the answer for each handler name that a row of routes.py gives, found when the handler class is built, so a row with no handler fails at start and never at request time.

    A page or asset row names an entry of ``_ROUTE_BODIES``; a ``project:`` row names one of the query layer's ``projections`` (their names); any other GET row ``_read_<name>`` and any POST row
    ``_<name>`` of the class.  Returns (the GET answers, the POST answers), each by handler name."""
    reads: dict[str, Callable[..., None]] = {}
    posts: dict[str, Callable[..., None]] = {}
    for row in rows:
        name = row.handler
        if row.method == "POST":
            method = getattr(handler_class, f"_{name}", None)
            if method is None:
                raise ConductorError(f"route {row.key} names a handler {name!r} that the operator API does not have")
            posts[name] = method
        elif row.kind in ("page", "asset"):
            if name not in _ROUTE_BODIES:
                raise ConductorError(f"route {row.key} names a body {name!r} that the operator API does not have")
        elif name.startswith("project:"):
            projection = name.split(":", 1)[1]
            if projection not in projections:
                raise ConductorError(f"route {row.key} names a projection {projection!r} that the query layer is not asked for")
            read = getattr(handler_class, "_read_project", None)
            if read is None:
                raise ConductorError(f"route {row.key} names a handler {name!r} that the operator API does not have")
            reads[name] = lambda self, _path, route, principal, query, _read=read, _projection=projection: _read(self, _projection, route, principal, query)
        else:
            method = getattr(handler_class, "_read_" + name.split(":", 1)[-1].lstrip("_"), None)
            if method is None:
                raise ConductorError(f"route {row.key} names a handler {name!r} that the operator API does not have")
            reads[name] = method
    return reads, posts


def peer_credentials(connection: socket.socket) -> tuple[int, int, int]:
    """Kernel-reported (pid, uid, gid) of a Unix-socket peer (SO_PEERCRED)."""
    return struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))  # type: ignore[return-value]



def _literal_or_localhost(host_header: str) -> bool:
    """True when a Host header (name:port, lower case) names an address literal or localhost: names a DNS-rebinding page can never be served under (AUTH-09)."""
    name = host_header.rpartition(":")[0] if not host_header.endswith("]") else host_header
    name = name[1:-1] if name.startswith("[") and name.endswith("]") else name
    if name == "localhost":
        return True
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return False
    return True


def resolve_client_address(peer: str, forwarded_for: str, trusted_proxies: tuple[str, ...] = ()) -> str:
    """The address a request really came from.  A peer on this machine or inside ``trusted_proxies`` is a proxy, so its X-Forwarded-For is read from the
    right: entries that are themselves trusted proxies are skipped and the first untrusted address is the client.  An entry that is not an address stops
    the walk (the header is not believed past it) and the peer is used; so is a header with nothing usable.  Any other peer's header is ignored."""
    networks = []
    for item in trusted_proxies:
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue

    def trusted(text: str) -> bool:
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            return False
        if getattr(ip, "ipv4_mapped", None) is not None:
            ip = ip.ipv4_mapped
        return ip.is_loopback or any(ip in network for network in networks if network.version == ip.version)

    if not (peer in {"127.0.0.1", "::1"} or trusted(peer)):
        return peer
    for entry in reversed([part.strip() for part in forwarded_for.split(",")]):
        if not entry:
            continue
        if not _FORWARDED.fullmatch(entry):
            return peer
        try:
            ip = ipaddress.ip_address(entry)
        except ValueError:
            return peer
        if not trusted(entry):
            return str(ip)
    return peer


def shares_peer(peer: str, trusted_proxies: tuple[str, ...] = ()) -> bool:
    """True when a connection's peer stands for many people, so no per-client share applies to it: this machine itself (a proxy on it, or the operator) and a declared
    trusted proxy (M6-AUTH).  Every other peer address is one client."""
    if peer in {"127.0.0.1", "::1", "unknown", "unix"}:
        return True
    try:
        ip = ipaddress.ip_address(peer)
    except ValueError:
        return False
    for item in trusted_proxies:
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError:
            continue
        if network.version == ip.version and ip in network:
            return True
    return False


class _FairShares:
    """M6-AUTH: how many request slots each credential and each client holds.  ``enter`` waits (a short, bounded time) until the caller's own share has room, so a flood by one
    credential or one client queues behind itself and never takes the slots another person needs; it returns False when the share stayed full."""

    def __init__(self) -> None:
        self._held: dict[str, int] = {}
        self._changed = threading.Condition()

    def enter(self, keys: list[tuple[str, int]], wait_seconds: float) -> bool:
        deadline = time.monotonic() + wait_seconds
        with self._changed:
            while any(self._held.get(key, 0) >= limit for key, limit in keys):
                left = deadline - time.monotonic()
                if left <= 0:
                    return False
                self._changed.wait(left)
            for key, _limit in keys:
                self._held[key] = self._held.get(key, 0) + 1
            return True

    def leave(self, keys: list[tuple[str, int]]) -> None:
        with self._changed:
            for key, _limit in keys:
                left = self._held.get(key, 1) - 1
                if left > 0:
                    self._held[key] = left
                else:
                    self._held.pop(key, None)
            self._changed.notify_all()


def make_handler(
    database_path: str, *, safe_settings: dict[str, Any] | None = None,
    host: str = "127.0.0.1", port: int = 8765,
    resolve_principal: Callable[[BaseHTTPRequestHandler], Principal] | None = None,
    intents: IntentService | None = None, allowed_origins: tuple[str, ...] | OriginHolder = (),
    boundary: str = "loopback", check_host: bool = False, allowed_hosts: tuple[str, ...] = (),
    settings_provider: Callable[[], Any] | None = None, emergency_admin: bool = False, published_port: int | None = None,
    trusted_proxies: tuple[str, ...] = (), tls_listener: bool = False, tls_names: tuple[str, ...] = (), deployment: str = "",
    strict_transport_security: bool = False,
) -> type[BaseHTTPRequestHandler]:
    """Build the deliberately small API handler.

    With no ``resolve_principal`` (the default ``serve`` listener) this is the
    loopback-only read API: GET and HEAD only, every write method is 405.
    The factory accepts only a path plus non-authoritative presentation
    configuration.  In particular it cannot retain a Controller capable of
    scheduling, recovery, Git, runtime, or lifecycle work.

    An *authenticated* handler (Unix control socket or the opt-in network
    listener) is built only with ``resolve_principal``: every data read needs
    the ``read`` scope and ``POST /api/v1/intents`` submits an intent through
    ``intents``.  Credentials travel in a header only; there are no cookies and
    no CORS, so a web page on another origin cannot use a token it does not hold.

    ``tls_listener`` (FC-WEB-HTTPS) marks a handler that serves the controller's own TLS listener.  Each request then carries ``transport_tls``, a server-side fact taken from the accepted
    ``ssl.SSLSocket`` once its handshake completed (never from a header, a setting or the configured mode); a connection that is not a completed TLS connection is closed without an answer,
    and same-origin there means ``https://`` only.  ``tls_names`` are the confirmed web names, which join the Host names this listener answers for.

    ``emergency_admin`` (the loopback listener only, and only when ``intents`` is given) adds exactly two write paths for the workstation's emergency
    administrator (D-028): ``POST /api/v1/admin/emergency/sign-in`` and, with the session it returns, ``POST /api/v1/intents`` for admin changes only.  Both
    refuse anything forwarded, a peer that is not this machine and a Host that is not the loopback address; every other write stays 405.
    """
    queries = QueryService(database_path, safe_settings=safe_settings, settings_provider=settings_provider)
    origins_held = allowed_origins if isinstance(allowed_origins, OriginHolder) else OriginHolder(allowed_origins)     # NF3e2b: one holder; each request reads one snapshot of it
    authenticated = resolve_principal is not None
    request_slots = threading.BoundedSemaphore(REQUEST_SLOTS_PER_LISTENER)
    upload_slots = threading.BoundedSemaphore(MAX_UPLOADS_AT_ONCE)
    uploading_now: dict[str, int] = {}
    uploading_lock = threading.Lock()
    connection_lock = threading.Lock()
    connections = [0]
    connections_by_peer: dict[str, int] = {}
    fair_slots = _FairShares()
    extra_hosts = frozenset(item.lower() for item in allowed_hosts)
    host_fix = wrong_host_fix(deployment)      # the guided way to add a name, in the words of how this controller was installed
    page_fix = wrong_host_page_fix(deployment)
    published_names = frozenset({f"127.0.0.1:{published_port}", f"localhost:{published_port}", f"[::1]:{published_port}"}) if published_port else frozenset()
    streams_lock = threading.Lock()
    streams_open = [0]
    streams_by_person: dict[str, int] = {}
    emergency_enabled = bool(emergency_admin) and not authenticated and intents is not None
    # FC-37.5a3: which of the four listener shapes of routes.py this is.  The row table decides what a path is; what stays here is what the table cannot see: a signed-in listener
    # built for another boundary than a row names, and a listener built with no intent service, do not serve the rows that need them.
    shape = "loopback-emergency" if emergency_enabled else "loopback" if not authenticated else "socket" if boundary == "local-socket" else "network"
    shape_boundary = {"socket": "local-socket", "network": "private-network"}

    def served(method: str, path: str) -> routes.Route | None:
        """The row that serves ``method`` ``path`` (normalised: no query, no trailing slash) on this listener, or None."""
        row = routes.lookup(method, path, shape)
        if row is None or shape not in routes.SIGNED_IN:
            return row
        if len(row.shapes) == 1 and boundary != shape_boundary[shape]:
            return None      # a row for only one signed-in shape (sign-in, the socket's commands, the identity provider's start) is served for the boundary it names
        if intents is None and row.kind in ("data", "credential") and not row.handler.startswith("project:"):
            return None      # every read and write of a person's own needs the intent service
        return row

    def before_credential(path: str) -> bool:
        """True when a GET of ``path`` is answered before any credential is looked at: the small index of routes.py (exact paths and the page patterns; no data route is in it)."""
        if path == OIDC_START_PATH and (intents is None or boundary != "private-network"):
            return False      # a listener built with no intent service does not serve the identity provider's start (routes.py cannot see that)
        return routes.needs_no_credential(path, shape)

    def whole_snapshot(name: str, _route: str, limit: int, offset: int, after: int, reading: Any, _query: dict[str, list[str]]) -> dict[str, Any]:
        return queries.project(name, limit=limit, offset=offset, after=after, reading=reading)

    def one_list(name: str, _route: str, limit: int, offset: int, _after: int, _reading: Any, _query: dict[str, list[str]]) -> dict[str, Any]:
        return queries.project(name, limit=limit, offset=offset)

    def one_record(kind: str, *, cut: bool = False) -> Callable[..., dict[str, Any]]:
        return lambda _name, route, limit, offset, _after, reading, _query: queries.project(
            kind, identifier=unquote(route.split("/", 1)[1]), limit=limit, offset=offset, reading=reading if cut else None)

    def environment_record(_name: str, route: str, limit: int, offset: int, _after: int, _reading: Any, _query: dict[str, list[str]]) -> dict[str, Any]:
        """FC-PX-9 D7b: one execution, and for each node still queued why it waits now, or its ``progress`` when its task has moved on (read live from the controller; plain words, no path)."""
        identifier = unquote(route.split("/", 1)[1])
        result = queries.project("environment", identifier=identifier, limit=limit, offset=offset)
        data = result.get("data")
        if intents is not None and isinstance(data, dict) and isinstance(data.get("nodes"), list):
            try:
                notes = intents.environment_waiting(identifier)
            except (ConductorError, OSError):
                notes = {}
            try:
                from . import environment_requests
                data["advance_request"] = environment_requests.request_note(intents._controller(), identifier)      # noqa: SLF001 - the same controller the waiting notes use
            except (ConductorError, OSError):
                data["advance_request"] = None
            for node in data["nodes"]:
                if isinstance(node, dict) and node.get("node_id") in notes:
                    node.update({key: value for key, value in notes[node["node_id"]].items() if key in ("progress", "waiting", "why")})
        return result

    def read_cut(name: str, _route: str, limit: int, offset: int, _after: int, reading: Any, _query: dict[str, list[str]]) -> dict[str, Any]:
        return queries.project(name, limit=limit, offset=offset, reading=reading)

    def dashboard_snapshot(_name: str, _route: str, limit: int, offset: int, after: int, reading: Any, _query: dict[str, list[str]]) -> dict[str, Any]:
        if offset != 0 or after != 0:
            raise ConductorError("dashboard snapshots do not support pagination")
        result = queries.project("dashboard", limit=limit, offset=0, after=0, reading=reading)
        if not visibility.signed_in(reading) and isinstance(result.get("data"), dict):   # F-108: this listener serves no review page, so no request id is sent
            result["data"] = visibility.strip_request_links(result["data"])
        return result

    def health_summary(name: str, route: str, limit: int, offset: int, after: int, reading: Any, query: dict[str, list[str]]) -> dict[str, Any]:
        result = read_cut(name, route, limit, offset, after, reading, query)
        if reading is not None and reading.admin_view and intents is not None:
            result["data"] = with_sign_in_warnings(result["data"], intents.sign_in_warnings())  # D-028: Status warns, naming the address, to administrators
        return result

    def timeline(_name: str, _route: str, limit: int, _offset: int, _after: int, reading: Any, query: dict[str, list[str]]) -> dict[str, Any]:
        return queries.project("timeline", limit=limit, filters={name: query[name][0] for name in ("kind", "log") if name in query} or None, reading=reading)

    def events(_name: str, _route: str, limit: int, _offset: int, after: int, _reading: Any, _query: dict[str, list[str]]) -> dict[str, Any]:
        return queries.project("events", limit=limit, after=after)

    # The query layer's projections that `project:` rows name: how each is asked for.  `plain_projections` take no option and no reader (counts only).
    plain_projections = frozenset({"health", "activity"})
    projections: dict[str, Callable[..., dict[str, Any]]] = {
        **{name: one_list for name in ("fleet", "environments", "publications", "tasks", "objectives")},
        **{f"{name}/id": one_record(kind) for name, kind in (("publications", "publication"), ("tasks", "task"), ("objectives", "objective"))},
        "environments/id": environment_record,
        "repositories": read_cut, "repositories/id": one_record("repository", cut=True),      # FC-37.5r: cut to the projects the reader may read
        **{name: read_cut for name in ("dependencies", "attempts", "workers", "blockers", "jobs", "capabilities", "retry-decisions", "readiness", "metrics", "host", "capacity")},
        "dashboard": dashboard_snapshot, "overview": whole_snapshot, "status": whole_snapshot, "health-summary": health_summary, "timeline": timeline,
        "events": events, "audit-events": events,
    }
    reads: dict[str, Callable[..., None]] = {}
    posts: dict[str, Callable[..., None]] = {}

    class Handler(BaseHTTPRequestHandler):
        server_version = ""
        sys_version = ""
        # No listener, loopback included, lets a silent client hold a request slot or a thread indefinitely.
        timeout = HANDLER_TIMEOUT_SECONDS

        def setup(self) -> None:
            super().setup()
            # FC-WEB-HTTPS S3: the one fact the secure-entry judge may use for "this request arrived over the controller's own TLS": the accepted socket is an ssl.SSLSocket and its handshake finished.
            self.transport_tls = bool(tls_listener) and isinstance(self.request, ssl.SSLSocket) and self.request.version() is not None
            self._over_capacity = False
            self._counted = False
            self._receive_timer: threading.Timer | None = None
            self._idle_timer: threading.Timer | None = None
            address = getattr(self, "client_address", None)
            self._peer = None if not address or shares_peer(str(address[0]), trusted_proxies) else str(address[0])      # (this machine and a declared proxy carry many people: the listener cap alone)
            with connection_lock:
                if connections[0] >= MAX_CONNECTIONS_PER_LISTENER or (self._peer is not None and connections_by_peer.get(self._peer, 0) >= MAX_CONNECTIONS_PER_CLIENT):
                    self._over_capacity = True
                else:
                    connections[0] += 1
                    if self._peer is not None:
                        connections_by_peer[self._peer] = connections_by_peer.get(self._peer, 0) + 1
                    self._counted = True
            if not self._over_capacity:
                # Absolute bound on receiving one request (headers and body): the per-recv timeout alone lets a
                # client that sends one byte at a time hold the connection for as long as it likes.
                self._receive_timer = threading.Timer(RECEIVE_DEADLINE_SECONDS, self._expire_receive)
                self._receive_timer.daemon = True
                self._receive_timer.start()
                if check_host:      # M6-AUTH: on the network listener a connection that sends no request line and headers soon is closed, so idle sockets do not hold its share
                    self._idle_timer = threading.Timer(HEADER_IDLE_SECONDS, self._expire_receive)
                    self._idle_timer.daemon = True
                    self._idle_timer.start()

        def parse_request(self) -> bool:
            idle = getattr(self, "_idle_timer", None)
            if idle is not None:      # the request line and headers arrived: the idle deadline is done (the receive deadline still bounds the body)
                idle.cancel()
                self._idle_timer = None
            return super().parse_request()

        def _expire_receive(self) -> None:
            with contextlib.suppress(OSError):
                self.connection.shutdown(socket.SHUT_RDWR)

        def _request_received(self) -> None:
            timer = getattr(self, "_receive_timer", None)
            if timer is not None:
                timer.cancel()
                self._receive_timer = None

        def handle_one_request(self) -> None:
            origins_held.begin_request()         # NF3e2b: every origin decision of this request uses this one snapshot
            try:
                super().handle_one_request()
            finally:
                origins_held.end_request()

        def handle(self) -> None:
            if tls_listener and not self.transport_tls:       # a TLS listener never answers a connection that is not a completed TLS connection (no plain HTTP, whatever reached this handler)
                self.close_connection = True
                return
            if self._over_capacity:
                with contextlib.suppress(OSError):
                    self.connection.settimeout(1.0)
                    security = "".join(f"{name}: {value}\r\n" for name, value in self._security_headers().items())
                    self.wfile.write(f"HTTP/1.0 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Length: 0\r\nCache-Control: no-store\r\n{security}Connection: close\r\n\r\n".encode("ascii"))
                self.close_connection = True
                return
            try:
                with oc.suggestion_actor_placeholder():   # an API answer never carries the host's login in a suggested command
                    super().handle()
            except OSError:  # the client went away (or its receive deadline closed the connection) mid-response
                self.close_connection = True

        def finish(self) -> None:
            self._request_received()
            idle = getattr(self, "_idle_timer", None)
            if idle is not None:
                idle.cancel()
                self._idle_timer = None
            try:
                super().finish()
            finally:
                if getattr(self, "_counted", False):
                    with connection_lock:
                        connections[0] -= 1
                        peer = getattr(self, "_peer", None)
                        if peer is not None:
                            left = connections_by_peer.get(peer, 1) - 1
                            if left > 0:
                                connections_by_peer[peer] = left
                            else:
                                connections_by_peer.pop(peer, None)
                    self._counted = False

        def _security_headers(self) -> dict[str, str]:
            """FC-37.5c5: the one set of security headers every answer carries (pages, JSON, refusals, a 405 and a stream alike), with this listener's boundary."""
            return {"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                    "Permissions-Policy": "geolocation=(), microphone=(), camera=()", "X-ForgeCommand-Data-Boundary": boundary,
                    "Content-Security-Policy": CONTENT_SECURITY_POLICY, "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin",
                    **({"Strict-Transport-Security": "max-age=31536000"} if strict_transport_security and getattr(self, "transport_tls", False) else {})}   # AUTH-08: opt-in, https only, this name only

        def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
            """A request the HTTP server itself refused (an unknown method, a request line it cannot read, one too long, an HTTP version it does not speak) is answered like
            every other refusal: a short JSON body with the security headers, never the standard library's HTML page.  Nothing the client sent is echoed."""
            del message, explain
            self.close_connection = True
            if getattr(self, "request_version", "HTTP/0.9") == "HTTP/0.9":      # (a line that could not be read is answered with a status line and headers all the same)
                self.request_version = "HTTP/1.0"
            try:
                phrase = HTTPStatus(code).phrase.lower()
            except ValueError:
                phrase = "refused"
            body = json.dumps({"schema_version": "1.0", "error": "invalid_request",
                               "message": f"The request could not be read as sent ({code} {phrase}), so nothing was done. Send a well-formed HTTP/1.1 request."}, sort_keys=True).encode()
            self._head_only = getattr(self, "command", None) == "HEAD" or code in (HTTPStatus.NO_CONTENT, HTTPStatus.NOT_MODIFIED)
            self._send(code, body, "application/json; charset=utf-8", extra={"Connection": "close"})

        def _went_away(self, exc: OSError) -> None:
            """HO-LOG-01: the client closed its end mid-response.  One debug line, no traceback; nothing more is written to that socket."""
            self._send_failed = True
            self.close_connection = True
            LOG.debug("client went away before the response was sent path=%s (%s)", _without_query(getattr(self, "path", "")), type(exc).__name__)

        def _send(self, status: int, body: bytes, content_type: str, *, retry_after: bool = False, cache: str = "no-store", extra: dict[str, str] | None = None) -> None:
            if getattr(self, "_send_failed", False):
                return                          # a send already failed: never a second write to the dead socket
            try:
                self.send_response(status)
                headers = {"Content-Type": content_type, "Content-Length": str(len(body)), "Cache-Control": cache, **self._security_headers()}
                if retry_after:
                    headers["Retry-After"] = "1"
                headers.update(extra or {})      # (an extra header replaces the default of the same name; a name is never sent twice)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                if not getattr(self, "_head_only", False):
                    self.wfile.write(body)
            except PEER_GONE_ERRORS as exc:
                self._went_away(exc)

        def _json(self, value: Any, status: int = HTTPStatus.OK) -> None:
            self._send(status, json.dumps(value, sort_keys=True, default=str).encode(), "application/json; charset=utf-8", retry_after=status == HTTPStatus.SERVICE_UNAVAILABLE)

        def _host_check(self) -> None:
            """FR-12: the network listener answers only for the address it is bound to (or an explicit allowlist)."""
            if not check_host:
                return
            value = (self.headers.get("Host") or "").strip().lower()
            bound = getattr(getattr(self, "server", None), "server_address", None)
            defaults = self._default_ports()
            if _HOST_NAME.fullmatch(value):
                candidates = {f"{value}:{port}" for port in defaults}      # M6-AUTH: no port is the scheme's default port
                received_port = min(defaults)
            else:
                match = _HOST_HEADER.fullmatch(value)
                candidates, received_port = {value}, int(match.group(1)) if match is not None else -1
            if received_port < 0 or bound is None:
                raise IntentHostRefused(f"The request's Host header ({self._received_host()}) is missing or malformed, so it was not handled.")
            bound_host, bound_port = str(bound[0]), int(bound[1])
            bracketed = f"[{bound_host}]" if ":" in bound_host else bound_host
            names = {f"{bracketed}:{bound_port}"}
            if bound_host in {"127.0.0.1", "::1"}:
                names.add(f"localhost:{bound_port}")
            names |= {item for item in extra_hosts if _HOST_HEADER.fullmatch(item)}
            names |= {f"{item}:{port}" for item in extra_hosts if _HOST_NAME.fullmatch(item) for port in defaults}      # a bare --api-allow-host name: at the scheme's default port
            names |= published_names     # a published port adds only the loopback names a browser on this machine sends
            names |= {f"[{name}]:{bound_port}" if ":" in name else f"{name}:{bound_port}" for name in tls_names}      # the web names the certificate carries, with the port the listener is bound to
            unspecified = ipaddress.ip_address(bound_host).is_unspecified
            if candidates & names or (unspecified and not tls_listener and not extra_hosts and received_port == bound_port and _literal_or_localhost(value)):
                return      # (Sol S3: the TLS listener never falls back to any-Host on an unspecified bind; a plain one answers only for an address or localhost, never a name a page could rebind)
            raise IntentHostRefused(f"The request's Host header ({self._received_host()}) does not name an address this listener serves, so it was not handled. "
                                f"{host_fix}")

        def _wants_page(self) -> bool:
            """A browser asking for a page (GET or HEAD of a path outside /api/, accepting HTML)."""
            headers = getattr(self, "headers", None)
            path = urlsplit(getattr(self, "path", "") or "").path
            return getattr(self, "command", None) in {"GET", "HEAD"} and not path.startswith("/api/") and headers is not None and "text/html" in (headers.get("Accept") or "")

        def _wants_admin_refusal_page(self, exc: IntentError) -> bool:
            """R61: a browser (GET or HEAD under /api/v1/, accepting HTML) refused an administrators' feed because the signed-in reader is not an administrator.  Only those exact
            words qualify: the listener with no sign-in refuses with other words and keeps the JSON answer."""
            headers = getattr(self, "headers", None)
            path = urlsplit(getattr(self, "path", "") or "").path
            return (isinstance(exc, IntentForbidden) and str(exc) == visibility.ADMIN_ONLY_WORDS and getattr(self, "command", None) in {"GET", "HEAD"}
                    and path.startswith("/api/v1/") and headers is not None and "text/html" in (headers.get("Accept") or ""))

        def _wants_api_sign_in_page(self, exc: IntentError) -> bool:
            """R45: a browser (GET or HEAD under /api/v1/, accepting HTML) refused with 401 because it sent no credential at all.  A request that carried one, right or wrong
            (Authorization or the emergency session header), keeps the JSON answer."""
            headers = getattr(self, "headers", None)
            path = urlsplit(getattr(self, "path", "") or "").path
            return (isinstance(exc, IntentAuthenticationError) and getattr(self, "command", None) in {"GET", "HEAD"} and path.startswith("/api/v1/") and headers is not None
                    and headers.get("Authorization") is None and headers.get(EMERGENCY_SESSION_HEADER) is None and "text/html" in (headers.get("Accept") or ""))

        def _wants_api_not_found_page(self) -> bool:
            """R46: a browser (GET or HEAD under /api/v1/, accepting HTML, carrying no credential) on a listener with no sign-in, at an address nothing serves.  The listener
            with sign-in never asks: there an unknown address needs the read scope first, so a browser with no credential gets the 401 page and one with a credential the JSON."""
            headers = getattr(self, "headers", None)
            path = urlsplit(getattr(self, "path", "") or "").path
            return (not authenticated and getattr(self, "command", None) in {"GET", "HEAD"} and path.startswith("/api/v1/") and headers is not None
                    and headers.get("Authorization") is None and headers.get(EMERGENCY_SESSION_HEADER) is None and "text/html" in (headers.get("Accept") or ""))

        def _wrong_address_page(self) -> bytes:
            """The page for a Host this listener does not serve: the addresses it does serve, never the name that was received."""
            bound = getattr(getattr(self, "server", None), "server_address", None)
            served_names = sorted({*(item for item in extra_hosts), *(f"[{name}]" if ":" in name else name for name in tls_names)})
            if bound is not None and not ipaddress.ip_address(str(bound[0])).is_unspecified:
                served_names.insert(0, f"[{bound[0]}]:{bound[1]}" if ":" in str(bound[0]) else f"{bound[0]}:{bound[1]}")
            items = "".join(f"<li><code>{html.escape(name)}</code></li>" for name in served_names[:12])
            listed = f"<p>Open the dashboard at one of the addresses this controller serves:</p><ul>{items}</ul>" if items else "<p>Open the dashboard at the address your administrator gave you.</p>"
            return ('<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
                    '<title>ForgeCommand - Wrong address</title><link rel="stylesheet" href="/assets/dashboard.css"></head>'
                    f'<body><main><h1>This address is not one this controller serves</h1>{listed}'
                    f'<p>{page_fix}</p></main></body></html>\n').encode()

        def _default_ports(self) -> frozenset[int]:
            """The port a Host without one stands for: 443 on the controller's own TLS listener; on a plain listener 80, and also 443 when a proxy in front was declared with
            --api-trusted-proxy (that proxy is the TLS front, and forwards the browser's Host as it was sent)."""
            if tls_listener:
                return frozenset({443})
            return frozenset({80, 443}) if trusted_proxies else frozenset({80})

        def _received_host(self) -> str:
            """The Host header as received, for a refusal: at most 80 characters, and only the characters a host name and port use."""
            raw = (self.headers.get("Host") or "").strip()
            return repr(_PRINTABLE_HOST.sub("?", raw[:80])) if raw else "none was sent"

        def _origin_check(self) -> None:
            origin = self.headers.get("Origin")
            if origin is None:
                return
            host = str(self.headers.get("Host") or "").strip().lower()
            schemes = ("https",) if self.transport_tls else ("http", "https")      # S3: on the TLS listener only https is the same origin
            same_origin = {f"{scheme}://{host}" for scheme in schemes}
            name, _colon, port = host.rpartition(":") if not host.endswith("]") else (host, "", "")
            if name and port in {"80", "443"}:      # M6-AUTH: a browser leaves the default port out of its Origin, so Host name:443 is the origin https://name (and name:80 is http://name)
                same_origin |= {f"{scheme}://{name}" for scheme in schemes if (scheme, port) in {("http", "80"), ("https", "443")}}
            if origin.strip().lower() not in same_origin and origin not in origins_held.current():
                raise IntentForbidden("Cross-origin requests are not accepted by this controller.")

        def _intent_error(self, exc: IntentError) -> None:
            if isinstance(exc, IntentHostRefused) and self._wants_page():
                self._send(HTTPStatus.BAD_REQUEST, self._wrong_address_page(), "text/html; charset=utf-8")
                return
            if isinstance(exc, IntentForbidden) and self._wants_admin_refusal_page(exc):
                self._send(HTTPStatus.FORBIDDEN, ADMIN_REFUSAL_PAGE, "text/html; charset=utf-8")
                return
            if isinstance(exc, IntentAuthenticationError) and self._wants_api_sign_in_page(exc):
                self._send(HTTPStatus.UNAUTHORIZED, API_NEEDS_SIGN_IN_PAGE if authenticated else API_NO_SIGN_IN_PAGE, "text/html; charset=utf-8", extra={"WWW-Authenticate": "Bearer"})
                return
            if getattr(self, "_send_failed", False):
                return
            body = {"schema_version": "1.0", "error": exc.code, "message": str(exc)}
            if (marked := getattr(exc, "task_refusal", None)) is not None:      # (set only where the reader was judged to be an administrator)
                body["task_refusal"] = marked
            data = json.dumps(body, sort_keys=True).encode()
            try:
                self.send_response(exc.status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                for name, value in self._security_headers().items():
                    self.send_header(name, value)
                if exc.status == HTTPStatus.UNAUTHORIZED:
                    self.send_header("WWW-Authenticate", "Bearer")
                if exc.status == HTTPStatus.TOO_MANY_REQUESTS or isinstance(exc, IntentBusy):
                    self.send_header("Retry-After", str(getattr(exc, "retry_after", 60)))
                self.end_headers()
                if not getattr(self, "_head_only", False):
                    self.wfile.write(data)
            except PEER_GONE_ERRORS as gone:
                self._went_away(gone)

        def _client(self) -> str:
            """The address a sign-in attempt came from: the peer, or (behind a proxy on this machine) the address the proxy says it forwarded for."""
            address = getattr(self, "client_address", None)
            peer = str(address[0]) if address else "unknown"
            return resolve_client_address(peer, self._forwarded_for(), trusted_proxies)

        def _forwarded_for(self) -> str:
            """Every X-Forwarded-For header the request carried, joined in order (a proxy may add its own header line)."""
            headers = getattr(self, "headers", None)
            if headers is None:
                return ""
            lines = headers.get_all("X-Forwarded-For") if hasattr(headers, "get_all") else [headers.get("X-Forwarded-For")]
            return ",".join(line for line in (lines or []) if isinstance(line, str))

        def _presented_credential(self) -> str | None:
            """The Authorization header the request carried, or None when it carried none."""
            headers = getattr(self, "headers", None)
            value = headers.get("Authorization") if headers is not None else None
            return value if isinstance(value, str) and value.strip() else None

        def _auth_failed(self, exc: IntentError) -> None:
            """F-058: only a request that presented a credential which was refused is a failed sign-in attempt.  A request with no credential at all is a
            page asking for a token (it is refused, never counted); the same wrong credential sent by several requests at once counts once."""
            if isinstance(exc, IntentAuthenticationError) and not isinstance(exc, IntentSessionEnded) and intents is not None:
                credential = self._presented_credential()
                if credential is None:
                    return
                intents.note_auth_failure(self._client(), "a request was refused because its access token was wrong, expired or revoked",
                                          credential_key=hashlib.sha256(credential.encode("utf-8", "replace")).hexdigest()[:16])

        def _sign_in_wait(self) -> None:
            """D-028: an address that keeps failing to sign in waits, a little longer each time (a few minutes at most; nothing is blocked for good).

            An address on this machine itself is never made to wait: behind a proxy that does not say who it forwarded for, every person would look like it."""
            if intents is None or boundary != "private-network":
                return
            client = self._client()
            if client in {"127.0.0.1", "::1", "unknown"}:
                return
            seconds = intents.auth_wait(client)
            if seconds:
                raise IntentRateLimited(
                    f"Too many sign-in attempts from this address failed in a row, so it has to wait {seconds} second{'s' if seconds != 1 else ''} before trying again. "
                    "Nothing is blocked for good. Check the access token, then try again after the wait.")

        def _oidc_start(self, query: dict[str, list[str]]) -> None:
            """GET /api/v1/sign-in/oidc/start: begin a sign-in with the identity provider, or (with ``check``) say whether the sign-in page shows its button.  No sign-in is needed."""
            if "check" in query:
                if query["check"][0] != "true":
                    raise IntentInvalid("check is 'true' when present.")
                self._json(intents.oidc_public())  # type: ignore[union-attr]
                return
            hints = (self.headers.get("Origin"), self.headers.get("Referer"), self.headers.get("X-ForgeCommand-Dashboard"))   # (the gateway rewrites Host, so the page says where it is)
            self._json(intents.oidc_start(self._client(), hints, self.headers.get("X-ForgeCommand-Sign-In-Binding"), extra_origins=origins_held.current()))  # type: ignore[union-attr]

        def _signed_in(self, *, emergency_ok: bool = False) -> Principal:
            """Authenticate, and count the visit when it is a new one (sign-in activity).  F-058: a valid token is never held up by a wait; only a request
            whose credential is refused is told to wait when its address owes one (a request with no credential is simply refused).  An emergency session (opened with a
            one-time link) is accepted only where the caller says so: the two admin reads and the admin changes, nothing else."""
            try:
                principal = resolve_principal(self)  # type: ignore[misc]
            except IntentAuthenticationError as refused:
                if self._presented_credential() is not None and not isinstance(refused, IntentSessionEnded):
                    self._sign_in_wait()
                raise
            if principal.auth_method == "emergency":
                if not emergency_ok:
                    raise IntentForbidden("The emergency administrator can use the Admin page only. Nothing was done.")
                return principal
            if intents is not None:
                intents.note_request(principal, self._source() if principal.auth_method == "token" else None)
            return principal

        # FC-37.5a3: the signed-in reads (D-022) and every other GET data answer, one method for each handler name that a row of routes.py gives (`_read_` and the name after its colon;
        # `project:` rows share `_read_project`).  Dispatch has already decided the path, the credential, the scope and the options, so a method only answers.  Each takes the
        # path, the route (the path without /api/v1/), the principal and the parsed query; the first and last are unused by most.
        def _read_not_found(self, _path: str, _route: str, _principal: Principal | None, query: dict[str, list[str]]) -> None:
            # A task's capabilities are served only to a signed-in dashboard, never from a listener with no sign-in; the limit and offset are read first, as every projection does.
            _integer(query, "limit", 50)
            _integer(query, "offset", 0)
            self._json({"schema_version": "1.0", "error": "not_found", "message": "The requested resource is unavailable."}, HTTPStatus.NOT_FOUND)

        def _read_oidc_start(self, _path: str, _route: str, _principal: Principal | None, query: dict[str, list[str]]) -> None:
            self._oidc_start(query)

        def _read_document_get(self, path: str, _route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            self._document_get(path, principal)  # type: ignore[arg-type]

        def _read_activity_get(self, path: str, _route: str, principal: Principal | None, query: dict[str, list[str]]) -> None:
            self._activity_get(path, principal, query)  # type: ignore[arg-type]

        def _read_emergency_get(self, path: str, _route: str, _principal: Principal | None, _query: dict[str, list[str]]) -> None:
            self._emergency_get(path)

        def _read_precondition(self, _path: str, _route: str, principal: Principal | None, query: dict[str, list[str]]) -> None:
            # FR-08: read-only; lets a client bind a human decision to the exact state it reviewed.
            if intents is None or "type" not in query or "target" not in query:
                raise IntentInvalid("Pass ?type=<intent type>&target=<target>.")
            params = precondition_params(query)
            try:
                self._json(intents.precondition(query["type"][0], query["target"][0], params, principal=principal))
            except IntentError:
                raise
            except ConductorError as exc:
                raise IntentInvalid(f"The target's current state could not be read: {str(exc)[:200]}") from exc

        def _read_contract(self, _path: str, _route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            if self._contract_accepted(principal):      # FC-21.3: the contract versions this controller speaks (no job data)
                self._json(contract_document())

        def _read_job_read(self, _path: str, route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            self._job_read(JOB_ROUTE.fullmatch(route), principal)  # type: ignore[arg-type]      # FC-21.2: one job and its result, under their own prefix (the list route "jobs" is the operator's)

        def _read_project(self, name: str, route: str, principal: Principal | None, query: dict[str, list[str]]) -> None:
            """The query layer's projections.  D-033: with accounts in use, the raw feeds that list everyone's work by name are for administrators; the Status snapshot, the capacity view and
            the timeline describe other people's work only as "a task in a project not shared with you"."""
            if name in plain_projections:      # FC-26: the counts only, with no option and no reader
                if name == "health" and authenticated and intents is not None and principal is not None and "read" in principal.scopes:
                    self._json(queries.project(name, reading=intents.reading(principal)))      # PX-11 P4 S4 (D-126): a signed-in reader also gets the reader-ceiling event; the hub's token (no read scope) does not
                    return
                self._json(queries.project(name))
                return
            limit = _integer(query, "limit", 50)
            offset = _integer(query, "offset", 0)
            after = _integer(query, "after", 0)
            reading = None
            if authenticated and intents is not None and principal is not None:
                reading = intents.reading(principal)
                if not reading.sees_all and visibility.route_is_admin_only(route):
                    raise IntentForbidden(visibility.ADMIN_ONLY_WORDS)
            elif not authenticated and queries.accounts_in_use():
                if visibility.route_is_admin_only(route):
                    raise IntentForbidden(visibility.loopback_admin_only_words(visibility.signed_in_address(Path(database_path).parent)))      # P1-02: no sign-in here, so once accounts exist the administrators' feeds need the signed-in listener
                reading = visibility.NOBODY      # M6-AUTH: and every other answer is a reader who may read no project and is no administrator (no work names, no sign-in activity)
            result = projections[name](name, route, limit, offset, after, reading, query)
            # ECO-D-231: on a listener with sign-in an administrator's read of one task also carries ``detail``, file locations included.  The reader is judged from this request's
            # principal with Viewer.admin: Reading has only admin_view, which a person's device also has before the first account.  It is added after the summary is built, so an
            # unknown task and every other reader are answered as before.
            if name == "tasks/id" and intents is not None and principal is not None and visibility.signed_in(reading) and intents.viewer(principal).admin:
                result["detail"] = _task_detail_or_unavailable(intents, unquote(route.split("/", 1)[1]))
            self._json(result)

        @_unavailable_as_json
        def _read_admin(self, _path: str, route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            self._admin_read(route, principal)  # type: ignore[arg-type]

        @_unavailable_as_json
        def _read_work_project_read(self, _path: str, route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            self._work_project_read(_WORK_PROJECT_ROUTE.fullmatch(route), principal, route)  # type: ignore[arg-type]      # FC-30: work projects and their conversation

        @_unavailable_as_json
        def _read_requests_read(self, _path: str, route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            self._requests_read(route, principal)

        @_unavailable_as_json
        def _read_session(self, _path: str, _route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            self._json(intents.session(principal))  # type: ignore[union-attr,arg-type]

        @_unavailable_as_json
        def _read_account(self, _path: str, _route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            self._json(intents.account_view(principal))  # type: ignore[union-attr,arg-type]   # D-035: the person's own sign-in facts (never a credential)

        @_unavailable_as_json
        def _read_attention(self, _path: str, _route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            self._json(intents.attention_view(principal))  # type: ignore[union-attr,arg-type]

        @_unavailable_as_json
        def _read_work_plans(self, _path: str, _route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            self._json({"schema_version": "1.0", "plans": intents.work_plans.list(intents.viewer(principal))})  # type: ignore[union-attr,arg-type]

        @_unavailable_as_json
        def _read_skill_offers(self, _path: str, _route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            self._json(intents.skill_offers(principal))  # type: ignore[union-attr,arg-type]   # FC-25.2: the agent-created skills waiting for an operator, derived now

        @_unavailable_as_json
        def _read_skills_registry(self, _path: str, _route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            self._json(intents.skills_registry(principal))  # type: ignore[union-attr,arg-type]   # FC-25.2: the registry and its script approvals, for an operator's skills page

        @_unavailable_as_json
        def _read_docs_index(self, _path: str, _route: str, _principal: Principal | None, _query: dict[str, list[str]]) -> None:
            from . import docs_api
            self._json(docs_api.index(intents.db))  # type: ignore[union-attr]   # FC-40.1b2: the user documents, read only

        @_unavailable_as_json
        def _read_docs_sync_last(self, _path: str, _route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            self._json(intents.docs_sync_last(principal))  # type: ignore[union-attr,arg-type]   # FC-40.1c4b: the last sync's log (the docs:write scope is checked inside)

        @_unavailable_as_json
        def _read_docs_document(self, _path: str, route: str, _principal: Principal | None, _query: dict[str, list[str]]) -> None:
            from . import docs_api
            found = docs_api.document(intents.db, route.split("/", 1)[1])  # type: ignore[union-attr]
            if found is None:
                raise IntentNotFound("There is no document with that id. Open the Docs page for the list.")
            self._json(found)

        @_unavailable_as_json
        def _read_docs_image(self, path: str, _route: str, _principal: Principal | None, _query: dict[str, list[str]]) -> None:
            # RC-DOCS-READER (DOC-19): only a checked name, directly in the images folder of the documents source in use, never a link; the type comes from the name, never sniffed.
            from . import user_docs
            name = path[len("/docs/images/"):] if path.startswith("/docs/images/") else ""
            full = user_docs.image_file(user_docs.docs_source()[1], name)
            try:
                data = full.read_bytes() if full is not None else None
            except OSError:
                data = None
            if data is None:
                raise IntentNotFound("There is no image with that name. Open the Docs page for the documents.")
            kind = {"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "webp": "image/webp"}[name.rsplit(".", 1)[1]]
            self._send(HTTPStatus.OK, data, kind, cache="no-store", extra={"X-Content-Type-Options": "nosniff"})

        @_unavailable_as_json
        def _read_environment_repositories(self, _path: str, _route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            self._json(intents.environment_repositories(principal))  # type: ignore[union-attr,arg-type]   # FC-PX-9 D7c: the registered repositories and whether each checkout can be drafted now (ids and plain words, no path)

        @_unavailable_as_json
        def _read_adapters(self, _path: str, _route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            self._json(intents.adapters_view(principal))  # type: ignore[union-attr,arg-type]   # PX-1f: the registered adapters, their state and who changed it, and what serves each role (reading only)

        @_unavailable_as_json
        def _read_adapter_enable_plan(self, _path: str, route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            adapter_id = unquote(route[len("adapters/"):-len("/enable-plan")])
            self._json(intents.adapter_enable_plan(principal, adapter_id, self._adapter_plan_options()))  # type: ignore[union-attr,arg-type]   # PX-1f: the enablement plan and its digest (reading only)

        @_unavailable_as_json
        def _read_adapter_restart_plan(self, _path: str, route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            adapter_id = unquote(route[len("adapters/"):-len("/restart-plan")])
            self._json(intents.adapter_restart_plan(principal, adapter_id, self._adapter_plan_options()))  # type: ignore[union-attr,arg-type]   # the restart plan and its digest (reading only)

        def _adapter_plan_options(self) -> dict[str, str]:
            raw = urlsplit(self.path).query
            query = parse_qs(raw, keep_blank_values=True, strict_parsing=True) if raw else {}
            if any(len(values) != 1 for values in query.values()):
                raise IntentInvalid("Give benchmark_run_id once, or leave it out.")
            return {key: values[0] for key, values in query.items()}

        @_unavailable_as_json
        def _read_key_names(self, _path: str, _route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            self._json(intents.key_names(principal))  # type: ignore[union-attr,arg-type]   # FC-25.2: the names and allowed hosts of stored API keys, for an operator setting up a connection (never a value)

        @_unavailable_as_json
        def _read_capabilities_projects(self, _path: str, _route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            self._json(intents.capabilities_projects(principal))  # type: ignore[union-attr,arg-type]   # FC-20.6: the projects this reader may read that have skills or tool connections of their own

        @_unavailable_as_json
        def _read_folder_check(self, _path: str, _route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            query = parse_qs(urlsplit(self.path).query, keep_blank_values=True, strict_parsing=True) if urlsplit(self.path).query else {}
            self._json({"schema_version": "1.0", "check": intents.folder_check(principal, {key: values[0] for key, values in query.items()})})  # type: ignore[union-attr,arg-type]   # FC-37.13c2a: what importing a typed folder would take (read only)

        @_unavailable_as_json
        def _read_project_add_plan(self, _path: str, _route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            query = parse_qs(urlsplit(self.path).query, keep_blank_values=True, strict_parsing=True) if urlsplit(self.path).query else {}
            self._json(intents.project_add_plan(principal, {key: values[0] for key, values in query.items()}))  # type: ignore[union-attr,arg-type]   # FC-M2P2-PX1h-2c: the plan project.add would check (read only, rate-limited)

        @_unavailable_as_json
        def _read_capabilities_deployment(self, _path: str, _route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            self._json(intents.capabilities_deployment(principal))  # type: ignore[union-attr,arg-type]   # FC-31.3: the capability registry C9 (no option; files, images, parsers, cloud, adapters, skills)

        @_unavailable_as_json
        def _read_agent_map(self, _path: str, _route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            query = parse_qs(urlsplit(self.path).query, keep_blank_values=True, strict_parsing=True) if urlsplit(self.path).query else {}
            if any(len(values) != 1 for values in query.values()):
                raise IntentInvalid("Give each option of the agent map once: filter, since, project and schema.")
            self._json(intents.agent_map(principal, {key: values[0] for key, values in query.items()}))  # type: ignore[union-attr,arg-type]   # FC-22.1: who is doing what, as much as this reader may see

        @_unavailable_as_json
        def _read_ui_layout(self, _path: str, _route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            query = parse_qs(urlsplit(self.path).query, keep_blank_values=True, strict_parsing=True) if urlsplit(self.path).query else {}
            if any(len(values) != 1 for values in query.values()):
                raise IntentInvalid("Give each option of the layout read once: page and project.")
            self._json(intents.ui_layout(principal, {key: values[0] for key, values in query.items()}))  # type: ignore[union-attr,arg-type]   # FC-22.2: the reader's own saved arrangement of a page

        @_unavailable_as_json
        def _read_job_lists(self, _path: str, _route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            self._json({"schema_version": "1.0", "jobs": intents.jobs_view(principal)})  # type: ignore[union-attr,arg-type]   # Stage 17b.1: the operator's "Jobs and their model lists" card; null for everyone else

        @_unavailable_as_json
        def _read_fleet_requalify(self, _path: str, _route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            query = parse_qs(urlsplit(self.path).query, keep_blank_values=True, strict_parsing=True) if urlsplit(self.path).query else {}
            wanted = query.get("agent_tool")
            if wanted is not None and wanted != ["1"]:
                raise IntentInvalid("Give agent_tool once, as agent_tool=1, to include the agent tool state; leave it out for the plain answer.")
            answer = intents.requalifier.snapshot()  # type: ignore[union-attr]  # D-029: whether one button can renew the qualification, and the current job
            if wanted:   # FC-48g1: active / candidate / previous agent tool, read-only; only when asked, because it hashes the configured tool
                answer["agent_tool"] = _agent_tool_view(intents.requalifier.controller())  # type: ignore[union-attr]
                if isinstance(answer["agent_tool"], dict):   # FC-48f6: whether a new copy can be qualified on a Fleet whose models are all current
                    try:
                        answer["agent_tool"]["candidate_eligibility"] = intents.requalifier.candidate_eligibility()  # type: ignore[union-attr]
                    except Exception:  # noqa: BLE001 - unknown is "no": the button stays hidden
                        LOG.warning("the agent tool candidate eligibility could not be read")
            # R21: the steps to restore a model server name files and containers, so only an administrator on a device that can hold or release a model for a change is sent them
            seen = None if principal is None else intents.session(principal)  # type: ignore[union-attr]
            if seen is not None and seen["admin"] and {"fleet.prepare_change", "fleet.release_hold"} & set(seen["actions"]):
                guides = _restore_guides(intents.requalifier)  # type: ignore[union-attr]
                if guides:
                    answer["restore_guides"] = guides
            self._json(answer)

        @_unavailable_as_json
        def _read_change_set(self, _path: str, route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            set_id = route.split("/", 1)[1]   # Stage 17b.3b: a set of work across a group's repositories, its state in words and what this reader may decide
            if not _SET_ID.fullmatch(set_id):
                raise IntentInvalid("A set id looks like set-0123456789abcdef.")
            self._json({"schema_version": "1.0", "set": intents.requests.change_sets().show(set_id, viewer=intents.viewer(principal))})  # type: ignore[union-attr,arg-type]

        @_unavailable_as_json
        def _read_work_plan(self, _path: str, route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            plan_id = route.split("/", 1)[1]
            if not _PLAN_ID.fullmatch(plan_id):
                raise IntentInvalid("A work plan id looks like wp-0123456789abcdef.")
            self._json({"schema_version": "1.0", "plan": intents.work_plans.get(plan_id, intents.viewer(principal))})  # type: ignore[union-attr,arg-type]

        @_unavailable_as_json
        def _read_task_capabilities(self, _path: str, route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            task_id = unquote(route[len("tasks/"):-len("/capabilities")])
            if not _TASK_ID.fullmatch(task_id):
                raise IntentInvalid("That is not a task id.")
            self._json(intents.task_capabilities(principal, task_id))  # type: ignore[union-attr,arg-type]   # FC-20.6: only the frozen skills and connections of the latest attempt

        @_unavailable_as_json
        def _read_task_publication_plan(self, _path: str, route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            task_id = unquote(route[len("tasks/"):-len("/publication-plan")])
            if not _TASK_ID.fullmatch(task_id):
                raise IntentInvalid("That is not a task id.")
            raw = urlsplit(self.path).query
            query = parse_qs(raw, keep_blank_values=True, strict_parsing=True) if raw else {}
            if any(len(values) != 1 for values in query.values()):
                raise IntentInvalid("Give ref and expected_ref_sha once each.")
            self._json(intents.publication_plan(principal, task_id, {key: values[0] for key, values in query.items()}))  # type: ignore[union-attr,arg-type]   # PX-1g: the plan to check before a local publication approval (reading only)

        @_unavailable_as_json
        def _read_task_diff(self, _path: str, route: str, principal: Principal | None, _query: dict[str, list[str]]) -> None:
            task_id = unquote(route[len("tasks/"):-len("/diff")])
            if not _TASK_ID.fullmatch(task_id):
                raise IntentInvalid("That is not a task id.")
            intents.check_task_readable(principal, task_id)  # type: ignore[union-attr,arg-type]
            self._json(intents.review_diff(task_id))  # type: ignore[union-attr]

        def _work_project_read(self, match: re.Match[str] | None, principal: Principal, route: str) -> None:
            """FC-30: the work project reads.  Every one is a read snapshot (nothing is written), judged by the reader's membership; a project the reader may not know answers like a missing one."""
            raw = urlsplit(self.path).query
            query = parse_qs(raw, keep_blank_values=True, strict_parsing=True) if raw else {}
            if any(len(values) != 1 for values in query.values()):
                raise IntentInvalid("Give each option of this read once.")
            options = {key: values[0] for key, values in query.items()}
            if match is None:      # the reader's decisions across projects, and the reader's own preferences
                self._json(intents.decisions_view(principal, options) if route == "decisions" else intents.preferences_view(principal, options))  # type: ignore[union-attr]
                return
            project, tail = match.group(1), match.group(2)
            if project is None:
                self._json(intents.work_projects_view(principal, options))  # type: ignore[union-attr]
            elif tail is None:
                if options:
                    raise IntentInvalid("Reading one project takes no options.")
                self._json(intents.work_project_view(principal, project))  # type: ignore[union-attr]
            elif tail == "instructions":
                self._json(intents.work_project_instructions(principal, project, options))  # type: ignore[union-attr]
            elif tail == "messages":
                self._json(intents.work_project_messages(principal, project, options))  # type: ignore[union-attr]
            elif tail == "activity":
                self._json(intents.work_project_activity(principal, project, options))  # type: ignore[union-attr]      # FC-31.3: the agents working on the project's tasks (option: detail)
            elif tail == "grants":
                self._json(intents.work_project_grants(principal, project, options))  # type: ignore[union-attr]      # FC-32.2: the directories agents of the project may read (live and revoked)
            else:
                self._json(intents.work_project_search(principal, project, options))  # type: ignore[union-attr]

        def _admin_read(self, route: str, principal: Principal) -> None:
            """The admin page's data (Stage 17a.2): the overview and the preview of one change.  Both need an administrator with a live admin session (or the
            workstation, or the emergency admin); the answer is never cached and holds no token, hash or secret."""
            query = parse_qs(urlsplit(self.path).query, keep_blank_values=True, strict_parsing=True) if urlsplit(self.path).query else {}
            if route == "admin/overview":
                if query:
                    raise ConductorError("unsupported query parameter")
                self._json(intents.admin_overview(principal))  # type: ignore[union-attr]
            elif route == "admin/preview":
                if set(query) - {"type", "target", "params"} or not {"type", "target"} <= set(query):
                    raise IntentInvalid("Ask for a preview with ?type=<admin change>&target=<target>&params=<JSON, optional>.")
                if query["type"][0] in SENSITIVE_INTENTS:
                    raise IntentInvalid(SENSITIVE_GET_WORDS)      # (P8-04 b1b: a check's program is never read from a web address; refused before any parameter is looked at)
                raw = query.get("params", ["{}"])[0]
                if len(raw) > 2048:
                    raise IntentInvalid("The preview's params are too long.")
                params = _request_json(raw, "The preview's params are not valid JSON.", refusal=IntentInvalid)
                if not isinstance(params, dict):
                    raise IntentInvalid("The preview's params must be a JSON object.")
                self._json(intents.preview(principal, query["type"][0], query["target"][0], params))  # type: ignore[union-attr]
            elif (tools := re.fullmatch(r"admin/connections/([^/]+)/tools", route)) is not None:      # PX-8a1: the full accepted-tool list of one connection
                if query:
                    raise ConductorError("unsupported query parameter")
                shown = intents.admin_connection_tools(principal, unquote(tools.group(1)))  # type: ignore[union-attr]
                if shown is None:
                    self._json({"schema_version": "1.0", "error": "not_found", "message": "The requested resource is unavailable."}, HTTPStatus.NOT_FOUND)
                else:
                    self._json(shown)
            else:
                self._json({"schema_version": "1.0", "error": "not_found", "message": "The requested resource is unavailable."}, HTTPStatus.NOT_FOUND)

        @_unavailable_as_json
        def _admin_preview_body(self, principal: Principal) -> None:
            """POSTM2-P12-08d: the body of ``POST /api/v1/admin/preview``, {"intent_type", "target", "params"}: the same preview as the GET form (``intents.preview``, the same admin authority and
            the same words), for a change whose params do not fit in an address.  Read-only.  The body is read with the intents entry's limit; the params are never logged or echoed."""
            data = self._json_body(MAX_NETWORK_BODY_BYTES)
            if not isinstance(data, dict) or set(data) - {"intent_type", "target", "params"} or not {"intent_type", "target"} <= set(data):
                raise IntentInvalid('Ask for a preview with {"intent_type": "<admin change>", "target": "<target>", "params": {optional JSON object}}.')
            intent_type, target, params = data["intent_type"], data["target"], data.get("params", {})
            if not isinstance(intent_type, str) or not isinstance(target, str):
                raise IntentInvalid("The preview's intent_type and target must be text.")
            if not isinstance(params, dict):
                raise IntentInvalid("The preview's params must be a JSON object.")
            self._json(intents.preview(principal, intent_type, target, params))  # type: ignore[union-attr]

        def _admin_preview_post(self, _path: str) -> None:
            """POST /api/v1/admin/preview on a signed-in listener: the GET form's checks (Host, Origin, a credential with the read scope, or an emergency session made with a one-time link), then the body."""
            self._host_check()
            self._origin_check()
            principal = self._signed_in(emergency_ok=True)      # authenticate before the body is read
            if "read" not in principal.scopes:
                raise IntentForbidden(HUB_ONLY_WORDS if "hub:read" in principal.scopes else "Your credentials do not include the 'read' scope.")
            self._admin_preview_body(principal)

        # ---- the emergency administrator, on the loopback listener only (D-028 addendum)
        def _emergency_guard(self) -> None:
            """Only a browser on this machine, asking for itself: not a proxy, not another machine, not another Host name."""
            address = getattr(self, "client_address", None)
            peer = str(address[0]) if address else ""
            shown = port          # the port this listener was configured with (an ephemeral bind in a test would otherwise change every refusal's text)
            bound = getattr(getattr(self, "server", None), "server_address", None)
            number = int(bound[1]) if bound else port
            if peer not in {"127.0.0.1", "::1"}:
                raise IntentForbidden(f"The emergency administrator can be used only from a browser on the workstation itself. Open http://127.0.0.1:{shown}/admin there. Nothing was done.")
            for name in self.headers.keys():
                lowered = name.lower()
                if lowered in _FORWARDING_HEADERS or lowered.startswith("x-forwarded-"):
                    raise IntentForbidden("This request was forwarded by a proxy, and the emergency administrator is never available through one. "
                                          f"Open the page directly on the workstation at http://127.0.0.1:{shown}/admin. Nothing was done.")
            if (self.headers.get("Host") or "").strip().lower() not in {f"127.0.0.1:{number}", f"localhost:{number}"}:
                raise IntentForbidden("The emergency administrator answers only to the workstation's own loopback address (127.0.0.1 or localhost). "
                                      f"Open the address exactly as http://127.0.0.1:{shown}/admin on the workstation. Nothing was done.")

        def _emergency_principal(self) -> Principal:
            principal = intents.emergency_principal(self.headers.get(EMERGENCY_SESSION_HEADER))  # type: ignore[union-attr]
            if principal is None:
                raise IntentAuthenticationError("There is no emergency admin session. Sign in with the emergency passphrase (it is spent after one use, and a session ends after 15 idle minutes).")
            return principal

        def _emergency_get(self, path: str) -> None:
            self._emergency_guard()
            route = path.removeprefix("/api/v1/")
            if route == "admin/emergency/state":
                status = intents.emergency.status()  # type: ignore[union-attr]   # facts only; no hash, no secret
                self._json({"schema_version": "1.0", "emergency": {"set_up": status["set_up"], "spent": status["spent"]}})
                return
            principal = self._emergency_principal()
            if route not in {"admin/overview", "admin/preview"}:
                self._json({"schema_version": "1.0", "error": "not_found", "message": "The requested resource is unavailable."}, HTTPStatus.NOT_FOUND)
                return
            self._admin_read(route, principal)

        def _json_body(self, limit: int) -> Any:
            if self.headers.get("Transfer-Encoding") or self.headers.get("Upgrade"):
                raise IntentRequestInvalid("Chunked or upgraded requests are not supported; send Content-Length and a JSON body.")
            if not (self.headers.get("Content-Type") or "").lower().startswith("application/json"):
                raise IntentRequestInvalid("Send the request as application/json.")
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError as exc:
                raise IntentRequestInvalid("Content-Length is required.") from exc
            if length > limit:
                raise IntentTooLarge(f"The request is {length} bytes, more than the {limit} bytes this entry accepts, so nothing was done.")
            if length < 2:
                raise IntentRequestInvalid("The request body must be JSON.")
            body = self._read_body(length)
            self._request_received()
            self.connection.settimeout(HANDLER_TIMEOUT_SECONDS)
            return _request_json(body, "The request body is not valid JSON.")

        def _redeem_link(self, *, address: str) -> dict[str, Any]:
            """POST /api/v1/sign-in/emergency-link: spend a one-time emergency sign-in link (issued only at the command line inside the controller's environment).  The body is
            {"link": "..."} (at most 2048 bytes); the link is never logged, audited or echoed, and every refusal is the same."""
            data = self._json_body(MAX_EMERGENCY_BODY_BYTES)
            link = data.get("link") if isinstance(data, dict) and set(data) == {"link"} else None
            if not isinstance(link, str):
                raise IntentInvalid('Send {"link": "..."} as JSON.')
            result = intents.emergency_link_redeem(link, address=address)  # type: ignore[union-attr]
            return {"schema_version": "1.0", "session": result["session"], "idle_limit_seconds": result["idle_seconds"],
                    "message": "Signed in as the emergency administrator with a one-time link. This session ends after 15 minutes without a request, or after an hour, and can change admin settings only. "
                               "Ask an administrator to acknowledge this use (forgecommand admin emergency acknowledge)."}

        def _emergency_post(self) -> None:
            """The loopback listener's two writes: sign in with the emergency passphrase, and make admin changes with the session that returns."""
            row = served("POST", urlsplit(self.path).path.rstrip("/"))
            if row is None or len(self.path) > 4096:      # any other path is 405 here, with no credential asked (FC-37.5 Decision 3)
                self._method_not_allowed()
                return
            try:
                self._emergency_guard()
                self._origin_check()
                if row.pattern == routes.EMERGENCY_LINK_PATH:
                    self._json(self._redeem_link(address="127.0.0.1"))
                    return
                if row.floor == "emergency_guard":      # the sign-in with the emergency passphrase; the other row needs the session it returns
                    data = self._json_body(MAX_EMERGENCY_BODY_BYTES)
                    passphrase = data.get("passphrase") if isinstance(data, dict) and set(data) == {"passphrase"} else None
                    if not isinstance(passphrase, str):
                        raise IntentInvalid('Send {"passphrase": "..."} as JSON.')
                    result = intents.emergency_sign_in(passphrase, address="127.0.0.1")  # type: ignore[union-attr]   # the wait is checked and the passphrase verified under one lock
                    self._json({"schema_version": "1.0", "session": result["session"], "idle_limit_seconds": result["idle_seconds"],
                                "message": "Signed in as the emergency administrator. The passphrase is now spent: set a new one on the workstation (forgecommand admin emergency rotate) before the next use. "
                                           "This session ends after 15 minutes without a request."})
                    return
                principal = self._emergency_principal()
                if row.pattern == STEP_UP_PATH:      # R-b1b-R2 S2: the emergency administrator cannot step up; the answer names the workstation command at this stage too, and no proof is ever issued
                    raise IntentForbidden(step_up_module.emergency_refusal(step_up_module.purpose_of(self._json_body(MAX_SIGN_IN_BODY_BYTES))))
                if row.pattern == routes.PREVIEW_PATH:      # the preview of an admin change (the GET form's twin), read-only
                    self._admin_preview_body(principal)
                    return
                envelope = self._json_body(MAX_NETWORK_BODY_BYTES)
                spec = intents.specs.get(envelope.get("intent_type")) if isinstance(envelope, dict) and isinstance(envelope.get("intent_type"), str) else None  # type: ignore[union-attr]
                if spec is None or not spec.admin:
                    raise IntentForbidden("The emergency administrator can make admin changes only (the ones on the admin page). Nothing was done.")
                outcome = intents.submit(principal, envelope, source="127.0.0.1 (emergency admin)")  # type: ignore[union-attr]
                self._json(outcome, HTTPStatus.OK if outcome["outcome"] == "SUCCEEDED" else HTTPStatus.UNPROCESSABLE_ENTITY)
            except IntentError as exc:
                self._intent_error(exc)
            except PEER_GONE_ERRORS as exc:
                self._went_away(exc)
            except Exception:
                LOG.exception("emergency admin request failed")
                self._json({"schema_version": "1.0", "error": "internal_error", "message": "The controller could not handle this request; nothing was reported as done."}, HTTPStatus.INTERNAL_SERVER_ERROR)

        @staticmethod
        def _named(view: dict[str, Any], principal: Principal | None) -> dict[str, Any]:
            """Which device asked (and cleared) is shown to a person's device; a service or automation token sees the request without device names."""
            if principal is not None and principal.is_human:
                return view
            return {key: value for key, value in view.items() if key not in {"asked_by", "cleared_by"}}

        def _contract_accepted(self, principal: Principal | None) -> bool:
            """FC-21.3 (D-061): the optional ``?contract_version=`` of a job read (the one query parameter these routes take; its shape was checked with every other query).  Answers 400
            ``unsupported_contract_version`` and returns False (True when the version is accepted) for a version the controller does not speak, before anything about the job is looked at."""
            values = parse_qs(urlsplit(self.path).query, keep_blank_values=True).get(CONTRACT_PARAMETER)
            refusal = contract_version_refusal(values[0]) if values else None
            if refusal is None:
                return True
            self._json({"schema_version": "1.0", "error": UNSUPPORTED_CONTRACT_VERSION, "message": refusal}, HTTPStatus.BAD_REQUEST)
            return False

        def _job_read(self, match: "re.Match[str]", principal: Principal | None) -> None:
            """GET /api/v1/external-jobs/{job_id} and /result (FC-21.2): the job's principal, a person who may read what its target covers, or an administrator; anyone else is told it is not known (so its existence is not shown)."""
            if not self._contract_accepted(principal):
                return
            jobs = intents.external_jobs  # type: ignore[union-attr]
            job = jobs.job_row(match.group(1))
            allowed = False
            try:
                allowed = job is not None and principal is not None and jobs.can_read(job, principal.principal_id, principal.is_human, intents.viewer(principal))  # type: ignore[union-attr]
            except ConductorError:
                allowed = False
            if not allowed:
                self._json({"schema_version": "1.0", "error": "not_found", "message": "That job is not known to you. Check the job id."}, HTTPStatus.NOT_FOUND)
                return
            if match.group(2) == FILES_SUFFIX:
                self._job_file(jobs, match.group(1))
                return
            self._json(jobs.result_packet(match.group(1)) if match.group(2) else jobs.job_view(match.group(1)))

        def _job_file(self, jobs: Any, job_id: str) -> None:
            """GET /api/v1/external-jobs/{job_id}/files?commit=&path= (FC-21.4, B1): the bytes of one file the job produced, read from Git and served only when the (commit, path) pair is among this job's
            own ``file`` artifacts (the caller was already checked like any job read).  Anything else is 404 ``not_found``, which never says whether the path exists; a file over 10 MiB is 413.  The
            ``X-Content-SHA256`` header is the digest of the body and equals the artifact's ``sha256``."""
            query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
            if any(name not in query for name in FILE_PARAMETERS):
                self._json({"schema_version": "1.0", "error": "invalid_request", "message": "Name the file with ?commit=<commit>&path=<path>, as the fetch link of a file artifact in the job's result does."}, HTTPStatus.BAD_REQUEST)
                return
            try:
                data, digest = jobs.fetch_file(job_id, query["commit"][0], query["path"][0])
            except FileNotListed:
                self._json({"schema_version": "1.0", "error": "not_found", "message": "That file is not one of this job's produced files. Use the fetch link of a file artifact in the job's result."}, HTTPStatus.NOT_FOUND)
                return
            except FileTooLarge as large:
                self._json({"schema_version": "1.0", "error": "too_large", "message": str(large)}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                return
            except (ConductorError, OSError, subprocess.SubprocessError):
                self._json({"schema_version": "1.0", "error": "internal_error", "message": "The file could not be read from the repository, so nothing was sent. Try again; if it keeps failing, check the controller with: forgecommand doctor"},
                           HTTPStatus.INTERNAL_SERVER_ERROR)
                return
            self._send(HTTPStatus.OK, data, "application/octet-stream", extra={"X-Content-SHA256": digest})

        def _requests_read(self, route: str, principal: Principal | None) -> None:
            """The request routes (D-023): the list, one request, its review page data, and a page of its diff.  Read scope only."""
            flow = intents.requests  # type: ignore[union-attr]
            viewer = intents.viewer(principal)  # type: ignore[union-attr,arg-type]   # D-033: only what this reader may read
            parts = route.split("/")
            if route == "requests":
                # D-032: every request from every device; cleared ones are hidden unless ?cleared=1 (and then only they are shown).
                query = parse_qs(urlsplit(self.path).query, keep_blank_values=True, strict_parsing=True)
                if set(query) - {"cleared", "waiting"} or any(len(values) != 1 for values in query.values()) or query.get("cleared", ["0"])[0] not in {"0", "1"}:
                    raise IntentInvalid("The only options for the request list are ?cleared=1 (show only cleared requests), ?cleared=0, and ?waiting=review (only requests waiting for your review).")
                if "waiting" in query:
                    if query["waiting"][0] != "review":
                        self._json({"schema_version": "1.0", "error": "invalid_option", "message": "?waiting accepts only review (the requests waiting for your review)."}, HTTPStatus.UNPROCESSABLE_ENTITY)
                        return
                    if query.get("cleared", ["0"])[0] == "1":
                        self._json({"schema_version": "1.0", "error": "invalid_option", "message": "?waiting=review lists requests that are not cleared, so it cannot be combined with ?cleared=1. Ask for one or the other."}, HTTPStatus.UNPROCESSABLE_ENTITY)
                        return
                    waiting, more = flow.list_waiting_review(viewer=viewer)
                    self._json({"schema_version": "1.0", "cleared": False, "waiting": "review", "more": more, "requests": [self._named(view, principal) for view in waiting]})
                    return
                listed = flow.list(cleared=query.get("cleared", ["0"])[0] == "1", viewer=viewer)
                self._json({"schema_version": "1.0", "cleared": bool(query.get("cleared", ["0"])[0] == "1"), "requests": [self._named(view, principal) for view in listed]})
            elif len(parts) == 2:
                self._json({"schema_version": "1.0", "request": self._named(flow.get(parts[1], viewer), principal)})
            elif parts[2] == "review":
                self._json(flow.review(parts[1], service=intents, viewer=viewer, principal=principal))
            else:
                query = parse_qs(urlsplit(self.path).query, keep_blank_values=True, strict_parsing=True)
                if set(query) - {"task", "offset", "limit"} or any(len(values) != 1 for values in query.values()) or "task" not in query:
                    raise IntentInvalid("Ask for a diff with ?task=<task id>, and optionally offset and limit.")
                task_id = query["task"][0]
                if not _TASK_ID.fullmatch(task_id):
                    raise IntentInvalid("That is not a task id.")
                self._json({"schema_version": "1.0", **flow.diff(parts[1], task_id, offset=_integer(query, "offset", 0), limit=_integer(query, "limit", 400), service=intents, viewer=viewer)})

        def _source(self) -> str:
            """Where a request came from, for the audit trail: the peer, plus the address a local proxy says it forwarded for (a claim, so it is labelled)."""
            address = getattr(self, "client_address", None)
            peer = str(address[0]) if address else "unknown"
            client = resolve_client_address(peer, self._forwarded_for(), trusted_proxies)
            return f"{peer} (proxy says {client})" if client != peer else peer

        def _do_get(self) -> None:
            self._request_received()
            parsed = urlsplit(self.path)
            path = parsed.path.rstrip("/") or "/"      # the one place a trailing slash goes, before any lookup
            principal: Principal | None = None
            try:
                if len(self.path) > 4096:
                    raise ConductorError("request is too long")
                headers = getattr(self, "headers", None)
                if not authenticated:
                    peer = getattr(self, "client_address", ("127.0.0.1", 0))[0]
                    if peer != "127.0.0.1":
                        raise ConductorError("operator API is loopback-only")
                    # Unit tests invoke an unbound handler; a real HTTP request
                    # must use the exact configured loopback authority.
                    if headers is not None and headers.get("Host") not in ({f"{host}:{port}", f"localhost:{port}"} if emergency_enabled else {f"{host}:{port}"}):
                        raise ConductorError("invalid Host header")
                else:
                    self._host_check()
                    self._origin_check()
                    # The dashboard shell holds no data and must load before a token can be sent, so it is served without credentials (the small index of routes.py, exact paths and the
                    # three page patterns, with no data route in it); every other path, known or not, needs the read scope first, so an unknown path says nothing about whether it exists.
                    if not before_credential(path) and not path.startswith("/api/") and served("GET", path) is None and "text/html" in ((headers.get("Accept") if headers is not None else "") or ""):
                        self._send(HTTPStatus.NOT_FOUND, NOT_FOUND_PAGE, "text/html; charset=utf-8")      # (HO-WEB-01: a mistyped address in a browser is a page, never a raw refusal; a path nothing serves says nothing about what exists)
                        return
                    if not before_credential(path):
                        principal = self._signed_in(emergency_ok=path in EMERGENCY_LINK_READS)
                        if "read" not in principal.scopes:
                            if "hub:read" in principal.scopes and path in HUB_ROUTES:
                                pass      # FC-26: the hub's narrow token reads the counts-only activity summary and /health, and nothing else
                            elif "hub:read" in principal.scopes:
                                raise IntentForbidden(HUB_ONLY_WORDS)
                            else:
                                raise IntentForbidden("Your credentials do not include the 'read' scope.")
                if headers is not None and headers.get("Content-Length") not in (None, "0"):
                    raise ConductorError("GET and HEAD requests cannot include a body")
                if headers is not None and headers.get("Transfer-Encoding"):
                    raise ConductorError("request transfer framing is unsupported")
                if headers is not None and headers.get("Upgrade"):
                    raise ConductorError("protocol upgrades are unsupported")
                row = served("GET", path)
                # The sign-in page is opened with the identity provider's way back, which carries a code and a state: accepted and ignored here, never parsed strictly, and never logged.
                provider_return = row is not None and row.options == routes.SIGN_IN_PAGE_PARAMETERS
                query = parse_qs(parsed.query, keep_blank_values=True) if provider_return else parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True)
                if not provider_return and any(len(values) != 1 for values in query.values()):
                    raise ConductorError("duplicate query parameter")
                if row is None:      # FC-37.5 Decision 5: a path this listener does not serve answers 404 whatever its query
                    route = path.removeprefix("/api/v1/")
                    if authenticated and intents is not None and principal is not None and path.startswith("/api/v1/"):
                        # (as before the table: D-033, a reader who does not see all work is told the head of an administrators' feed is not theirs, whether or not the rest of the path exists)
                        if not intents.reading(principal).sees_all and visibility.route_is_admin_only(route):
                            raise IntentForbidden(visibility.ADMIN_ONLY_WORDS)
                    if self._wants_api_not_found_page():
                        self._send(HTTPStatus.NOT_FOUND, API_NOT_FOUND_PAGE, "text/html; charset=utf-8")
                        return
                    self._json({"schema_version": "1.0", "error": "not_found", "message": "The requested resource is unavailable."}, HTTPStatus.NOT_FOUND)
                    return
                if set(query) - row.options:  # type: ignore[operator]
                    raise ConductorError("unsupported query parameter")
                if row.handler == "REVIEW_NEEDS_SIGN_IN_PAGE" and "text/html" not in ((headers.get("Accept") or "") if headers is not None else ""):
                    self._json({"schema_version": "1.0", "error": "not_found", "message": "The requested resource is unavailable."}, HTTPStatus.NOT_FOUND)      # UX-11: a script keeps the JSON answer
                    return
                if row.kind in ("page", "asset"):
                    body, content_type, cache = _ROUTE_BODIES[row.handler]
                    if row.handler in _STATEMENT_PAGE_NAMES:
                        body = statement_page_body(body, visibility.signed_in_address(Path(database_path).parent))
                    self._send(HTTPStatus.OK, body, content_type, cache=cache)
                    return
                reads[row.handler](self, path, path.removeprefix("/api/v1/"), principal, query)
            except IntentError as exc:
                self._auth_failed(exc)
                self._intent_error(exc)
            except ConductorError as exc:
                message = str(exc)
                if message == "unknown resource":
                    status, code = HTTPStatus.NOT_FOUND, "not_found"
                elif "response exceeds bound" in message:
                    status, code = HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "response_too_large"
                elif "database" in message or "schema" in message or "deadline" in message:
                    status, code = HTTPStatus.SERVICE_UNAVAILABLE, "unavailable"
                else:
                    status, code = HTTPStatus.BAD_REQUEST, "invalid_request"
                self._json(
                    {"schema_version": "1.0", "error": code, "message": "The read-only dashboard request could not be completed."}, status,
                )
            except ValueError:
                self._json({"schema_version": "1.0", "error": "invalid_request", "message": "The request is not valid."}, HTTPStatus.BAD_REQUEST)
            except PEER_GONE_ERRORS as exc:     # a write outside _send met a closed client: the same quiet line, no 500 to the dead socket
                self._went_away(exc)
            except Exception:
                LOG.exception("operator API request failed path=%s", _without_query(self.path))
                self._json(
                    {"schema_version": "1.0", "error": "internal_error", "message": "The read-only dashboard is temporarily unavailable."},
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                )

        def do_GET(self) -> None:  # noqa: N802
            live = _ACTIVITY_ROUTE.fullmatch(urlsplit(self.path).path.rstrip("/"))
            if authenticated and live is not None and live.group(2) and not getattr(self, "_head_only", False):
                self._do_get()   # a live stream lives for minutes: it is counted by its own limits (see _activity_get), not by the ordinary request slots
                return
            shares = self._fair_shares()
            if shares is None:
                self._request_received()
                self._json({"schema_version": "1.0", "error": "unavailable"}, HTTPStatus.SERVICE_UNAVAILABLE)
                return
            try:
                if not request_slots.acquire(blocking=False):
                    self._request_received()
                    self._json({"schema_version": "1.0", "error": "unavailable"}, HTTPStatus.SERVICE_UNAVAILABLE)
                    return
                try:
                    self._do_get()
                finally:
                    request_slots.release()
            finally:
                fair_slots.leave(shares)

        def _fair_shares(self) -> list[tuple[str, int]] | None:
            """M6-AUTH: on a signed-in listener, take this request's place in its credential's share and its client's share of the request slots (waiting a short time for room),
            BEFORE a slot is taken: the credential is only named here (a digest of what was sent), never checked, so a request with no credential or a wrong one has its own small share
            and cannot hold the slots a signed-in person needs.  Returns the shares to give back, or None when a share stayed full (the answer is then 503, as for a full listener)."""
            if not authenticated:
                return []
            headers = getattr(self, "headers", None)
            presented = (headers.get("Authorization") or headers.get(EMERGENCY_SESSION_HEADER)) if headers is not None else None
            client = self._client()
            keys: list[tuple[str, int]] = []
            if isinstance(presented, str) and presented.strip():
                keys.append(("credential:" + hashlib.sha256(presented.strip().encode("utf-8", "replace")).hexdigest()[:24], REQUEST_SLOTS_PER_PRINCIPAL))
            else:
                keys += [("no-credential", REQUEST_SLOTS_WITHOUT_CREDENTIAL), ("no-credential:" + client, REQUEST_SLOTS_PER_PRINCIPAL)]
            if not shares_peer(client, trusted_proxies):
                keys.append(("client:" + client, REQUEST_SLOTS_PER_CLIENT))
            return keys if fair_slots.enter(keys, FAIR_SLOT_WAIT_SECONDS) else None

        def do_HEAD(self) -> None:  # noqa: N802
            self._head_only = True
            self.do_GET()

        def _method_not_allowed(self) -> None:
            self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
            self.send_header("Allow", "GET, HEAD, POST" if intents is not None and authenticated else "GET, HEAD")      # (the methods this listener serves; the loopback emergency door serves POST on its two paths only)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            for name, value in self._security_headers().items():
                self.send_header(name, value)
            self.end_headers()

        def _read_body(self, length: int, deadline_seconds: float | None = None) -> bytes:
            """Read exactly ``length`` bytes before an absolute deadline (FR-09), however slowly the client sends."""
            deadline = time.monotonic() + (RECEIVE_DEADLINE_SECONDS if deadline_seconds is None else deadline_seconds)
            chunks: list[bytes] = []
            remaining = length
            try:
                while remaining:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise IntentTimeout("The request body was not received in time, so nothing was done. Send the whole request promptly.")
                    self.connection.settimeout(left)
                    chunk = self.rfile.read1(min(65536, remaining))
                    if not chunk:
                        raise IntentInvalid("The request body ended before its Content-Length, so nothing was done.")
                    chunks.append(chunk)
                    remaining -= len(chunk)
            except (TimeoutError, OSError) as exc:
                raise IntentTimeout("The request body was not received in time, so nothing was done. Send the whole request promptly.") from exc
            return b"".join(chunks)

        def _stream_body(self, length: int, deadline_seconds: float) -> Iterator[bytes]:
            """The body as chunks of at most 64 KiB, read before an absolute deadline, so a large file is never held whole in memory (FC-UPLOAD-INTENT).  Anything but exactly ``length`` bytes
            in time ends the iteration with an error; the one reading it removes what it wrote."""
            deadline = time.monotonic() + deadline_seconds
            remaining = length
            try:
                while remaining:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise IntentTimeout("The file was not received in time, so nothing was kept. Send it again, preferably on a faster connection.")
                    self.connection.settimeout(left)
                    chunk = self.rfile.read1(min(65536, remaining))
                    if not chunk:
                        raise IntentInvalid("The body ended before its Content-Length, so nothing was kept. Send the whole file.")
                    remaining -= len(chunk)
                    yield chunk
            except (TimeoutError, OSError) as exc:
                raise IntentTimeout("The file was not received in time, so nothing was kept. Send it again, preferably on a faster connection.") from exc

        def _uploads_post(self, _path: str) -> None:
            """FC-UPLOAD-INTENT: POST /api/v1/uploads stages one file for the intent that names it.  The raw body is the file; X-ForgeCommand-Upload-Purpose is the intent type that will use it and
            X-ForgeCommand-Upload-Name (percent-encoded, at most 200 characters) is display text only.  Judged before the body is read: host, origin, credential, rate, no query, framing, the purpose,
            who may (a signed-in person who could submit that intent now), how much, and the staging quota and free disk."""
            from . import uploads as uploads_module
            ticket = None
            try:
                self._host_check()
                self._origin_check()
                principal = self._signed_in()
                intents.check_rate(principal)  # type: ignore[union-attr]
                if urlsplit(self.path).query:
                    raise IntentError("This route takes no query; send the purpose in the X-ForgeCommand-Upload-Purpose header.")
                if self.headers.get("Transfer-Encoding") or self.headers.get("Upgrade"):
                    raise IntentError("Chunked or upgraded requests are not supported; send Content-Length and the file as the body.")
                if self.headers.get("X-ForgeCommand-Upload-Set") is not None or self.headers.get("X-ForgeCommand-Upload-Path") is not None:
                    raise IntentError("Uploading a set of files is not available yet. Nothing was received.")
                try:
                    length = int(self.headers.get("Content-Length", ""))
                except ValueError as exc:
                    raise IntentRequestInvalid("Content-Length is required.") from exc
                name_header = self.headers.get("X-ForgeCommand-Upload-Name")
                if name_header is not None and (len(name_header) > 3 * uploads_module.NAME_CHARS * 4 or not name_header.isascii()):
                    raise IntentError("The X-ForgeCommand-Upload-Name header must be percent-encoded text of at most 200 characters. Nothing was received.")
                ticket, account = intents.require_stage(principal, self.headers.get("X-ForgeCommand-Upload-Purpose"), length)  # type: ignore[union-attr]   # who may and how much, judged before the body is read
                with uploading_lock:   # the same small set of slots the other uploads use
                    if uploading_now.get(principal.principal_id, 0) >= MAX_UPLOADS_PER_PERSON or not upload_slots.acquire(blocking=False):
                        raise IntentRateLimited("Other files are being uploaded right now. Wait a few seconds, then upload this one again.", retry_after=5)
                    uploading_now[principal.principal_id] = uploading_now.get(principal.principal_id, 0) + 1
            except IntentError:
                if ticket is not None:
                    intents.uploads().release(ticket)  # type: ignore[union-attr]
                self.close_connection = True   # refused before the body was read: do not leave an unread body on the connection
                raise
            try:
                try:
                    answer = intents.stage_upload(principal, ticket, account, name_header, self._stream_body(length, uploads_module.deadline_seconds(length, ticket.purpose.limit)), source=self._source())  # type: ignore[union-attr]
                except BaseException:
                    self.close_connection = True      # (a refused or broken body leaves the connection in an unknown place)
                    raise
                self._request_received()
                self.connection.settimeout(HANDLER_TIMEOUT_SECONDS)
            finally:
                with uploading_lock:
                    uploading_now[principal.principal_id] -= 1
                    if uploading_now[principal.principal_id] <= 0:
                        uploading_now.pop(principal.principal_id, None)
                upload_slots.release()
            self._json(answer)

        def _document_get(self, path: str, principal: Principal) -> None:
            """Download one document the reader may read.  Always sent as an attachment of unknown type, never shown by the browser, so a document can never run as a page."""
            from urllib.parse import quote
            try:
                row, data = intents.download_document(principal, path.rsplit("/", 1)[1])  # type: ignore[union-attr]
            except ConductorError as exc:
                if isinstance(exc, IntentError):
                    raise
                self._json({"schema_version": "1.0", "error": "not_found", "message": str(exc)[:300]}, HTTPStatus.NOT_FOUND)
                return
            name = str(row["name"])
            fallback = "".join(ch if ch.isascii() and (ch.isalnum() or ch in "._- ") else "_" for ch in name)[:100] or "document"
            self._send(HTTPStatus.OK, data, "application/octet-stream", cache="no-store", extra={      # (FC-32.3: never inline, never sniffed, never run as a page, never cached)
                "Content-Disposition": f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{quote(name, safe='')}",
                "Content-Security-Policy": "sandbox", "X-Content-Type-Options": "nosniff",
                "X-ForgeCommand-Document-Digest": str(row["digest"])})

        def _activity_attempt(self, attempt_id: str, principal: Principal) -> str:
            """The task of an attempt this reader may read; an unknown attempt and one the reader may not read get exactly the same answer."""
            rows = intents.db.query("SELECT task_id FROM attempts WHERE attempt_id=?", (attempt_id,))  # type: ignore[union-attr]
            try:
                if not rows:
                    raise ConductorError("not known")
                intents.check_task_readable(principal, str(rows[0]["task_id"]))  # type: ignore[union-attr]
            except IntentError:
                raise
            except ConductorError:
                raise ConductorError("That attempt is not known.") from None
            return str(rows[0]["task_id"])

        def _activity_still_running(self, attempt_id: str) -> bool:
            rows = intents.db.query("SELECT status FROM attempts WHERE attempt_id=?", (attempt_id,))  # type: ignore[union-attr]
            return bool(rows) and str(rows[0]["status"]) in _ATTEMPT_RUNNING

        def _activity_get(self, path: str, principal: Principal, query: dict[str, list[str]]) -> None:
            """Stage 18a: what an agent is doing.  JSON: a page of events after a sequence number.  ``/stream``: the same as Server-Sent Events (``id:`` is the sequence number; a
            reconnecting page sends it back as ``Last-Event-ID``).  The reader needs the same access as to the task itself."""
            from .activity import MAX_PAGE, ActivityStore
            match = _ACTIVITY_ROUTE.fullmatch(path)
            attempt_id, streaming = match.group(1), bool(match.group(2)) and not getattr(self, "_head_only", False)   # type: ignore[union-attr]
            try:
                self._activity_attempt(attempt_id, principal)
            except ConductorError as exc:
                if isinstance(exc, IntentError):
                    raise
                self._json({"schema_version": "1.0", "error": "not_found", "message": str(exc)[:300]}, HTTPStatus.NOT_FOUND)
                return
            store = ActivityStore(intents.db)  # type: ignore[union-attr]
            if not streaming:
                after, limit = max(0, _integer(query, "after", 0)), max(1, min(_integer(query, "limit", 100), MAX_PAGE))
                events = store.events(attempt_id, after, limit)
                state = store.stream_state(attempt_id)
                from .kube_adapter import cluster_view_for_attempt
                self._json({"schema_version": "1.0", "attempt_id": attempt_id, "events": events, "next_after": events[-1]["seq"] if events else after,
                            "running": self._activity_still_running(attempt_id), "truncated": bool(state and state["truncated"]), "event_count": 0 if state is None else state["event_count"],
                            "cluster": cluster_view_for_attempt(intents.db, attempt_id)})   # (Stage 18b: what the cluster says about the pod, labelled untrusted; null off a cluster)
                return
            header = (self.headers.get("Last-Event-ID") or "").strip()
            try:
                last = max(0, int(header)) if header else max(0, _integer(query, "after", 0))
            except ValueError:
                last = 0
            account = intents.viewer(principal).account   # type: ignore[union-attr]
            person = str(account["account_id"]) if account else principal.principal_id   # one person, however many devices
            with streams_lock:
                if streams_by_person.get(person, 0) >= MAX_ACTIVITY_STREAMS_PER_PERSON:
                    raise IntentRateLimited("You already have four live views open. Close one (or wait a moment), then open this one again.", retry_after=5)
                if streams_open[0] >= MAX_ACTIVITY_STREAMS_PER_LISTENER:
                    self._json({"schema_version": "1.0", "error": "unavailable", "message": "Too many live views are open right now. Try again in a few seconds."}, HTTPStatus.SERVICE_UNAVAILABLE)
                    return
                streams_open[0] += 1
                streams_by_person[person] = streams_by_person.get(person, 0) + 1
            try:
                self._activity_stream(attempt_id, principal, store, last)
            finally:
                with streams_lock:
                    streams_open[0] -= 1
                    streams_by_person[person] -= 1
                    if streams_by_person[person] <= 0:
                        streams_by_person.pop(person, None)

        def _activity_stream(self, attempt_id: str, principal: Principal, store: Any, last: int) -> None:
            """The body of a stream.  No database connection is held while it waits, and the execution lock is never taken."""
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Accel-Buffering", "no")
            for name, value in self._security_headers().items():
                self.send_header(name, value)
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            started = quiet = rechecked = time.monotonic()
            reason = "lifetime"
            try:
                self.wfile.write(b"retry: 3000\n\n")
                while True:
                    now = time.monotonic()
                    if now - started >= ACTIVITY_STREAM_SECONDS:
                        break
                    if self._peer_gone():
                        return   # the viewer closed the page: give the place back at once
                    if now - rechecked >= ACTIVITY_RECHECK_SECONDS:
                        rechecked = now
                        try:
                            self._activity_attempt(attempt_id, principal)
                        except Exception:  # noqa: BLE001 - access ended (or the attempt went away): the stream ends, saying nothing about why
                            reason = "closed"
                            break
                    events = store.events(attempt_id, last, 100)
                    if events:
                        chunk = "".join(f"id: {item['seq']}\nevent: {item['type']}\ndata: {json.dumps(item, sort_keys=True)}\n\n" for item in events)
                        self.wfile.write(chunk.encode("utf-8"))
                        last, quiet = events[-1]["seq"], now
                        continue
                    if now - quiet >= ACTIVITY_KEEPALIVE_SECONDS:
                        self.wfile.write(b": keep-alive\n\n")
                        quiet = now
                    if not self._activity_still_running(attempt_id) and now - quiet >= ACTIVITY_FINISHED_GRACE_SECONDS:
                        reason = "finished"
                        break
                    time.sleep(ACTIVITY_POLL_SECONDS)
                self.wfile.write(f"event: end\ndata: {json.dumps({'reason': reason, 'last': last})}\n\n".encode("utf-8"))
            except (OSError, ValueError):
                pass   # the viewer went away
            except Exception:  # noqa: BLE001 - a stream that cannot read its events just ends; the page connects again
                LOG.warning("an activity stream ended because its events could not be read")

        def _peer_gone(self) -> bool:
            """True when the viewer closed its end (the connection reads end-of-file); a stream only writes, so anything else readable is ignored."""
            try:
                readable, _w, _x = select.select([self.connection], [], [], 0)
                return bool(readable) and self.connection.recv(1, socket.MSG_PEEK) == b""
            except (OSError, ValueError):
                return True

        def _document_post(self, _path: str) -> None:
            """Stage 17c (D-036): upload one file.  The raw body is the file; its name is the percent-encoded UTF-8 header X-ForgeCommand-Document-Name.  The same host, origin and
            credential rules as an intent; only a person who may submit work can upload; the controller decides what the file is from its content."""
            try:
                self._host_check()
                self._origin_check()
                principal = self._signed_in()
                intents.check_rate(principal)  # type: ignore[union-attr]
                if self.headers.get("Transfer-Encoding") or self.headers.get("Upgrade"):
                    raise IntentError("Chunked or upgraded requests are not supported; send Content-Length and the file as the body.")
                try:
                    length = int(self.headers.get("Content-Length", ""))
                except ValueError as exc:
                    raise IntentRequestInvalid("Content-Length is required.") from exc
                name_header, declared = self.headers.get("X-ForgeCommand-Document-Name"), self.headers.get("Content-Type")
                intents.require_upload(principal, length)  # type: ignore[union-attr]   # who may upload and how much, judged before the body is read
                with uploading_lock:   # at most four uploads at once, and two for one person
                    if uploading_now.get(principal.principal_id, 0) >= MAX_UPLOADS_PER_PERSON or not upload_slots.acquire(blocking=False):
                        raise IntentRateLimited("Other files are being uploaded right now. Wait a few seconds, then attach this one again.", retry_after=5)
                    uploading_now[principal.principal_id] = uploading_now.get(principal.principal_id, 0) + 1
            except IntentError:
                self.close_connection = True   # refused before the body was read: do not leave a large unread body on the connection
                raise
            try:
                data = self._read_body(length, DOCUMENT_UPLOAD_DEADLINE_SECONDS)
                self._request_received()
                self.connection.settimeout(HANDLER_TIMEOUT_SECONDS)
                answer = intents.upload_document(principal, name_header, declared, data, source=self._source())  # type: ignore[union-attr]
            finally:
                with uploading_lock:
                    uploading_now[principal.principal_id] -= 1
                    if uploading_now[principal.principal_id] <= 0:
                        uploading_now.pop(principal.principal_id, None)
                upload_slots.release()
            self._json(answer)

        def _docs_add_post(self, _path: str) -> None:
            """FC-40.1d1: POST /api/v1/docs adds one Markdown document.  The raw UTF-8 body is the text; its relative path is the percent-encoded header X-ForgeCommand-Document-Path; there is no query.
            Judged before the body is read: host, origin, credential, rate, framing, the path header, who may add (a person whose credential holds docs:write) and how much (512 KB)."""
            try:
                self._host_check()
                self._origin_check()
                principal = self._signed_in()
                intents.check_rate(principal)  # type: ignore[union-attr]
                if urlsplit(self.path).query:
                    raise IntentError("This route takes no query; send the path in the X-ForgeCommand-Document-Path header.")
                if self.headers.get("Transfer-Encoding") or self.headers.get("Upgrade"):
                    raise IntentError("Chunked or upgraded requests are not supported; send Content-Length and the Markdown text as the body.")
                try:
                    length = int(self.headers.get("Content-Length", ""))
                except ValueError as exc:
                    raise IntentRequestInvalid("Content-Length is required.") from exc
                intents.require_docs_add(principal, length)  # type: ignore[union-attr]   # who may add and how much, judged before the body is read
                path = self._document_path_header()
                with uploading_lock:   # the same small set of slots an attachment upload uses
                    if uploading_now.get(principal.principal_id, 0) >= MAX_UPLOADS_PER_PERSON or not upload_slots.acquire(blocking=False):
                        raise IntentRateLimited("Other documents are being uploaded right now. Wait a few seconds, then add this one again.", retry_after=5)
                    uploading_now[principal.principal_id] = uploading_now.get(principal.principal_id, 0) + 1
            except IntentError:
                self.close_connection = True   # refused before the body was read: do not leave an unread body on the connection
                raise
            try:
                data = self._read_body(length, DOCUMENT_UPLOAD_DEADLINE_SECONDS)
                self._request_received()
                self.connection.settimeout(HANDLER_TIMEOUT_SECONDS)
                answer = intents.add_document(principal, path, data, source=self._source())  # type: ignore[union-attr]
            finally:
                with uploading_lock:
                    uploading_now[principal.principal_id] -= 1
                    if uploading_now[principal.principal_id] <= 0:
                        uploading_now.pop(principal.principal_id, None)
                upload_slots.release()
            self._json(answer, HTTPStatus.OK if answer["status"] == "done" else HTTPStatus.UNPROCESSABLE_ENTITY)

        def _document_path_header(self) -> str:
            """The path the person gave in X-ForgeCommand-Document-Path (percent-encoded UTF-8), checked by the rules a sync applies to a file."""
            from . import docs_sync
            raw = self.headers.get("X-ForgeCommand-Document-Path")
            if raw is None or not raw.isascii():
                raise IntentError("Send the document's path in the X-ForgeCommand-Document-Path header, percent-encoded, for example notes/setup.md.")
            try:
                path = unquote(raw, errors="strict")
            except UnicodeDecodeError:
                raise IntentError("The X-ForgeCommand-Document-Path header is not valid percent-encoded UTF-8. Encode the path again.") from None
            problem = docs_sync.check_upload_path(path)
            if problem is not None:
                raise IntentError(problem)
            return path

        def _oidc_test_post(self, _path: str) -> None:
            """POST /api/v1/sign-in/oidc/test on the control socket: test a provider setting inside this running controller (its credentials, its network) and answer the report.  Only the
            operating-system user that owns the controller may ask; nothing is saved."""
            from .oidc import OidcError, canonical_config
            principal = self._signed_in()
            if principal.auth_method not in {"local", "socket"}:
                raise IntentForbidden("Only the operator at the workstation may test a provider setting this way.")
            data = self._json_body(16 * 1024)
            try:
                config = canonical_config(data.get("config") if isinstance(data, dict) else None)
            except OidcError as exc:
                raise IntentInvalid(str(exc)) from None
            origins = intents.dashboard_origins(origins_held.current())  # type: ignore[union-attr]
            self._json({"schema_version": "1.0", **intents.oidc.test(config, origin=origins[0] if len(origins) == 1 else None)})  # type: ignore[union-attr]

        def _skill_adapt_post(self, _path: str) -> None:
            """POST /api/v1/skills/adapt on the control socket: prepare, or commit with a digest, the work of adapting a skill, inside this running controller.  Only a person at the workstation may ask
            (``IntentService.skill_adapt`` judges the principal again); the answer holds the plan and its digest, never a file."""
            principal = self._signed_in()
            data = self._json_body(16 * 1024)
            self._json({"schema_version": "1.0", **intents.skill_adapt(principal, data)})  # type: ignore[union-attr]

        def _keys_control_post(self, _path: str) -> None:
            """POST /api/v1/keys/control on the control socket: one key operation (add, rotate, test, store-test) done inside this running controller with its own credentials.  Only the
            operating-system user that owns the controller may ask; the answer never holds a key's value."""
            principal = self._signed_in()
            if principal.auth_method not in {"local", "socket"}:
                raise IntentForbidden("Only the operator at the workstation may do a key operation this way.")
            data = self._json_body(16 * 1024)
            self._json({"schema_version": "1.0", "result": intents.key_control(data)})  # type: ignore[union-attr]

        def _credential_post(self, path: str) -> None:
            """The two credential paths of the private-network listener (D-035): sign in with a password, and sign out.  Nothing else is added; every other write is an intent."""
            self._host_check()
            self._origin_check()
            if path == STEP_UP_PATH:
                principal = self._signed_in()
                intents.check_rate(principal)  # type: ignore[union-attr]
                self._json(intents.step_up(principal, self._json_body(MAX_SIGN_IN_BODY_BYTES), address=self._client()))  # type: ignore[union-attr]
                return
            if path == routes.EMERGENCY_LINK_PATH:
                self._json(self._redeem_link(address=self._client()))
                return
            if path == SIGN_IN_PATH:
                data = self._json_body(MAX_SIGN_IN_BODY_BYTES)
                self._json(intents.sign_in(data, address=self._client(), user_agent=self.headers.get("User-Agent")))  # type: ignore[union-attr]
                return
            principal = self._signed_in()
            if self.headers.get("Content-Length") not in (None, "0"):
                self._json_body(MAX_SIGN_IN_BODY_BYTES)   # (a body is read and ignored so the connection stays clean)
            self._json(intents.sign_out(principal))  # type: ignore[union-attr]

        def _do_post(self) -> None:
            if emergency_enabled:
                self._emergency_post()
                return
            try:
                if len(self.path) > 4096:
                    raise IntentError("The request path is too long.")
                post_path = urlsplit(self.path).path.rstrip("/")
                row = served("POST", post_path)      # the path decision first, with no credential (FC-37.5 Decision 3); each handler then makes its own checks
                if row is None:
                    self._json({"schema_version": "1.0", "error": "not_found", "message": "The requested resource is unavailable."}, HTTPStatus.NOT_FOUND)
                    return
                posts[row.handler](self, post_path)
            except IntentError as exc:
                self._auth_failed(exc)
                self._intent_error(exc)
            except PEER_GONE_ERRORS as exc:
                self._went_away(exc)
            except Exception:
                LOG.exception("intent request failed")
                self._json({"schema_version": "1.0", "error": "internal_error", "message": "The controller could not handle this request; nothing was reported as done."}, HTTPStatus.INTERNAL_SERVER_ERROR)

        def _intents_post(self, _path: str) -> None:
            """POST /api/v1/intents on a signed-in listener: authenticate before the body is read, judge its size and scope, then submit the intent."""
            self._host_check()
            self._origin_check()
            principal = self._signed_in(emergency_ok=True)  # authenticate before reading the body
            intents.check_rate(principal)  # type: ignore[union-attr]  # D-022: a token holder is limited per minute, counted before any body is read
            # FR-09: refuse a credential that can never submit anything before it is allowed to occupy the
            # connection with a body (a read-only token has no business sending one).
            if "read" not in principal.scopes and "hub:read" in principal.scopes and not (set(principal.scopes) - {"hub:read"}):
                raise IntentForbidden(HUB_ONLY_WORDS)      # FC-26: a hub token reads and does nothing else; refused before any body is read
            read_only = principal.auth_method != "emergency" and not (set(principal.scopes) - {"read", "hub:read"})      # (an emergency session holds only 'read' and is judged below: admin changes only)
            read_only_words = ("Your credentials hold only the 'read' scope, so they cannot submit requests (except changes to your own password, authenticator and sign-ins, and where you put things on your own pages). "
                               "Ask an administrator for a token with the scope this action needs.")
            if read_only and not principal.is_human:
                raise IntentForbidden(read_only_words)
            if self.headers.get("Transfer-Encoding") or self.headers.get("Upgrade"):
                raise IntentRequestInvalid("Chunked or upgraded requests are not supported; send Content-Length and a JSON body.")
            if not (self.headers.get("Content-Type") or "").lower().startswith("application/json"):
                raise IntentError("Send the intent as application/json.")
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError as exc:
                raise IntentRequestInvalid("Content-Length is required.") from exc
            limit = MAX_NETWORK_BODY_BYTES if principal.auth_method == "token" else MAX_ENVELOPE_BYTES
            if read_only and length > LAYOUT_BODY_BYTES:
                raise IntentForbidden(read_only_words)   # a read-only person may send only the small requests about their own credentials and a saved layout (FC-22.2); anything larger is refused before its body is read
            # Stage 17c: a long request or direction may be larger.  Only a person who can submit work may even send that much, and once the body is read the intent type
            # must be one of the two that are allowed it (checked below), so no other intent is ever accepted above the small limit.
            large_allowed = principal.is_human and "work:submit" in principal.scopes
            room = max(limit, LAYOUT_BODY_BYTES) if principal.is_human else limit      # (FC-22.2: only a person saves a layout, so only a person's body up to 72 KiB is read and judged by its intent type below; an automation credential keeps its limit and is refused before the body is read)
            if length > room and not (large_allowed and length <= MAX_LARGE_BODY_BYTES):
                allowed = MAX_LARGE_BODY_BYTES if large_allowed else limit
                raise IntentTooLarge(f"The request is {length} bytes, more than the {allowed} bytes this entry accepts, so nothing was done. Shorten the text and try again.")
            if length < 2:
                raise IntentError("The request body must be a JSON intent.")
            body = self._read_body(length)
            self._request_received()
            self.connection.settimeout(HANDLER_TIMEOUT_SECONDS)
            envelope = _request_json(body, "The request body is not valid JSON.")
            if read_only and not (isinstance(envelope, dict) and envelope.get("intent_type") in SELF_SERVICE_INTENTS | LAYOUT_INTENTS):
                raise IntentForbidden(read_only_words)   # (the FR-09 gate: exactly the self-service intents, and the saved layout of the person's own page, get past it)
            if read_only and length > MAX_SIGN_IN_BODY_BYTES and envelope.get("intent_type") not in LAYOUT_INTENTS:
                raise IntentForbidden(read_only_words)   # (a self-service request keeps its small limit; only a layout may be larger)
            if length > limit and not (isinstance(envelope, dict) and envelope.get("intent_type") in ((LARGE_BODY_INTENTS if large_allowed else frozenset()) | (LAYOUT_INTENTS if principal.is_human else frozenset()))):
                raise IntentTooLarge(f"The request is {length} bytes, more than the {limit} bytes this action accepts, so nothing was done. Only a request for new work and a direction "
                                     "may be longer than that.")
            if principal.auth_method == "emergency":
                named = envelope.get("intent_type") if isinstance(envelope, dict) else None
                spec = intents.specs.get(named) if isinstance(named, str) else None  # type: ignore[union-attr]
                if spec is None or not spec.admin or length > MAX_NETWORK_BODY_BYTES:
                    raise IntentForbidden("The emergency administrator can make admin changes only (the ones on the admin page). Nothing was done.")
            try:
                outcome = intents.submit(principal, envelope, source=self._source() if principal.auth_method == "token" else f"{self._source()} (emergency link)" if principal.auth_method == "emergency" else None)  # type: ignore[union-attr]
            except IntentError as exc:
                exc.task_refusal = _task_refusal_field(intents, principal, exc)  # type: ignore[arg-type,attr-defined]      # ECO-D-232
                raise
            marked = _task_refusal_field(intents, principal, outcome)      # type: ignore[arg-type]
            self._json(outcome if marked is None else {**outcome, "task_refusal": marked}, HTTPStatus.OK if outcome["outcome"] == "SUCCEEDED" else HTTPStatus.UNPROCESSABLE_ENTITY)

        def do_POST(self) -> None:  # noqa: N802
            # The headers have arrived, so the header-phase timer is done; the body has its own absolute deadline.
            self._request_received()
            if intents is None or not (authenticated or emergency_enabled):
                self._method_not_allowed()
                return
            if authenticated and not emergency_enabled and len(self.path) <= 4096 and urlsplit(self.path).path.rstrip("/") in {DOCUMENTS_PATH, DOCS_ADD_PATH, UPLOADS_PATH}:
                self._do_post()   # an upload takes its own slot once the person is known, never one of the shared request slots
                return
            shares = self._fair_shares()
            if shares is None:
                self._json({"schema_version": "1.0", "error": "unavailable"}, HTTPStatus.SERVICE_UNAVAILABLE)
                return
            try:
                if not request_slots.acquire(blocking=False):
                    self._json({"schema_version": "1.0", "error": "unavailable"}, HTTPStatus.SERVICE_UNAVAILABLE)
                    return
                try:
                    self._do_post()
                finally:
                    request_slots.release()
            finally:
                fair_slots.leave(shares)

        do_PUT = _method_not_allowed  # noqa: N815
        do_PATCH = _method_not_allowed  # noqa: N815
        do_DELETE = _method_not_allowed  # noqa: N815
        do_CONNECT = _method_not_allowed  # noqa: N815
        do_OPTIONS = _method_not_allowed  # noqa: N815
        do_TRACE = _method_not_allowed  # noqa: N815

        def log_message(self, format: str, *args: object) -> None:
            LOG.info(format, *(_log_safe(_without_query(item)) for item in args))      # (the request line is the client's own text, logged before any check)

    handlers = resolve_handlers(Handler, routes.ROUTES, {*projections, *plain_projections})      # (every row's handler is found here, when the class is built: a row with no handler fails at start)
    reads.update(handlers[0])
    posts.update(handlers[1])
    return Handler


_QUERY = re.compile(r"\?\S*")


def write_control_socket_record(state_dir: str | Path, path: str) -> None:
    """Tell the workstation command line where the running controller's control socket is (best effort; read-only facts, no secret)."""
    target = Path(state_dir) / CONTROL_SOCKET_RECORD
    temporary = target.with_name(target.name + f".{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump({"pid": os.getpid(), "path": str(path)}, handle)
    os.replace(temporary, target)


def read_control_socket_record(state_dir: str | Path) -> str | None:
    """The control socket of a running controller of this user, or ``None`` (no record, a stale one, or a path that is not a socket we own)."""
    try:
        record = json.loads((Path(state_dir) / CONTROL_SOCKET_RECORD).read_text(encoding="utf-8"))
        pid, path = record["pid"], record["path"]
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0 or not isinstance(path, str):
            return None
        os.kill(pid, 0)
        info = os.lstat(path)
        return path if stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid() else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def clear_control_socket_record(state_dir: str | Path) -> None:
    with contextlib.suppress(OSError):
        (Path(state_dir) / CONTROL_SOCKET_RECORD).unlink()


def write_worker_listener_record(state_dir: str | Path, addresses: tuple[str, ...] | list[str]) -> None:
    """Tell the workstation command line the running controller's worker-listener addresses (best effort; no secret; an empty list means the listener is off)."""
    target = Path(state_dir) / WORKER_LISTENER_RECORD
    temporary = target.with_name(target.name + f".{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump({"pid": os.getpid(), "addresses": [str(item) for item in addresses]}, handle)
    os.replace(temporary, target)


def read_worker_listener_record(state_dir: str | Path) -> tuple[str, ...] | None:
    """The worker-listener addresses of a running controller (``()`` when its listener is off), or ``None`` (no record, a stale one, or a malformed one)."""
    try:
        record = json.loads((Path(state_dir) / WORKER_LISTENER_RECORD).read_text(encoding="utf-8"))
        pid, addresses = record["pid"], record["addresses"]
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0 or not isinstance(addresses, list):
            return None
        if not all(isinstance(item, str) and item for item in addresses):
            return None
        os.kill(pid, 0)
        return tuple(addresses)
    except (OSError, ValueError, KeyError, TypeError):
        return None


def clear_worker_listener_record(state_dir: str | Path) -> None:
    with contextlib.suppress(OSError):
        (Path(state_dir) / WORKER_LISTENER_RECORD).unlink()


def _without_query(value: object) -> object:
    """A log argument with any query string removed: a request line may carry a one-time code, a state or a token, and the log keeps the path only."""
    return _QUERY.sub("?[query not logged]", value) if isinstance(value, str) else value


def _request_json(body: str | bytes, words: str, *, refusal: type[IntentError] = IntentError) -> Any:
    """A client's JSON, or the plain refusal ``words``: text that is not JSON, not UTF-8, or nested too deeply to parse (a
    ``RecursionError``) is the same 400 answer, never an internal error with a traceback in the log."""
    try:
        return json.loads(body)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise refusal(words) from exc


def _log_safe(value: object) -> object:
    """A log argument with control characters escaped (``\\x1b``, ``\\x0d``) as the standard library's own access log does, so a client
    cannot recolour, retitle or overwrite (with a bare carriage return) the lines of an operator following the log in a terminal."""
    return value.translate(_LOG_CONTROL_TABLE) if isinstance(value, str) else value


_LOG_CONTROL_TABLE = {code: f"\\x{code:02x}" for code in (*range(0x20), *range(0x7F, 0xA0))} | {ord("\\"): "\\\\"}      # (the standard library's own table: a backslash doubled, so an escape is never ambiguous)


def _require_loopback(host: str) -> None:
    if host != "127.0.0.1":
        raise ConductorError("operator service host must be literal loopback 127.0.0.1")
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ConductorError("operator service host must be literal loopback 127.0.0.1") from exc
    if not address.is_loopback:
        raise ConductorError("operator service may only bind to a loopback address")


_POLICY_LOOPBACK = (ipaddress.IPv4Address("127.0.0.1"), ipaddress.IPv6Address("::1"))


def listen_address_is_loopback(value: str) -> bool:
    """ECO-D-110: loopback for the TLS policy is exactly 127.0.0.1 and ::1, any spelling of either (``0:0:0:0:0:0:0:1``, upper case, ``[::1]:PORT``), judged by ``ipaddress``.
    Every other address is NOT loopback here: the rest of 127.0.0.0/8 (127.0.0.2), the IPv4-mapped ``::ffff:127.0.0.1``, the unspecified addresses, the name ``localhost``,
    and anything that does not parse (it fails closed; parse_listen_address says why)."""
    text = str(value)
    if text != text.strip():
        return False
    host = text.rpartition(":")[0]
    host = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address in _POLICY_LOOPBACK


PLAIN_LISTENER_REFUSAL = (
    "The authenticated listener at {listen} is not on a loopback address, and the controller's web_tls setting is not own, so it would carry sign-ins and tokens over plain http. "
    "Nothing is listening on {listen}. To fix it, either turn web_tls on (web_tls own, then restart) so the listener serves https, "
    "or pass --api-allow-plain-http, only when a TLS-terminating proxy or Ingress sits in front of it or the network is an isolated container network.")

PACKAGED_LISTENER_CLOSED = (
    "The authenticated listener at {listen} is not on 127.0.0.1 or ::1 and web_tls is not own, so it is closed (nothing is listening); the controller and its loopback page keep running. "
    "Fix it in one of two ways: use TLS (web_tls own in the controller's settings, then restart), or opt in to plain http on purpose (--api-allow-plain-http, "
    "FORGECOMMAND_API_ALLOW_PLAIN_HTTP=1), only behind TLS you control.")

REQUIRE_TLS_CLOSED = (
    "This install's unit serves the authenticated listener only over https, but the controller's web_tls setting is not own. Nothing is listening on {listen}. "
    "Serve https again (web_tls own, then restart), or run `forgecommand setup wizard` again and keep the listener on the loopback address.")


HAND_RUN_REQUIRE_TLS = (
    "--api-require-tls was given, but the controller's web_tls setting is not own, so the authenticated listener at {listen} cannot start as the https listener. Nothing was "
    "started. There are two ways forward: serve https itself (web_tls own in the controller's settings, then start again), or drop --api-require-tls and listen on 127.0.0.1 or ::1 "
    "(a unit made by `forgecommand setup wizard` carries FORGECOMMAND_SERVICE_UNIT=1 and keeps running with the listener closed instead).")


class ListenerPolicyError(ConductorError):
    """The TLS rule refused the authenticated listener (nothing was bound).  ``require_tls`` says the refusal came from --api-require-tls."""

    def __init__(self, message: str, *, listen: str, require_tls: bool) -> None:
        super().__init__(message)
        self.listen = listen
        self.require_tls = require_tls


def listener_policy_refusal(listen: str | None, *, tls: bool, allow_plain_http: bool, require_tls: bool, allow_unspecified: bool) -> str | None:
    """ECO-D-087/113: the TLS rule for the authenticated listener, on explicit values only.  ``tls`` is whether the listener being bound is the TLS listener.
    A plain listener is allowed on 127.0.0.1 or ::1, or anywhere with ``allow_plain_http``; never with ``require_tls``.  The address is checked first, so a bad address is an
    address error, never "no TLS".  Returns the refusal, or None when the listener may be bound."""
    if not listen:
        return None
    parse_listen_address(listen, allow_unspecified=allow_unspecified)
    if tls:
        return None
    if require_tls:
        return REQUIRE_TLS_CLOSED.format(listen=listen)
    if allow_plain_http or listen_address_is_loopback(listen):
        return None
    return PLAIN_LISTENER_REFUSAL.format(listen=listen)


def parse_listen_address(value: str, *, allow_unspecified: bool = False) -> tuple[str, int]:
    """``HOST:PORT`` with a literal IPv4 or ``[IPv6]`` host (no name lookups); port 0 picks a free port.

    The listener speaks plain HTTP, so it may bind only addresses that are not on the public internet: loopback,
    private (RFC 1918 / ULA), link-local, and shared-address (Tailscale-style) ranges.  An unspecified address
    (0.0.0.0, ::) binds every interface, so it is refused unless the operator opts in explicitly, for example
    inside a container whose network is already isolated (``FORGECOMMAND_ALLOW_UNSPECIFIED_BIND=1``, resolved once by ``serve_config``; this function reads no environment).
    """
    text = str(value)
    host, separator, port_text = text.rpartition(":")
    if text != text.strip() or not separator or not port_text.isdigit() or not 0 <= int(port_text) <= 65535:     # surrounding whitespace is an address error, never trimmed
        raise ConductorError("--api-listen needs HOST:PORT, for example 192.168.1.20:8766 or [fd00::5]:8766.")
    host = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        if host.strip().lower() == "localhost":
            raise ConductorError("--api-listen does not accept the name localhost; use 127.0.0.1 or ::1 (for example 127.0.0.1:8766 or [::1]:8766).") from exc
        raise ConductorError("--api-listen host must be a literal IP address; names are not resolved, so a typo cannot silently expose the API. For this machine use 127.0.0.1 or ::1.") from exc
    effective = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped else address
    if effective.is_unspecified:
        if not allow_unspecified:
            raise ConductorError(
                f"--api-listen {host} would accept connections on every network interface over plain HTTP. Bind one specific private address "
                f"(for example your LAN or VPN address), or, inside a container with its own isolated network, set {UNSPECIFIED_BIND_ENVIRONMENT}=1."
            )
    elif effective.is_multicast or (effective.version == 4 and effective.is_reserved) or not (effective.is_loopback or effective.is_link_local or effective.is_private or not (effective.is_reserved or effective.is_global)):
        raise ConductorError(
            f"--api-listen {host} is a public or reserved address, and this listener speaks plain HTTP, so it was not started. "
            "Bind a loopback, private (192.168.x.x, 10.x.x.x, fd00::/8), or link-local address and put TLS in front of it if it must travel further."
        )
    return host, int(port_text)


def validate_allowed_origins(origins: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    """Each browser origin must be exactly ``scheme://host[:port]`` (no path, ``null`` or ``*``): the one check ``workstation_setup`` makes, so the flag, the saved list and the setter refuse the same things.
    Returned in the form a browser sends."""
    from . import workstation_setup as ws
    try:
        return tuple(dict.fromkeys(ws.normalize_api_origin(origin) for origin in origins))
    except ConfigurationError as exc:
        raise ConductorError(str(exc).removeprefix("setup: ").replace("api_allow_origins entry", "--api-allow-origin", 1)) from None


def validate_trusted_proxy_flags(entries: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    """Each ``--api-trusted-proxy`` is an address or network in the one form ``workstation_setup`` accepts; a repeat is dropped."""
    from . import workstation_setup as ws
    try:
        return tuple(dict.fromkeys(ws.normalize_trusted_proxy(entry) for entry in entries))
    except ConfigurationError as exc:
        raise ConductorError(str(exc).removeprefix("setup: ").replace("trusted_proxies entry", "--api-trusted-proxy", 1)) from None


def validate_published_port(port: Any) -> int | None:
    if port is None:
        return None
    text = str(port).strip()
    if isinstance(port, bool) or not re.fullmatch(r"[0-9]{1,5}", text) or not 1 <= int(text) <= 65535:
        raise ConductorError(f"--api-published-port {str(port)[:80]!r} must be a whole port number from 1 to 65535, for example 8766.")
    return int(text)


def listener_deployment(environ: Mapping[str, str] | None = None) -> str:
    """How this controller was deployed, for the words of a wrong-Host refusal only: "kubernetes" when the chart's signal ``FORGECOMMAND_KUBERNETES`` is exactly 1, "compose"
    when compose.yaml's signal ``FORGECOMMAND_COMPOSE`` is exactly 1, else ""."""
    environ = os.environ if environ is None else environ
    if environ.get("FORGECOMMAND_KUBERNETES") == "1":
        return "kubernetes"
    return "compose" if environ.get("FORGECOMMAND_COMPOSE") == "1" else ""


COMPOSE_ALLOW_HOST_COMMAND = "sh deploy/compose/settings.sh plan --allow-host NAME"


def wrong_host_fix(deployment: str) -> str:
    """The one guided way to add a name to the listener, as the person who installed it runs it.  In the Kubernetes pod the arguments come from the Helm release, so the fix is the
    guided install's resume (it asks for the public host name and sets ``listener.allowHosts``), never a flag the person cannot pass to the pod and never a file edit."""
    if deployment == "kubernetes":
        return ("Use the listener's own address (with kubectl port-forward, the same port number on both sides). If people reach the dashboard at this name through an Ingress or proxy, run `forgecommand setup kubernetes --resume` on the machine you installed from: "
                "it asks for the public host name and adds it to the release.")
    if deployment == "compose":
        return ("Use the listener's own address (the published port on the Docker host's loopback). If people reach the dashboard at this name through a reverse proxy, run "
                f"`{COMPOSE_ALLOW_HOST_COMMAND}` in the ForgeCommand folder on the Docker host, run the apply command it prints, then `docker compose up -d`.")
    return "Use the listener's own address, or start it with --api-allow-host for another name."


def wrong_host_page_fix(deployment: str) -> str:
    """The wrong-address page's sentence (HTML) naming the same guided way as ``wrong_host_fix``."""
    if deployment == "kubernetes":
        return ("To use another name, an administrator runs <code>forgecommand setup kubernetes --resume</code> on the machine ForgeCommand was installed from; it asks for "
                "the public host name.")
    if deployment == "compose":
        return (f"To use another name, an administrator runs <code>{COMPOSE_ALLOW_HOST_COMMAND}</code> in the ForgeCommand folder on the Docker host, runs the apply "
                "command it prints, then <code>docker compose up -d</code>.")
    return "To use another name, an administrator starts the listener with <code>--api-allow-host</code> and that name."


def validate_allowed_hosts(hosts: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    """Each ``--api-allow-host`` is ``host:port`` or a bare ``host`` (M6-AUTH: the name a browser or a proxy sends without a port, which means the scheme's default port)."""
    checked: list[str] = []
    for item in hosts:
        if not isinstance(item, str) or not (_HOST_HEADER.fullmatch(item.strip().lower()) or _HOST_NAME.fullmatch(item.strip().lower())):
            raise ConductorError(f"--api-allow-host {str(item)[:80]!r} must be a host name or host:port, for example ops.example.internal or ops.example.internal:8766.")
        checked.append(item.strip().lower())
    return tuple(checked)



def precondition_params(query: dict[str, list[str]]) -> dict[str, Any]:
    """The params a ``GET /api/v1/intents/precondition`` query stands for, so the digest it returns is the one ``submit`` computes for the same params."""
    params: dict[str, Any] = {"plan": {"task_id": query["task_id"][0]}} if "task_id" in query else {}
    if "attempt_id" in query:
        if query["type"][0] not in ATTEMPT_BOUND_INTENTS or not ATTEMPT_ID.fullmatch(query["attempt_id"][0]):
            raise IntentInvalid("attempt_id is the id of the attempt a task.cancel, task.hold, task.retry_with_directions or request.direction command is aimed at "
                                "(it looks like attempt-0123abcd-...). Nothing was read.")
        params["attempt_id"] = query["attempt_id"][0]
    if query["type"][0] == "admin.repos.add":   # FC-REPO-ADD-LIVE b2: the plan a precondition reads depends on the checkout, so the command line names its inputs (text only; the intent's own checks judge them)
        for name in ("path", "visibility", "policy_profile", "credential_profile", "provider"):
            if name in query:
                params[name] = query[name][0]
    if query["type"][0] == "project.add":   # PX1h-2c: the plan project.add checks depends on the folder (and the profile), so the page names them (text only; the intent's own checks judge them)
        for name in ("path", "credential_profile"):
            if name in query:
                params[name] = query[name][0]
        if "init" in query:   # PX1h-3b-iii: a folder with no Git is planned with init, so the page names it; only the exact text "true" counts
            if query["init"][0] != "true":
                raise IntentInvalid("init is only ever the text true: it asks for the plan to set up Git in a folder that has none. Nothing was read.")
            params["init"] = True
        if "setup" in query:   # RC-ADD-SETUP-READ: a folder set up with an empty first commit is planned with setup, so the page names it; only the exact text the intent knows counts
            from .project_init import SETUP_EMPTY
            if query["setup"][0] != SETUP_EMPTY:
                raise IntentInvalid(f"setup is only ever {SETUP_EMPTY}: ForgeCommand makes an empty first commit where there is none. Nothing was read.")
            params["setup"] = SETUP_EMPTY
    if "write_id" in query:
        if query["type"][0] != "folder.restore" or not re.fullmatch(r"write-[0-9a-f]{32}", query["write_id"][0]):
            raise IntentInvalid("write_id is the name of the write a folder.restore puts back: write- and 32 letters a to f or digits. Nothing was read.")
        params["write_id"] = query["write_id"][0]
    if "position" in query:
        value = query["position"][0]
        if query["type"][0] not in POSITION_BOUND_INTENTS:
            raise IntentInvalid("position is only for an assessments.retry, assessments.waive or assessments.stop command. Nothing was read.")
        params["position"] = clean_position(int(value) if re.fullmatch(r"[1-9][0-9]{0,5}", value) else value)
    if "agent_tool_machine" in query:   # FC-48f6 R1: the machine whose new agent tool copy a fleet.requalify decision is about; the digest then covers that candidate
        if query["type"][0] != "fleet.requalify":
            raise IntentInvalid("agent_tool_machine is only for a fleet.requalify command that qualifies a new agent tool copy. Nothing was read.")
        candidates = {query["agent_tool_machine"][0]: "source"}
        IntentService._v_agent_tool_candidates(candidates)   # (the same machine id rule the command itself applies)
        params["agent_tool_candidates"] = candidates
    return params

class _UnixHTTPServer(ThreadingHTTPServer):
    """HTTP over a 0600 Unix socket; the path is removed again when the server closes."""

    address_family = socket.AF_UNIX
    daemon_threads = True
    socket_path = ""

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "unix", 0

    def get_request(self) -> tuple[socket.socket, Any]:
        connection, _address = super().get_request()
        return connection, ("unix", 0)

    def server_close(self) -> None:
        super().server_close()
        with contextlib.suppress(OSError):
            if self.socket_path and stat.S_ISSOCK(os.lstat(self.socket_path).st_mode):
                os.unlink(self.socket_path)


class _AuthenticatedTCPServer(ThreadingHTTPServer):
    daemon_threads = True


class _AuthenticatedTCPServerV6(_AuthenticatedTCPServer):
    address_family = socket.AF_INET6


TLS_HANDSHAKE_SECONDS = 10
MAX_TLS_HANDSHAKES = 32      # Sol S2: handshakes in flight (a slot is taken before the thread exists); the per-listener connection cap applies after the handshake


class _TLSMixin:
    """The authenticated listener when the web address is ``own`` (FC-WEB-HTTPS): every accepted connection is wrapped with the live TLS 1.3 context, and the handshake is finished on the
    request's own thread (a client that sends nothing, or plain HTTP, ties up one thread for a short time and never the accept loop).  A connection whose handshake fails is closed with no
    answer at all: this listener never speaks plain HTTP.  ``tls_state`` is a ``web_authority.WebTlsState``; a renewal replaces the context the next connection gets."""

    tls_state: Any = None

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._handshake_slots = threading.BoundedSemaphore(MAX_TLS_HANDSHAKES)
        self._handshakes_lock = threading.Lock()
        self._handshakes_by_source: dict[str, int] = {}
        super().__init__(*args, **kwargs)      # type: ignore[misc]

    def _handshake_source(self, client_address: Any) -> str | None:
        """M6-AUTH: the source address whose share of the handshakes this connection takes (None for this machine, which carries a local proxy's connections)."""
        source = str(client_address[0]) if client_address else "unknown"
        return None if shares_peer(source) else source

    def _handshake_done(self, client_address: Any) -> None:
        self._handshake_slots.release()
        source = self._handshake_source(client_address)
        if source is not None:
            with self._handshakes_lock:
                left = self._handshakes_by_source.get(source, 1) - 1
                if left > 0:
                    self._handshakes_by_source[source] = left
                else:
                    self._handshakes_by_source.pop(source, None)

    def process_request(self, request, client_address):      # type: ignore[no-untyped-def]
        # Sol S2: take a bounded handshake slot BEFORE a thread exists; over the cap the socket is closed at once.  M6-AUTH: one source address holds at most a few of them.
        source = self._handshake_source(client_address)
        if source is not None:
            with self._handshakes_lock:
                if self._handshakes_by_source.get(source, 0) >= MAX_TLS_HANDSHAKES_PER_CLIENT:
                    self.shutdown_request(request)      # type: ignore[attr-defined]
                    return
                self._handshakes_by_source[source] = self._handshakes_by_source.get(source, 0) + 1
        if not self._handshake_slots.acquire(blocking=False):
            if source is not None:
                with self._handshakes_lock:
                    self._handshakes_by_source[source] = self._handshakes_by_source.get(source, 1) - 1
            self.shutdown_request(request)      # type: ignore[attr-defined]
            return
        try:
            super().process_request(request, client_address)      # type: ignore[misc]
        except BaseException:
            self._handshake_done(client_address)
            raise

    def get_request(self):      # type: ignore[no-untyped-def]
        raw, address = self.socket.accept()      # type: ignore[attr-defined]
        try:
            raw.settimeout(TLS_HANDSHAKE_SECONDS)
            return self.tls_state.context().wrap_socket(raw, server_side=True, do_handshake_on_connect=False), address
        except BaseException:
            raw.close()
            raise

    def finish_request(self, request, client_address):      # type: ignore[no-untyped-def]
        try:
            try:
                request.do_handshake()
            finally:
                self._handshake_done(client_address)      # the slot (and the source's share) covers the handshake only, on every path
        except (ssl.SSLError, OSError):
            return      # shutdown_request closes it; nothing is written back
        super().finish_request(request, client_address)      # type: ignore[misc]


class _AuthenticatedTLSServer(_TLSMixin, _AuthenticatedTCPServer):
    pass


class _AuthenticatedTLSServerV6(_TLSMixin, _AuthenticatedTCPServerV6):
    pass


def build_control_socket_server(
    path: str | Path, *, database_path: str, safe_settings: dict[str, Any] | None, intents: IntentService, state_dir: str | Path,
    credentials: Callable[[socket.socket], tuple[int, int, int]] = peer_credentials, settings_provider: Callable[[], Any] | None = None,
) -> ThreadingHTTPServer:
    """Bind a 0600 Unix socket whose peers are authenticated by kernel credentials (same uid only)."""
    target = Path(path)
    if not target.is_absolute() or len(str(target)) > 100:
        raise ConductorError("The control socket path must be absolute and shorter than 100 characters.")
    parent = target.parent
    try:
        info = os.stat(parent)
    except OSError as exc:
        raise ConductorError(f"The control socket directory {parent} does not exist.") from exc
    if info.st_uid != os.geteuid() or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ConductorError(f"The control socket directory {parent} must be owned by you and not writable by others.")
    try:
        existing = os.lstat(target)
    except FileNotFoundError:
        existing = None
    if existing is not None:
        if not stat.S_ISSOCK(existing.st_mode) or existing.st_uid != os.geteuid():
            raise ConductorError(f"{target} exists and is not a socket you own; remove it or choose another path.")
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            probe.settimeout(1.0)
            probe.connect(str(target))
        except OSError:
            os.unlink(target)  # a stale socket from a stopped controller
        else:
            raise ConductorError(f"Another process is already listening on {target}.")
        finally:
            probe.close()

    def resolve(handler: BaseHTTPRequestHandler) -> Principal:
        _pid, uid, _gid = credentials(handler.request)
        return peer_principal(uid, state_dir)

    handler = make_handler(database_path, safe_settings=safe_settings, resolve_principal=resolve, intents=intents, boundary="local-socket", settings_provider=settings_provider)
    previous = os.umask(0o177)
    try:
        server = _UnixHTTPServer(str(target), handler)
    finally:
        os.umask(previous)
    server.socket_path = str(target)
    os.chmod(target, 0o600)
    return server


def _resolve_credential(request: BaseHTTPRequestHandler, tokens: OperatorTokens, intents: IntentService) -> Principal:
    """A device token (``fct1.``) or a password session (``fcs1.``), each checked by its own rules; the two cannot be mistaken for one another."""
    header = request.headers.get("Authorization")
    held = request.headers.get(EMERGENCY_SESSION_HEADER)
    if header is None and held is not None:      # an emergency session opened with a one-time link (FC-EMERGENCY-EXEC); the callers that accept it say so, every other caller refuses it
        principal = intents.emergency_principal(held)
        if principal is None:
            raise IntentAuthenticationError("There is no emergency admin session. Ask for a new emergency link; a session ends after 15 idle minutes.")
        return principal
    if isinstance(header, str) and header.startswith("Bearer fcs1."):
        return intents.authenticate_session(header)
    return tokens.authenticate(header)


def build_api_server(
    listen: str, *, database_path: str, safe_settings: dict[str, Any] | None, intents: IntentService, tokens: OperatorTokens,
    allowed_origins: tuple[str, ...] | OriginHolder = (), allowed_hosts: tuple[str, ...] = (),
    allow_unspecified: bool = False, settings_provider: Callable[[], Any] | None = None, published_port: int | None = None,
    trusted_proxies: tuple[str, ...] = (), wait_for_token: bool = False, web_tls: Any = None, allow_plain_http: bool = False, require_tls: bool = False,
    strict_transport_security: bool = False,
) -> ThreadingHTTPServer | None:
    """The opt-in network listener: never binds unless some sign-in can succeed (an active access token, an active account with a password or an
    unexpired setup code, or a configured sign-in provider), and needs a credential for every data read.

    With none of those it refuses to start, or, with ``wait_for_token``, returns ``None`` (after the address and settings were
    validated) so the caller can keep waiting until one exists with nothing bound.  Unreadable state counts as none (P3-01).

    ``web_tls`` (a ``web_authority.WebTlsState``, FC-WEB-HTTPS mode ``own``) makes it a TLS 1.3 listener: its pair is loaded before anything binds, and a pair that does not load raises
    ``WebAuthorityError`` (no listener, never a plain one).

    ECO-D-113: the TLS rule is enforced HERE, at the bind, on the explicit arguments: a plain listener (``web_tls`` None) on any address other than 127.0.0.1 or ::1 is refused
    unless ``allow_plain_http``, and with ``require_tls`` a plain listener is refused on every address.  The refusal is ``ListenerPolicyError`` and nothing is bound.  It comes before
    the wait for a way to sign in, so a refused listener is never "waiting"; every argument it decides on is the one the socket below is built from."""
    host, port = parse_listen_address(listen, allow_unspecified=allow_unspecified)
    refusal = listener_policy_refusal(listen, tls=web_tls is not None, allow_plain_http=allow_plain_http, require_tls=require_tls, allow_unspecified=allow_unspecified)
    if refusal is not None:
        raise ListenerPolicyError(refusal, listen=listen, require_tls=require_tls)
    if not isinstance(allowed_origins, OriginHolder):
        allowed_origins = OriginHolder(validate_allowed_origins(allowed_origins))
    allowed_hosts = validate_allowed_hosts(allowed_hosts)
    published_port = validate_published_port(published_port)
    if not tokens.sign_in_available().any:
        if wait_for_token:
            return None
        raise ConductorError(
            f"The authenticated API listener was not started: {oc.no_sign_in_words()}. Nothing is listening until one of them exists."
        )
    if web_tls is not None:
        web_tls.load()      # (raises when the pair is missing, malformed or mismatched: nothing is bound)
    handler = make_handler(
        database_path, safe_settings=safe_settings, host=host, port=port, intents=intents, allowed_origins=allowed_origins,
        resolve_principal=lambda request: _resolve_credential(request, tokens, intents), boundary="private-network",
        check_host=True, allowed_hosts=allowed_hosts, settings_provider=settings_provider, published_port=published_port, trusted_proxies=trusted_proxies,
        tls_listener=web_tls is not None, tls_names=tuple(web_tls.names) if web_tls is not None else (), deployment=listener_deployment(),
        strict_transport_security=strict_transport_security and web_tls is not None,
    )
    version6 = ipaddress.ip_address(host).version == 6
    if web_tls is None:
        return (_AuthenticatedTCPServerV6 if version6 else _AuthenticatedTCPServer)((host, port), handler)
    server = (_AuthenticatedTLSServerV6 if version6 else _AuthenticatedTLSServer)((host, port), handler)
    server.tls_state = web_tls
    return server


class BackgroundServer:
    """Runs a server's ``serve_forever`` on one thread; ``stop`` shuts it down and joins before returning."""

    def __init__(self, server: ThreadingHTTPServer, name: str) -> None:
        self.server = server
        self.thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2}, name=name, daemon=True)

    def start(self) -> "BackgroundServer":
        self.thread.start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def _maintenance_sleep(stopping: threading.Event, seconds: float) -> None:
    """The maintenance loop's pause between ticks; it ends early when the service is stopping.  (The one place tests replace to drive ticks.)"""
    stopping.wait(seconds)


# P6-02: what the tick is doing while it holds the execution lock, in plain words, so a busy answer can say what the controller is busy with.  One controller runs per process.
MAINTENANCE_NOTE = BusyNote()
PHASE_WORDS = {
    "recover": "recovering after a restart", "apply_due_retries": "retrying work that is due", "maintain_project_lines": "tidying project branches",
    "refresh_ready": "scheduling work", "dispatch_ready": "scheduling work", "refresh_capabilities": "checking what the workers can do",
    "reconcile_runtime": "checking running work", "verify_finalized_results": "checking results a person finalized", "watch_models": "checking the model servers", "reconcile_worker_machines": "checking the work machines",
    "advance_verifications": "collecting the results of required checks", "skip_stranded_documentation": "moving on work whose documentation cannot run here", "run_assessments": "running security assessments", "integrate_ready": "integrating verified work",
    "advance_integrations": "collecting the results of integration checks", "advance_environment_checks": "collecting the results of environment checks",
    "perform_environment_advance_requests": "starting requested environment parts",
    "advise_approvals": "preparing approval advice", "reap_runner_directories": "cleaning up finished runs",
}


def _maintenance_phase(controller: Controller, phase: str, call: Any) -> Any:
    """Run one maintenance phase; log, audit once (deduplicated), and continue when it raises (FR-01)."""
    with MAINTENANCE_NOTE.doing(PHASE_WORDS.get(phase, "other work")):
        return _maintenance_phase_run(controller, phase, call)


def _maintenance_phase_run(controller: Controller, phase: str, call: Any) -> Any:
    isolate = getattr(controller, "isolated_phase", None)
    if isolate is not None:
        return isolate(f"maintenance.{phase}", call)
    try:  # a controller double without fault isolation: still never let one phase stop the loop
        return call()
    except Exception as exc:
        LOG.warning("maintenance phase %s failed: %s", phase, type(exc).__name__)
        return None


API_LISTENER_THREAD = "forgecommand-authenticated-api"
LOOPBACK_LISTENER_THREAD = "forgecommand-loopback-read"
API_LISTENER_TOKEN_CHECK_SECONDS = 3.0
CAPABILITY_REFRESH_MIN_SECONDS = 30.0
CAPABILITY_REFRESH_AHEAD_SECONDS = 15  # re-check shortly before the evidence expires, so it never shows as stale between checks
_capability_refresh_at: "weakref.WeakKeyDictionary[Any, float]" = weakref.WeakKeyDictionary()


def refresh_stale_capabilities(controller: Controller) -> bool:
    """Keep capability health current while the controller runs.  The registry goes stale a minute after each check; without this
    an idle controller looked unhealthy, and `capabilities --refresh` cannot run beside `serve`.  The newest local row tells when
    the last check ran; it is re-checked 15 seconds before it expires.  The check is light (each endpoint's model list, bounded), attempted at most every 30 seconds, and audited
    only when availability changes.  Returns whether a refresh ran."""
    rows = controller.db.query("SELECT MAX(stale_after) newest FROM worker_capabilities WHERE machine_id=?", (LOCAL_MACHINE_ID,))
    due = (datetime.now(UTC) + timedelta(seconds=CAPABILITY_REFRESH_AHEAD_SECONDS)).isoformat(timespec="seconds")
    if rows and rows[0]["newest"] is not None and rows[0]["newest"] > due:
        return False
    last = _capability_refresh_at.get(controller)
    if last is not None and time.monotonic() - last < CAPABILITY_REFRESH_MIN_SECONDS:
        return False
    _capability_refresh_at[controller] = time.monotonic()
    controller.refresh_capabilities()
    return True


def apply_assessment_gate(controller: Controller) -> list[dict[str, Any]]:
    """The gate step of the assessment phase: for work whose policy profile turns the gate on, rework or escalate a task whose steps finished at or above the severity (imported when first needed)."""
    from .assessment_runs import apply_gate
    return apply_gate(controller)


WORK_THREAD_SERVICES = ("_check_runs", "_assessment_runs", "_approval_advice")   # the controller's services whose threads run_maintenance_cycle starts (each made when first needed)


def stop_work_threads(controller: Any, timeout: float = 3.0) -> list[str]:
    """At shutdown: each service in ``WORK_THREAD_SERVICES`` the controller has made starts nothing further, tells its running work to stop and is waited for, ``timeout`` seconds in all.
    Returns the names of the threads still running.  A service that was never made started nothing and is not made here."""
    deadline = time.monotonic() + timeout
    late: list[str] = []
    for name in WORK_THREAD_SERVICES:
        service = getattr(controller, name, None)
        stop = getattr(service, "stop", None)
        names = stop(timeout=max(0.0, deadline - time.monotonic())) if callable(stop) else None
        if isinstance(names, list):          # (a test double's stop may return anything)
            late.extend(item for item in names if isinstance(item, str))
    return late


def run_maintenance_cycle(controller: Controller) -> None:
    """One scheduling tick.  Deferred retries are applied before readiness so a due retry is dispatchable in this
    same cycle; each phase is isolated, so one failing phase is recorded and the others still run."""
    _maintenance_phase(controller, "apply_due_retries", controller.apply_due_retries)
    # 11q-2c: steps planned on a project line the default branch does not hold are stopped before readiness could prepare them (throttled inside), and unneeded line references are removed.
    lines = getattr(controller, "maintain_project_lines", None)
    if lines is not None:
        _maintenance_phase(controller, "maintain_project_lines", lines)
    _maintenance_phase(controller, "refresh_ready", controller.refresh_ready)
    # Capability health is kept current here, so the dashboard and `status` never show an idle controller as stale.
    if getattr(controller, "refresh_capabilities", None) is not None:
        _maintenance_phase(controller, "refresh_capabilities", lambda: refresh_stale_capabilities(controller))
    _maintenance_phase(controller, "reconcile_runtime", controller.reconcile_runtime)
    # PX-1i I7: a result a person finalized (left at RESULT_PENDING when its run's lease was released) gets its verification started here.
    finalized = getattr(controller, "verify_finalized_results", None)
    if finalized is not None:
        _maintenance_phase(controller, "verify_finalized_results", finalized)
    # FC-43c2a: while work runs on a local endpoint, read its server now and then and hold the endpoint if it changed (running work is never stopped).
    _maintenance_phase(controller, "watch_models", lambda: watch_models(controller))
    # Stage 18a: enrolled machines - their test jobs, their readiness evidence and the partial work that came back late.
    machines = getattr(controller, "reconcile_worker_machines", None)
    if machines is not None:
        _maintenance_phase(controller, "reconcile_worker_machines", machines)
    _maintenance_phase(controller, "dispatch_ready", controller.dispatch_ready)
    # P6-02: required checks run on background threads; a finished (or lost) check job is collected (or re-run) here, under the lock, on the next tick.
    collect = getattr(controller, "advance_verifications", None)
    if collect is not None:
        _maintenance_phase(controller, "advance_verifications", collect)
    # FC-27.2 (D-077): security-assessment steps of verified work run before integration is considered (the controller calls the service on a background thread that writes only event rows; a result
    # at or above a gate's severity is sent back for rework here, never from the thread).  Nothing here moves a task forward.
    assessments = getattr(controller, "assessment_runs", None)
    if assessments is not None:
        _maintenance_phase(controller, "run_assessments", lambda: (assessments().run_pending(), apply_assessment_gate(controller)))
    # P8-01 residual: a task left in DOCUMENTING with a queued job no runtime here can run continues (job skipped, noted) before integration is considered.
    skip_documentation = getattr(controller, "_skip_stranded_documentation", None)
    if skip_documentation is not None:
        _maintenance_phase(controller, "skip_stranded_documentation", skip_documentation)
    _maintenance_phase(controller, "integrate_ready", controller.integrate_ready)
    # P6-02 part 3: post-integration checks also run on a background thread; a finished (or lost) one is collected (or re-run) here, under the lock.
    collect_integrations = getattr(controller, "advance_integrations", None)
    if collect_integrations is not None:
        _maintenance_phase(controller, "advance_integrations", collect_integrations)
    # P6-02 part 3b: an environment node waiting on (or just released from) a background check job is advanced here, under the lock, with no launch authority.
    collect_environment = getattr(controller, "advance_environment_checks", None)
    if collect_environment is not None:
        _maintenance_phase(controller, "advance_environment_checks", collect_environment)
    # FC-PX-9 N2: one requested "start ready parts" (a mark written by environment.advance) is performed here, under the lock, at most one per pass; skipped while any switch is on.
    perform_requests = getattr(controller, "perform_environment_advance_requests", None)
    if perform_requests is not None:
        _maintenance_phase(controller, "perform_environment_advance_requests", perform_requests)
    # Stage 17b.1: work that reached the person's decision gets the approval recommender's advice in the background; it never changes state or waits for anything.
    advice = getattr(controller, "approval_advice", None)
    if advice is not None:
        _maintenance_phase(controller, "advise_approvals", lambda: advice().advise_pending())
    # FR-16: private runner directories of runs whose shutdown and release are already proven are removed here.
    reap = getattr(controller, "reap_acp_runner_directories", None)
    if reap is not None:
        _maintenance_phase(controller, "reap_runner_directories", reap)
    _maintenance_phase(controller, "sweep_uploads", lambda: _sweep_uploads(controller))


def _uploads_store(controller: Any) -> Any:
    """The staging store of the controller's runtime directory, or ``None`` for a controller that has none (a test double)."""
    from . import uploads
    runtime = getattr(getattr(controller, "settings", None), "runtime_dir", None)
    return uploads.for_runtime(os.fspath(runtime)) if isinstance(runtime, (str, os.PathLike)) else None


def _sweep_uploads(controller: Any, *, at_start: bool = False) -> int:
    """FC-UPLOAD-INTENT: remove staged uploads that are expired, orphaned or in a session that has ended (bounded per tick); at controller start also every partial file.  Touches nothing outside ``<runtime>/uploads/``."""
    store = _uploads_store(controller)
    if store is None:
        return 0
    if at_start:
        return int(store.sweep_start())
    live = {str(row[0]) for row in controller.db.query("SELECT session_id FROM password_sessions WHERE ended_at IS NULL")}
    return int(store.sweep_tick(live_session=lambda session: session.removeprefix("ps-") in live))


def stop_signal_handler(stopping: threading.Event) -> Callable[[int, Any], None]:
    """The handler `serve` installs for SIGTERM and SIGINT: it sets `stopping`, but only in the controller's own process.  A child forked from the
    controller (an endpoint probe its parent ends with SIGTERM) inherits the handler; there it ends on the signal instead of telling the controller to stop."""
    from .worker.main import this_process_only     # (lazy: the worker package is not needed until the controller runs)
    return this_process_only(stopping.set)


def serve(controller: Controller, host: str = "127.0.0.1", port: int = 8765,
          *, controller_lock: ControllerLock | None = None, **options: Any) -> None:
    """Run the controller loop while holding the single-controller lock.

    A caller that must start the controller (and migrate its database) only
    after winning the lock passes the lock it already holds; otherwise it is
    taken here.  Either way it is released when the loop ends.
    """
    lock = controller_lock or acquire_controller_lock(Path(controller.db.path).parent, purpose="serve")
    try:
        docs_sync.ensure_folder(Path(controller.db.path).parent)      # a new install, and an install from before this, gets the documents folder at the next start
        # PX-R6 S6 (ECO-D-143): the reader-ceiling record persisted before this start is read here, once, on its own thread and within a deadline (a stalled read never holds the
        # start; it reads ``read_timeout``); health and the Status page read the kept result from memory and no request ever opens the file
        from .worker_routes import READER_CEILING_EVENTS
        READER_CEILING_EVENTS.load_persisted(Path(controller.db.path).parent)
        _serve_loop(controller, host, port, **options)
    finally:
        lock.release()


def _serve_loop(controller: Controller, host: str = "127.0.0.1", port: int = 8765,
                *, maintenance_interval_seconds: float = 1.0, desktop_state_root: str | None = None,
                desktop_notifications: bool = False, notification_backend: Any | None = None,
                control_socket: str | None = None, api_listen: str | None = None,
                api_allowed_origins: tuple[str, ...] = (), api_allowed_hosts: tuple[str, ...] = (),
                api_allow_unspecified: bool = False, worker_listen: str | None = None, worker_names: tuple[str, ...] = (),
                worker_allow_unspecified: bool = False, api_published_port: int | None = None,
                api_trusted_proxies: tuple[str, ...] = (), api_require_tls: bool = False, api_allow_plain_http: bool = False,
                packaged_install: bool = False, web_tls: Any = None, api_saved_origins: tuple[str, ...] | None = None, service_unit: bool = False) -> None:
    """Every setting arrives as an explicit value (the CLI passes ``serve_config.ServeConfig.serve_options()``); nothing here reads the process environment for a serve
    setting.  ``web_tls`` is the controller.json setting the ServeConfig read; a direct caller that passes none gets the controller's own loaded setting.
    ECO-D-115 S2: ``api_trusted_proxies`` is the COMPLETE resolved list (flags or variable plus controller.json's trusted_proxies, joined by resolve_serve_config); the
    bind reads no saved proxy list.  ``api_saved_origins`` is the saved origin list at resolution (a direct caller that passes None gets the controller's)."""
    _require_loopback(host)
    # NF3e2b: ``api_allowed_origins`` are the ``--api-allow-origin`` flags, fixed for this run; the saved ``api_allow_origins`` join them in the holder and follow every save.
    saved_origins = controller.settings.api_allow_origins if api_saved_origins is None else api_saved_origins
    origin_holder = OriginHolder(validate_allowed_origins(api_allowed_origins), validate_allowed_origins(saved_origins)) if api_listen else None
    api_allowed_hosts = validate_allowed_hosts(api_allowed_hosts)
    api_published_port = validate_published_port(api_published_port)
    if desktop_notifications and (not desktop_state_root or not Path(desktop_state_root).is_absolute()):
        raise ConductorError("desktop notification state root must be an absolute path")
    stopping = threading.Event()
    safe_settings = {"rollout_mode": controller.settings.rollout_mode,
                     "configured_worker_limit": controller.settings.worker_limit,
                     "inference_slot_count": controller.settings.inference_slots,
                     "inference_primary_harness": controller.settings.inference_primary_harness,
                     "endpoint_identities": {
                         f"{transport_adapter_id(controller.settings.omp_execution_transport)}:{endpoint.endpoint_id}": {
                             "endpoint_id": endpoint.endpoint_id,
                             "harness": endpoint.harness,
                             "model_identity": endpoint.model_identity,
                         }
                         for endpoint in controller.settings.inference_endpoints
                     }}
    # The read-only status routes derive the qualification item from configuration re-read from the root (stat cached); they never hold the Controller.
    root = getattr(controller.settings, "root", None)
    settings_provider = None if root is None else (lambda: Settings.from_root(root))
    # Intent execution shares one lock with the maintenance tick so a controller method never runs concurrently with scheduling in this process.
    execution_lock = threading.RLock()
    intents: IntentService | None = None
    # SOL-MAX H-01: ONE transport-neutral service drives the lifecycle sweeps, the admin sweeps, the loopback emergency paths and (when asked for) the socket and API servers.
    # The optional transports must never decide whether the controller's lifecycle work runs.
    if root is not None or control_socket or api_listen:
        intents = IntentService(controller.db, root=controller.settings.root, controller_provider=lambda: controller, execution_lock=execution_lock, busy_note_provider=MAINTENANCE_NOTE.get)
    server = ThreadingHTTPServer((host, port), make_handler(str(controller.db.path), safe_settings=safe_settings, host=host, port=port, settings_provider=settings_provider,
                                                            intents=intents, emergency_admin=intents is not None))
    bound_address = getattr(server, "server_address", None)
    database_path = getattr(controller.settings, "database", None)
    if database_path is not None and isinstance(bound_address, tuple) and len(bound_address) >= 2:      # a real bound address and a database path exist
        with contextlib.suppress(OSError):
            write_loopback_record(Path(database_path).parent, port=int(bound_address[1]))
    # Stage 18a: the machines that connect out reach this controller through the pull adapter; the listener they connect to exists only when it is asked for (--worker-listen).
    worker_listener: Any = None
    # Stage 18b: the pull adapter, with Kubernetes clusters (when an administrator adds one) routed to pods; with no cluster it is the pull adapter alone.
    if getattr(controller, "machine_adapter", None) is None and hasattr(controller, "enrollment"):
        from .kube_adapter import build_machine_adapter
        controller.machine_adapter = build_machine_adapter(controller)
    cluster_watchers: Any = None
    if hasattr(getattr(controller, "machine_adapter", None), "gateway") and hasattr(controller, "clusters"):
        from .kube_watch import ClusterWatchers
        cluster_watchers = ClusterWatchers(controller.clusters, controller.machine_adapter.gateway)
    # Stage 18c: what a machine's requests mean does not depend on how they arrive.  The worker service is built whether or not the TLS listener is asked for, because SSH machines (added by
    # an administrator; there are none on a fresh install) reach it through sessions the controller opens itself.
    worker_service: Any = None
    ssh_sessions: Any = None
    if hasattr(controller, "enrollment") and hasattr(controller, "ssh_machines"):
        from .worker_service import WorkerService
        activity_store = None
        try:
            from .activity import ActivityStore
            activity_store = ActivityStore(controller.db)
        except ImportError:   # (the feed is optional)
            activity_store = None
        worker_service = WorkerService(controller.db, controller.enrollment, controller.settings.runtime_dir, activity=activity_store,
                                       pod_verifier=getattr(controller.machine_adapter, "pod_verifier", None), settings=lambda: controller.settings,
                                       project_cache=getattr(controller, "project_cache", None))
        from .ssh_sessions import SshSessionManager
        from .ssh_transport import sweep_key_files
        with contextlib.suppress(OSError):
            sweep_key_files(Path(controller.settings.database).parent)      # (a key file a crash left behind is removed before any session starts)
        ssh_sessions = SshSessionManager(controller.db, controller.enrollment, worker_service, controller.ssh_machines, controller.ssh_connector())
        controller.ssh_sessions_manager = ssh_sessions
    if worker_listen:
        from .worker_listener import WorkerListener
        worker_listener = WorkerListener(worker_service, controller.enrollment, controller.enrollment.authority, listen=worker_listen, names=list(worker_names),
                                         allow_unspecified=worker_allow_unspecified)
    # Optional authenticated entry points.  Both are off unless asked for; the
    # default listener above stays the loopback-only read API.
    background: list[BackgroundServer] = []
    api_waiting = False
    api_server_args: dict[str, Any] = dict(
        database_path=str(controller.db.path), safe_settings=safe_settings, intents=intents, tokens=OperatorTokens(controller.db),
        allowed_origins=origin_holder, allowed_hosts=api_allowed_hosts, allow_unspecified=api_allow_unspecified,
        settings_provider=settings_provider, published_port=api_published_port, trusted_proxies=tuple(dict.fromkeys(api_trusted_proxies)))
    # FC-WEB-HTTPS: with web_tls mode own the authenticated listener is TLS 1.3 or it does not exist.  A pair that does not load at start means no authenticated listener and a plain
    # message (the loopback page stays up so the person can repair it), never plain HTTP.
    web_tls_state: Any = None
    web_tls_problem: list[str | None] = [None]
    web_tls_setting = web_tls if web_tls is not None else getattr(controller.settings, "web_tls", None)
    if api_listen and web_tls_setting is not None and web_tls_setting.mode == "own":
        from .web_authority import WebAuthority, WebTlsState
        web_tls_state = WebTlsState(WebAuthority(Path(controller.settings.database).parent), web_tls_setting.names)
    api_server_args["web_tls"] = web_tls_state
    api_server_args["allow_plain_http"] = api_allow_plain_http
    api_server_args["strict_transport_security"] = bool(getattr(controller.settings, "listener_strict_transport_security", False))
    api_server_args["require_tls"] = api_require_tls
    # ECO-D-113: build_api_server applies the TLS rule at the bind.  When it refuses (ListenerPolicyError), nothing is bound, now or later: a packaged install and an
    # --api-require-tls unit keep running with the listener closed and say so in ONE log line; a hand-run `serve` stops with the error (exit non-zero).
    tls_blocked = False
    try:
        if control_socket or api_listen:
            state_dir = Path(controller.settings.database).parent
            if control_socket:
                background.append(BackgroundServer(build_control_socket_server(
                    control_socket, database_path=str(controller.db.path), safe_settings=safe_settings, intents=intents, state_dir=state_dir,
                    settings_provider=settings_provider), "forgecommand-control-socket"))
            if api_listen:
                try:
                    first_api = build_api_server(api_listen, wait_for_token=True, **api_server_args)
                except ListenerPolicyError as exc:
                    if not (packaged_install or service_unit):      # an unmarked hand-run stops with the error (ECO-D-115 S3)
                        if exc.require_tls:
                            raise ConductorError(HAND_RUN_REQUIRE_TLS.format(listen=api_listen)) from exc
                        raise
                    tls_blocked = True
                    first_api = None
                    web_tls_problem[0] = str(exc) if exc.require_tls else PACKAGED_LISTENER_CLOSED.format(listen=api_listen)
                    LOG.error("the authenticated listener was not started: %s", web_tls_problem[0])
                except WebAuthorityError as exc:
                    web_tls_problem[0] = str(exc)
                    LOG.error("the authenticated listener was not started: %s", exc)
                    first_api = None
                if tls_blocked:
                    api_waiting = True
                elif first_api is None:        # no way to sign in yet: nothing is bound; the maintenance loop starts the listener once one exists
                    api_waiting = True
                    LOG.info("the authenticated listener at %s is not listening yet: %s", api_listen, oc.no_sign_in_words())
                else:
                    background.append(BackgroundServer(first_api, API_LISTENER_THREAD))
    except Exception:
        for item in background:
            item.server.server_close()
        server.server_close()
        raise
    pump: DesktopNotificationPump | None = None
    pump_thread: threading.Thread | None = None
    pump_stop = threading.Event()
    if desktop_notifications and desktop_state_root:
        candidate = DesktopNotificationPump(controller.db.path, desktop_state_root, backend=notification_backend)
        if candidate.initialize():
            pump = candidate

    if origin_holder is not None:
        controller.origin_holder = origin_holder          # a saved change of api_allow_origins reaches the listener through the controller's live apply
        if intents is not None:
            intents.origin_source = origin_holder.current
            held = origin_holder
            intents.origin_flags = lambda: held.flags      # issues row 151: the Admin card lists them and its Remove dialog names them
    if intents is not None:
        intents.credentials.remember_days_source = lambda: controller.settings.remembered_sign_in_days   # AUTH-12: follows every live apply of the setting
    stop = stop_signal_handler(stopping)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    LOG.info("controller started host=%s port=%s rollout=%s", host, port, controller.settings.rollout_mode)
    # Recovery is a one-time owner action.  HTTP request handling is unable to
    # reach it, and subsequent maintenance happens only on this monotonic
    # cadence rather than once per browser refresh.
    # FR-01: an unexpected recovery fault must not stop the service from starting; per-row faults are already
    # isolated inside recover(), and anything that escapes it is recorded and left to the maintenance cycle.
    recovered = _maintenance_phase(controller, "recover", controller.recover) is not None
    # REL-05: whether recovery completed and when the last cycle completed are kept where `health --probe`, `status` and the Status page read them
    maintenance_record = maintenance_state.Recorder(controller.db, interval_seconds=maintenance_interval_seconds, faults=controller if hasattr(controller, "open_faults") else None)
    maintenance_record.recovery(recovered)
    _maintenance_phase(controller, "sweep_uploads", lambda: _sweep_uploads(controller, at_start=True))      # (FC-UPLOAD-INTENT: whatever a stopped controller left staged is removed before anything is served)
    try:      # FC-37.13c1: a crash can leave the scratch folders of a folder import (nothing else is using them yet): the workspace's `.folder-import-*` and the plans' scratch folder
        from .folder_import import sweep_scratch
        sweep_scratch(controller.settings.workspace_directory())
        if intents is not None:
            intents.work_plans.sweep()
    except Exception:  # noqa: BLE001 - leftovers only cost disk space; the periodic sweep tries the plans' folder again
        LOG.warning("the scratch folders of earlier folder imports could not be swept")
    if pump is not None:
        def run_pump() -> None:
            while not pump_stop.wait(DESKTOP_POLL_INTERVAL_SECONDS):
                try: pump.poll()
                except Exception: LOG.warning("desktop presentation pump unavailable")
        pump_thread = threading.Thread(target=run_pump, name="forgecommand-desktop-presentation", daemon=True)
        pump_thread.start()
    for item in background:
        item.start()
    if worker_listener is not None:
        worker_listener.start()
        LOG.info("worker listener started address=%s", worker_listener.address)
    if hasattr(controller, "enrollment"):
        # P10-03: the Admin page fills the enrollment command from these (an empty tuple: no listener, so a code would be useless and the page says how to turn it on).
        controller.worker_listener_addresses = worker_listener.reachable_addresses() if worker_listener is not None else ()
        try:
            write_worker_listener_record(Path(controller.settings.database).parent, controller.worker_listener_addresses)
        except OSError:
            LOG.warning("could not record the worker listener addresses; the command line will show a placeholder address", exc_info=True)
    if control_socket:
        try:
            write_control_socket_record(Path(controller.settings.database).parent, str(control_socket))
        except OSError:
            LOG.warning("the control socket record could not be written; the sign-in command line will test a provider setting in its own process")
    listener_record: dict[str, str] = {"address": ""}

    def publish_api_record(*, waiting: bool) -> None:
        """Facts for `doctor` (read-only elsewhere): where the authenticated listener is bound, or that it waits until some way to sign in exists."""
        state_directory = Path(controller.settings.database).parent
        if not waiting:
            bound = next(item.server for item in background if item.thread.name == API_LISTENER_THREAD).server_address
            listener_record["address"] = f"{'[' + str(bound[0]) + ']' if ':' in str(bound[0]) else bound[0]}:{bound[1]}"
        else:
            listener_record["address"] = str(api_listen)

        def project_origins(origins: tuple[str, ...]) -> None:
            write_api_listener_record(state_directory, address=listener_record["address"], allowed_origins=origins, allowed_hosts=api_allowed_hosts, waiting=waiting, start_line=origin_holder.flags if origin_holder is not None else (),
                                      tls=web_tls_state is not None, tls_names=web_tls_state.names if web_tls_state is not None else (), tls_problem=web_tls_problem[0])
        controller.origin_projector = project_origins        # rewritten after each saved change; a failed write never undoes the change
        project_origins(origin_holder.snapshot())

    if api_listen:
        try:       # best effort; never blocks serving
            publish_api_record(waiting=api_waiting)
        except (OSError, StopIteration, ValueError):
            LOG.warning("authenticated listener record could not be written; doctor will not report the listener")
    next_listener_check = time.monotonic() + API_LISTENER_TOKEN_CHECK_SECONDS
    next_maintenance = time.monotonic()
    next_plan_sweep = next_maintenance + WORK_PLAN_SWEEP_SECONDS
    next_plan_recovery = next_maintenance
    next_unattended = next_maintenance
    next_admin_sweep = next_maintenance + ADMIN_SESSION_SWEEP_SECONDS
    next_listener_credentials = next_maintenance + WORKER_LISTENER_CREDENTIAL_SECONDS
    next_web_credentials = next_maintenance + 60.0      # (the first check soon after start; then every WORKER_LISTENER_CREDENTIAL_SECONDS)
    next_cluster_sync = next_maintenance
    next_ssh_sync = next_maintenance
    next_callbacks = next_maintenance
    # P6-02: the loopback listener runs on its own thread, so it keeps answering while a maintenance tick holds the execution lock.
    loopback = BackgroundServer(server, LOOPBACK_LISTENER_THREAD)
    try:
        loopback.start()
    except BaseException:
        server.server_close()
        raise
    try:
        while not stopping.is_set():
            now = time.monotonic()
            if api_waiting and not tls_blocked and now >= next_listener_check:
                next_listener_check = now + API_LISTENER_TOKEN_CHECK_SECONDS
                try:     # a way to sign in exists: start the listener exactly as at startup; a failed bind is logged and tried again later
                    deferred = build_api_server(api_listen, wait_for_token=True, **api_server_args) if api_listen else None
                    if deferred is not None:
                        started = BackgroundServer(deferred, API_LISTENER_THREAD)
                        background.append(started)
                        try:
                            started.start()
                            api_waiting = False
                        except BaseException:
                            background.remove(started)
                            deferred.server_close()
                            raise
                        web_tls_problem[0] = None
                        LOG.info("authenticated listener started: a way to sign in now exists")
                        try:
                            publish_api_record(waiting=False)
                        except (OSError, StopIteration, ValueError):
                            LOG.warning("authenticated listener record could not be written; doctor will not report the listener")
                except WebAuthorityError as exc:
                    if web_tls_problem[0] != str(exc):       # said once per distinct problem, not every few seconds
                        web_tls_problem[0] = str(exc)
                        LOG.error("the authenticated listener was not started: %s", exc)
                        with contextlib.suppress(OSError, StopIteration, ValueError):
                            publish_api_record(waiting=True)
                except Exception as exc:  # noqa: BLE001
                    LOG.warning("the authenticated listener could not be started yet (%s); it is tried again shortly", type(exc).__name__)
            if ssh_sessions is not None and now >= next_ssh_sync:
                next_ssh_sync = now + SSH_SESSION_SYNC_SECONDS
                try:  # one session thread for each SSH machine that is not refused or revoked; they write evidence rows only and never take the execution lock
                    ssh_sessions.sync()
                except Exception:  # noqa: BLE001
                    LOG.warning("the SSH sessions could not be started or stopped")
            if cluster_watchers is not None and now >= next_cluster_sync:
                next_cluster_sync = now + CLUSTER_WATCH_SYNC_SECONDS
                try:  # one watch thread for each cluster that can run steps; they only write evidence rows and never take the execution lock
                    cluster_watchers.sync()
                except Exception:  # noqa: BLE001
                    LOG.warning("the cluster watches could not be started or stopped")
            if web_tls_state is not None and web_tls_state.loaded and now >= next_web_credentials:
                next_web_credentials = now + WORKER_LISTENER_CREDENTIAL_SECONDS
                if web_tls_state.refresh():      # renewed at a third of its life left; the new pair replaces the live context only after it loaded and carries the names
                    web_tls_problem[0] = None
                    LOG.info("the web address's certificate was renewed")
                elif web_tls_state.warning and web_tls_state.warning != web_tls_problem[0]:
                    web_tls_problem[0] = web_tls_state.warning
                    LOG.warning("%s", web_tls_state.warning)
            if worker_listener is not None and now >= next_listener_credentials:
                next_listener_credentials = now + WORKER_LISTENER_CREDENTIAL_SECONDS
                try:  # the worker listener's own certificate is renewed before it runs out and loaded into the running listener
                    if worker_listener.refresh_credentials():
                        LOG.info("the worker listener's certificate was renewed")
                except Exception:  # noqa: BLE001
                    LOG.warning("the worker listener's certificate could not be checked or renewed; it is tried again later")
            if intents is not None and now >= next_plan_sweep:
                next_plan_sweep = now + WORK_PLAN_SWEEP_SECONDS
                try:  # expired plans release their planner record; failure here only delays that
                    intents.work_plans.sweep()
                    intents.requests.sweep()
                except Exception:  # noqa: BLE001
                    LOG.warning("unconfirmed work plans or old requests could not be swept")
                try:  # passed results nobody decided on expire and put dispatch back (D-029)
                    intents.requalifier.sweep()
                except Exception:  # noqa: BLE001
                    LOG.warning("a Fleet requalification could not be swept")
            if intents is not None and now >= next_callbacks:
                next_callbacks = now + CALLBACK_TICK_SECONDS
                intents.run_callbacks()      # FC-28: job events are detected (at most every 5 s) and due deliveries are handed to their own threads; it never raises and never waits for a receiver
                intents.run_projector()      # FC-30: requests are linked to work projects and the controller's records become messages (at most every 5 s, on its own thread; never raises, never waits)
            if now >= next_admin_sweep:
                next_admin_sweep = now + ADMIN_SESSION_SWEEP_SECONDS
                try:  # an admin session whose token or account no longer qualifies, or that is idle, ends here (and is audited)
                    if intents is not None:
                        intents.credentials.sweep()   # sign-ins that ran out their time or whose account is gone end here (and are audited) ...
                        intents.oidc.sweep()          # ... and so do provider sign-ins once the provider is off (and stale pending sign-ins go)
                        intents.admin_sessions.revalidate_all()   # ... and so do the admin sessions that were bound to them
                        intents.emergency.sweep()
                except Exception:  # noqa: BLE001
                    LOG.warning("admin sessions could not be checked")
            if now >= next_maintenance:
                with execution_lock:
                    if not recovered:  # keep retrying a failed startup recovery until it completes once
                        recovered = _maintenance_phase(controller, "recover", controller.recover) is not None
                        maintenance_record.recovery(recovered)
                    # Recovery reconciles leases, runners, integrations, and intents left by the previous
                    # process.  Scheduling before it has succeeded once could dispatch or integrate against
                    # unreconciled state, so the read-only API keeps serving but no phase runs until then.
                    if recovered:
                        run_maintenance_cycle(controller)
                        if intents is not None and now >= next_plan_recovery:
                            next_plan_recovery = now + PLAN_RECOVERY_SECONDS
                            with MAINTENANCE_NOTE.doing("recovering plans and jobs"):
                                intents.recover_jobs()   # FC-21.2: a job's ready plan that a restart left unconfirmed is judged against its template (once; a held plan not sooner than a minute later)
                                intents.recover_plans()  # D-031: bounded, recorded repair of confirmed plans that cannot run; never starts a corrected plan
                        if intents is not None and now >= next_unattended:
                            next_unattended = now + UNATTENDED_RENEWAL_SECONDS
                            try:  # QF-6e2 (R4): with the setting on, an expiring qualification is renewed without a person when nothing else is going on
                                with MAINTENANCE_NOTE.doing("renewing the Fleet qualification"):
                                    intents.requalifier.maybe_start_unattended()
                            except Exception:  # noqa: BLE001
                                LOG.warning("an unattended renewal could not be judged")
                        maintenance_record.cycle_completed()
                next_maintenance = now + maintenance_interval_seconds
            _maintenance_sleep(stopping, max(0.01, min(1.0, next_maintenance - time.monotonic())))
    finally:
        loopback.stop()                          # first: no request is served once the record below is gone
        maintenance_record.stopped()             # a stopped controller is not read as a stalled one (never raises)
        if database_path is not None:           # the records exist only when the controller has a database path (see the start of this loop)
            clear_loopback_record(Path(database_path).parent)
            clear_worker_listener_record(Path(database_path).parent)
            if control_socket:
                clear_control_socket_record(Path(database_path).parent)
            if api_listen:
                clear_api_listener_record(Path(database_path).parent)
        if worker_listener is not None:
            worker_listener.stop()
        if ssh_sessions is not None:
            ssh_sessions.stop()
        if cluster_watchers is not None:
            cluster_watchers.stop()
        for item in background:
            item.stop()
        if intents is not None:      # the sweeps started above end before serve() returns: nothing writes under state/ afterwards
            try:
                late = intents.stop_background(timeout=3.0)
            except Exception:  # noqa: BLE001 - shutdown goes on: the server is closed and the presentation pump is joined below
                LOG.warning("the background sweeps could not be stopped at shutdown", exc_info=True)
                late = []
            if late:
                LOG.warning("a background sweep did not end in time at shutdown: %s", ", ".join(late))
        try:   # the check, assessment and advice threads the maintenance cycle started end before serve() returns, too (an interrupted one is run again by the next controller, as after a crash)
            late = stop_work_threads(controller, timeout=3.0)
        except Exception:  # noqa: BLE001 - shutdown goes on, as above
            LOG.warning("the check and assessment threads could not be stopped at shutdown", exc_info=True)
            late = []
        if late:
            LOG.warning("a check or assessment thread did not end in time at shutdown: %s", ", ".join(late))
    server.server_close()
    pump_stop.set()
    if pump_thread is not None: pump_thread.join(timeout=3)
    if pump is not None: pump.close()
    LOG.info("controller stopped")
