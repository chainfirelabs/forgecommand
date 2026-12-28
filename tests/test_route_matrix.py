"""FC-37.5a1: the route matrix.  Pins today's HTTP behaviour of every browser-facing route, over real HTTP, before dispatch is replaced.

One seeded world serves four shapes of the one handler class: ``loopback`` (no sign-in, no intents), ``loopback-emergency`` (the normal ``serve``), ``socket`` (a peer
identity on a Unix socket) and ``network`` (a token).  Every request is answered once and recorded in ``tests/fixtures/route_matrix.json``: status, content type, which
response it is (a page or asset by body name and hash; a JSON answer by its top-level keys, its ``data`` keys and a value seeded unique to the route where the world has
one), the allowed headers, and the declared and actual body length.

The fixture is what the code does today, quirks included.  It is regenerated only on purpose:

    FORGECOMMAND_REGENERATE_ROUTE_MATRIX=1 python3 -m unittest tests.test_route_matrix.MatrixTests.test_the_answers_are_the_fixture

Normalised, because it differs between runs or with the order of the requests: the document id in a path or a message (written ``{document}``); and, for the routes in
``VARYING`` (the audit trail, timeline, dashboard, metrics, attention list and the admin overview, which hold rows and counts that the requests themselves add), the body length and a list's
count, written ``varies``.  Everything else is exact.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import random
import socket
import sqlite3
import unittest
from contextlib import closing
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import patch

from forgecommand import service as service_module
from forgecommand.service import EMERGENCY_SESSION_HEADER, BackgroundServer, make_handler
from tests import fast_fixtures
from tests import test_activity_route as tar
from tests.test_intent_transports import UnixConnection

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "route_matrix.json"
REGENERATE = "FORGECOMMAND_REGENERATE_ROUTE_MATRIX"
ATTEMPT = "attempt-1"
UNKNOWN_ATTEMPT = "attempt-nothing"
DOCUMENT_BODY = b"# Matrix plan\n\nmatrix-document-marker\n"
EVENT_PATH = "src/matrix-marker.py"
LONG = "{long}"
HEADERS = ("Allow", "WWW-Authenticate", "Cache-Control", "X-ForgeCommand-Data-Boundary", "Content-Security-Policy", "Content-Disposition", "X-Content-Type-Options",
           "X-ForgeCommand-Document-Digest", "X-Content-SHA256", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy")

SHAPES = ("loopback", "loopback-emergency", "socket", "network")
# identity -> shapes it is sent to.  The loopback shapes take no credential, so the signed-in identities are sent to the network only; the socket's one identity is its peer.
IDENTITIES: dict[str, tuple[str, ...]] = {
    "none": ("loopback", "loopback-emergency", "network"),
    "peer": ("socket",),
    "reader": ("network",),
    "admin": ("network",),
    "hub": ("network",),
    "session": ("loopback-emergency",),      # a valid emergency administrator session
    "badhost": ("loopback-emergency",),      # no session, a Host that is not the loopback address
    "forwarded": ("loopback-emergency",),    # no session, a forwarded header
}

PAGES = ("/", "/dashboard", "/work", "/work/pj-0123456789abcdef", "/work/pj-0123456789abcdef/m-0123456789abcdef", "/work/x", "/work/a/b", "/status", "/status/waiting", "/status/repair",
         "/status/canceled", "/status/other", "/status/waiting/x", "/admin", "/sign-in", "/sign-in?code=x&state=y", "/sign-in?bogus=1", "/account", "/skills", "/environments", "/docs", "/agent-map",
         "/review", "/review/rq-0123456789abcdef", "/review/rq-xyz", "/admin/", "/status/")
ASSETS = ("/assets/account.js", "/assets/admin.js", "/assets/agent-map.css", "/assets/agent-map.js", "/assets/dashboard.css", "/assets/dashboard.js",
          "/assets/docs.js", "/assets/environments.js", "/assets/fleet.js", "/assets/review.js", "/assets/shell.js", "/assets/sidebar.js", "/assets/sign-in.js", "/assets/skills.js", "/assets/status.js", "/assets/theme.js",
          "/assets/fonts/Inter-OFL.txt", "/assets/fonts/InterVariable.woff2", "/manifest.webmanifest", "/assets/brand/apple-touch-icon.png", "/assets/brand/chainfire-icon.svg",
          "/assets/brand/favicon-16.png", "/assets/brand/favicon-32.png", "/assets/brand/favicon-48.png", "/assets/brand/favicon.ico", "/assets/brand/icon-192.png",
          "/assets/brand/icon-512.png", "/assets/brand/icon-maskable-512.png", "/assets/nothing.js", "/assets/brand/nothing.png")
DATA = ("/health", "/api/v1/activity", "/api/v1/activity?limit=1", "/api/v1/status", "/api/v1/overview", "/api/v1/dashboard", "/api/v1/dashboard?offset=1",
        "/api/v1/tasks", "/api/v1/tasks/T1", "/api/v1/tasks/T2", "/api/v1/tasks/nothing", "/api/v1/objectives", "/api/v1/objectives/nothing", "/api/v1/repositories",
        f"/api/v1/repositories/{tar.REPOSITORY}", f"/api/v1/repositories/{tar.SECOND}", "/api/v1/repositories/nothing", "/api/v1/fleet", "/api/v1/environments",
        "/api/v1/environments/nothing", "/api/v1/publications", "/api/v1/publications/nothing", "/api/v1/dependencies", "/api/v1/attempts", "/api/v1/workers", "/api/v1/blockers",
        "/api/v1/jobs", "/api/v1/capabilities", "/api/v1/retry-decisions", "/api/v1/readiness", "/api/v1/metrics", "/api/v1/health-summary", "/api/v1/host", "/api/v1/capacity",
        "/api/v1/timeline", "/api/v1/timeline?limit=1", "/api/v1/timeline?kind=x", "/api/v1/events", "/api/v1/audit-events", "/api/v1/status?bad=1", "/api/v1/tasks?limit=2&limit=3",
        "/api/v1/tasks?limit=abc", "/api/v1/session", "/api/v1/account", "/api/v1/attention", "/api/v1/work-plans", "/api/v1/work-plans/nothing", "/api/v1/fleet-requalify",
        "/api/v1/job-lists", "/api/v1/capabilities/projects", "/api/v1/capabilities/deployment", "/api/v1/capabilities/deployment?x=1", "/api/v1/agent-map",
        "/api/v1/agent-map?filter=all", "/api/v1/ui-layouts?page=agent-map", "/api/v1/ui-layouts", "/api/v1/skills/offers", "/api/v1/skills/registry", "/api/v1/keys/names",
        "/api/v1/folders/check?path=nothing", "/api/v1/folders/check", "/api/v1/projects/add-plan?path=nothing", "/api/v1/projects/add-plan", "/api/v1/decisions", "/api/v1/preferences", "/api/v1/preferences?x=1", "/api/v1/work-projects",
        "/api/v1/work-projects/pj-0123456789abcdef", "/api/v1/work-projects/pj-0123456789abcdef/messages", "/api/v1/work-projects/pj-0123456789abcdef/messages/search?q=x",
        "/api/v1/work-projects/pj-0123456789abcdef/instructions", "/api/v1/work-projects/pj-0123456789abcdef/activity", "/api/v1/work-projects/pj-0123456789abcdef/grants",
        "/api/v1/work-projects/nothing", "/api/v1/work-projects/pj-0123456789abcdef/other", "/api/v1/requests", "/api/v1/requests?cleared=1", "/api/v1/requests?waiting=review", "/api/v1/requests?waiting=review&cleared=1", "/api/v1/requests?waiting=x",
        "/api/v1/requests/rq-0123456789abcdef", "/api/v1/requests/rq-0123456789abcdef/review", "/api/v1/requests/rq-0123456789abcdef/diff?task=T1", "/api/v1/requests/rq-0123456789abcdef/diff",
        "/api/v1/requests/rq-bad", "/api/v1/requests/rq-0123456789abcdeF", "/api/v1/requests/rq-0123456789abcdef/other", "/api/v1/change-sets/set-0123456789abcdef",
        "/api/v1/change-sets/set-bad", "/api/v1/external-jobs/contract", "/api/v1/external-jobs/job-x", "/api/v1/external-jobs/job-x/result",
        "/api/v1/external-jobs/job-x/files?commit=a&path=b",
        "/api/v1/external-jobs/job-0123456789abcdef", "/api/v1/external-jobs/job-0123456789abcdef/result", "/api/v1/external-jobs/job-0123456789abcdef/files",
        "/api/v1/external-jobs/job-0123456789abcdef/files?commit=a&path=b", "/api/v1/external-jobs/job-0123456789abcdef/other", "/api/v1/external-jobs/job-0123456789abcdeF",
        "/api/v1/external-jobs/job-bad/files", "/api/v1/external-jobs/contract?contract_version=1", "/api/v1/external-jobs/contract/x",
        "/api/v1/environments/x", "/api/v1/publications/x", "/api/v1/objectives/x", "/api/v1/work-plans/wp-0123456789abcdef", "/api/v1/work-plans/wp-bad",
        "/api/v1/environments/", "/api/v1/publications/", "/api/v1/objectives/", "/api/v1/work-plans/", "/api/v1/change-sets/", "/api/v1/requests/",
"/api/v1/intents/precondition?type=task.cancel&target=T1", "/api/v1/intents/precondition",
        f"/api/v1/attempts/{ATTEMPT}/activity", f"/api/v1/attempts/{ATTEMPT}/activity?limit=1&after=1", f"/api/v1/attempts/{ATTEMPT}/activity/stream", f"/api/v1/attempts/{UNKNOWN_ATTEMPT}/activity",
        "/api/v1/attempts/!!/activity", "/api/v1/documents/{document}", "/api/v1/documents/doc-0123456789abcdef", "/api/v1/documents/doc-bad", "/api/v1/documents",
        "/api/v1/admin/overview", "/api/v1/admin/preview?type=task.cancel&target=T1&params=%7B%7D", "/api/v1/admin/preview", "/api/v1/admin/emergency/state", "/api/v1/admin/emergency/sign-in",
        "/api/v1/admin/nothing", "/api/v1/admin/", "/api/v1/tasks/x/diff", "/api/v1/tasks/x/capabilities", "/api/v1/tasks/T1/capabilities",
        "/api/v1/environments/repositories", "/api/v1/tasks/T1/publication-plan?ref=refs/heads/example&expected_ref_sha=ABSENT", "/api/v1/tasks/T1/publication-plan",      # M2-PART2 join 24: FC-PX-9 D7c and PX-1g rows
        "/api/v1/adapters", "/api/v1/adapters/a1/enable-plan", "/api/v1/adapters/a1/enable-plan?benchmark_run_id=b1", "/api/v1/adapters/a1/restart-plan", "/api/v1/adapters/a1/restart-plan?benchmark_run_id=b1",      # PX-1f: the adapter reads
        "/api/v1/%61dmin/overview", "/api/v1/tasks/a%2Fdiff", "//api/v1/session", "/api/v1/session/", "/api/v1/sign-in", "/api/v1/sign-out", "/api/v1/step-up",
        "/api/v1/sign-in/oidc/start", "/api/v1/sign-in/oidc/start?check=true", "/api/v1/sign-in/oidc/start?check=no", "/api/v1/sign-in/oidc/test", "/api/v1/skills/adapt", "/api/v1/keys/control",
        "/api/v1/intents", "/api/v1/docs", "/api/v1/docs/sign-in", "/api/v1/docs/nothing-here", "/api/v1/docs-sync/last",
        "/docs/images/example.png", "/docs/images/Bad.PNG")      # RC-DOCS-READER (DOC-19): the image route, a name that shape-checks and one that does not
UNKNOWN = ("/nothing", "/api/v1", "/api/v1/", "/api/v1/nothing", "/api/v1/nothing?x=1", "/api/v1/nothing/deeper", "/api/v2/status", "/robots.txt", "/favicon.ico", "/health/", "/healthz",
           "/api/v1/status/extra", "/api/v1/tasks/", f"/api/v1/{LONG}", "/assets/", "/assets", "/Admin", "/API/v1/status", "/admin/x", "/account/x", "/skills/x", "/environments/x", "/docs/x", "/agent-map/x")
GET_PATHS = (*PAGES, *ASSETS, *DATA, *UNKNOWN)
# HEAD runs over every path on the shapes that matter for the existence rule, and over every path on the others except these identities, to keep the fixture reviewable.
HEAD_SKIP = frozenset({("network", "reader"), ("loopback-emergency", "badhost"), ("loopback-emergency", "forwarded")})
# The stream is a long read: GET is the stream test's, never the matrix's.  HEAD of the stream keeps its JSON answer and is in the matrix.
STREAM = f"/api/v1/attempts/{ATTEMPT}/activity/stream"
# Write-method forms: PUT and OPTIONS are the same refusal everywhere, so a sample of paths; POST is every credential, socket-only and emergency path.
OTHER_PATHS = ("/", "/health", "/api/v1/status", "/api/v1/intents", "/api/v1/nothing", "/admin", "/api/v1/admin/overview", "/api/v1/documents", "/api/v1/sign-in")
POST_PATHS = ("/api/v1/intents", "/api/v1/intents/", "/api/v1/sign-in", "/api/v1/sign-out", "/api/v1/step-up", "/api/v1/sign-in/oidc/test", "/api/v1/skills/adapt", "/api/v1/keys/control",
              "/api/v1/documents", "/api/v1/docs", "/api/v1/uploads", "/api/v1/documents/doc-0123456789abcdef", "/api/v1/admin/emergency/sign-in", "/api/v1/admin/emergency/sign-in/", "/api/v1/sign-in/emergency-link", "/api/v1/admin/preview", "/api/v1/nothing", "/health",
              "/api/v1/status", "/", "/api/v1/sign-in/oidc/start", "/api/v1/admin/overview", f"/api/v1/{LONG}")
# Answers that hold the audit trail, the clock, counts of the requests made so far, or the test machine's own memory and disk readings (host, health
# summary): their length (and a list's count) is the one thing normalised, in the fixture as "varies".
VARYING = frozenset({"/api/v1/host", "/api/v1/health-summary", "/api/v1/audit-events", "/api/v1/events", "/api/v1/timeline", "/api/v1/timeline?limit=1", "/api/v1/dashboard", "/api/v1/metrics", "/api/v1/admin/overview", "/api/v1/attention",
                     "/api/v1/dashboard?after=0", "/api/v1/dashboard?limit=1", "/api/v1/dashboard?offset=0", "/api/v1/events?after=1", "/api/v1/events?limit=1",
                     "/api/v1/tasks/T1", "/api/v1/tasks/T2"})      # (ECO-D-231: only an administrator is answered 200 here, and the detail names a checkout under the test's temporary folder)
SEEDED_TABLES = ("dependencies", "workers", "environment_executions", "worker_capabilities", "retry_decisions")
SEED_OVERRIDES: dict[str, dict[str, Any]] = {"retry_decisions": {"status": "PENDING"}}
# A value seeded unique to a route where the world has one: the answer must hold it, so two valid handlers swapped fail even when their keys match.
MARKERS = {"/api/v1/tasks/T1": "task T1", "/api/v1/tasks/T2": "task T2", "/api/v1/tasks": "objective of T8", f"/api/v1/repositories/{tar.REPOSITORY}": tar.REPOSITORY,
           f"/api/v1/repositories/{tar.SECOND}": tar.SECOND, "/api/v1/repositories": tar.SECOND, f"/api/v1/attempts/{ATTEMPT}/activity": EVENT_PATH,
           f"/api/v1/attempts/{ATTEMPT}/activity?limit=1&after=1": EVENT_PATH, "/api/v1/documents/{document}": "matrix-document-marker", "/api/v1/objectives": "task T1", "/api/v1/workers": "matrix-workers-", "/api/v1/environments": "matrix-environment_executions-",
           "/api/v1/capabilities": "matrix-worker_capabilities-", "/api/v1/retry-decisions": "matrix-retry_decisions-", "/api/v1/dependencies": "matrix-dependencies-"}

# R2: query options, route by route.  (path, options fixed on every request, allowed options with a benign value, options that the default set accepts and this route refuses, the option duplicated).
# Taken from the ``allowed = ...`` chain of ``_do_get`` and the query guard of ``_act_read``; one row for each distinct route condition, and one default-set route.
Row = tuple[str, str, tuple[tuple[str, str], ...], tuple[str, ...], str]
OPTION_ROUTES: tuple[Row, ...] = (
    ("/api/v1/tasks", "", (("limit", "1"), ("offset", "1"), ("after", "1")), (), "limit"),                       # the default set
    ("/api/v1/dashboard", "", (("limit", "1"), ("offset", "0"), ("after", "0")), (), "limit"),
    ("/api/v1/events", "", (("limit", "1"), ("after", "1")), (), "after"),
    ("/api/v1/activity", "", (), ("limit",), "limit"),
    ("/api/v1/requests", "", (("cleared", "1"), ("waiting", "review")), ("limit",), "cleared"),
    ("/api/v1/requests/rq-0123456789abcdef/diff", "", (("task", "T1"), ("limit", "1"), ("offset", "1")), ("after",), "task"),
    ("/api/v1/requests/rq-0123456789abcdef", "", (), ("limit",), "limit"),
    ("/api/v1/requests/rq-0123456789abcdef/review", "", (), ("limit",), "limit"),
    ("/api/v1/intents/precondition", "type=task.cancel&target=T1", (("task_id", "T1"), ("attempt_id", ATTEMPT), ("write_id", "w1"), ("position", "1")), ("limit",), "type"),
    ("/api/v1/agent-map", "", (("filter", "all"), ("since", "1"), ("project", "x"), ("schema", "1")), ("limit",), "filter"),
    ("/api/v1/folders/check", "", (("path", "nothing"),), ("limit",), "path"),
    ("/api/v1/projects/add-plan", "", (("path", "nothing"), ("credential_profile", "none"), ("project_id", "example/x")), ("limit",), "path"),
    ("/api/v1/capabilities/deployment", "", (), ("limit",), "limit"),
    ("/api/v1/ui-layouts", "", (("page", "agent-map"), ("project", "x")), ("limit",), "page"),
    ("/api/v1/work-projects", "", tuple((name, "1") for name in ("limit", "offset", "after", "before", "around", "q", "detail", "state")), (), "limit"),
    ("/api/v1/work-projects/pj-0123456789abcdef/messages", "", tuple((name, "1") for name in ("limit", "offset", "after", "before", "around", "q", "detail", "state")), (), "limit"),
    ("/api/v1/decisions", "", (("state", "open"), ("work_project_id", "pj-0123456789abcdef"), ("limit", "1"), ("offset", "1")), ("after",), "state"),
    ("/api/v1/preferences", "", (), ("limit",), "limit"),
    ("/api/v1/external-jobs/contract", "", (("contract_version", "1"),), ("limit",), "contract_version"),
    ("/api/v1/external-jobs/job-0123456789abcdef", "", (("contract_version", "1"),), ("limit",), "contract_version"),
    ("/api/v1/external-jobs/job-0123456789abcdef/result", "", (("contract_version", "1"),), ("limit",), "contract_version"),
    ("/api/v1/external-jobs/job-0123456789abcdef/files", "", (("contract_version", "1"), ("commit", "a"), ("path", "b")), ("limit",), "commit"),
    ("/api/v1/admin/preview", "", (("type", "task.cancel"), ("target", "T1"), ("params", "%7B%7D")), ("limit",), "type"),
    ("/api/v1/timeline", "", (("limit", "1"), ("kind", "x"), ("log", "x")), ("offset",), "kind"),
    ("/api/v1/sign-in/oidc/start", "", (("check", "true"),), ("limit",), "check"),
    ("/sign-in", "", tuple((name, "x") for name in sorted(service_module.SIGN_IN_PAGE_PARAMETERS)), ("limit",), "code"),
    # the guard of ``_act_read`` refuses any option on a route it serves without one
    *((f"/api/v1/{route}", "", (), ("limit",), "limit") for route in ("session", "account", "attention", "work-plans", "work-plans/wp-0123456789abcdef", "fleet-requalify", "job-lists",
                                                                          "capabilities/projects", "skills/offers", "skills/registry", "keys/names", "change-sets/set-0123456789abcdef",
                                                                          "tasks/T1/capabilities", "tasks/T1/diff", "admin/overview", "admin/emergency/state")),
)


def option_paths() -> list[str]:
    found: list[str] = []
    for base, fixed, allowed, refused, duplicated in OPTION_ROUTES:
        def with_(extra: str, base: str = base, fixed: str = fixed) -> str:
            return base + "?" + "&".join(part for part in (fixed, extra) if part)
        found.extend(with_(f"{name}={value}") for name, value in allowed)
        found.extend(with_(f"{name}=1") for name in refused)
        found.append(with_("nothing=1"))
        value = dict(allowed).get(duplicated, "1")
        found.append(with_(f"{duplicated}={value}&{duplicated}=2"))
    return found


OPTION_PATHS = tuple(dict.fromkeys(option_paths()))
# the unknown option on a path that is not served, and on a path not served on the shape (Decision 5 will change exactly these answers)
UNSERVED_OPTION_PATHS = ("/nothing?nothing=1", "/api/v1/nothing?nothing=1", "/api/v1/nothing/deeper?nothing=1", "/agent-map?nothing=1", "/assets/agent-map.js?nothing=1", "/work?nothing=1", "/health?nothing=1")
OPTION_IDENTITIES = (("loopback", "none"), ("loopback-emergency", "none"), ("socket", "peer"), ("network", "admin"))


def plan() -> list[tuple[str, str, str, str]]:
    """Every request as (shape, identity, method, path template), in a fixed order."""
    found: list[tuple[str, str, str, str]] = []
    for identity, shapes in IDENTITIES.items():
        for shape in shapes:
            for path in GET_PATHS:
                if path == STREAM:
                    continue
                if identity in {"session", "badhost", "forwarded"} and "/admin" not in path:
                    continue
                found.append((shape, identity, "GET", path))
            if (shape, identity) not in HEAD_SKIP:
                found.extend((shape, identity, "HEAD", path) for path in GET_PATHS if not (identity in {"session", "badhost", "forwarded"} and "/admin" not in path))
            for path in OTHER_PATHS:
                found.extend((shape, identity, method, path) for method in ("PUT", "OPTIONS"))
            found.extend((shape, identity, "POST", path) for path in POST_PATHS)
    found.extend((shape, identity, "GET", path) for shape, identity in OPTION_IDENTITIES for path in (*OPTION_PATHS, *UNSERVED_OPTION_PATHS))
    found.append(("network", "none", "GET", "/api/v1/tasks?nothing=1"))      # (the 401 comes before the option refusal)
    return sorted(set(found), key=lambda item: (item[0], item[1], item[3], item[2]))


def key_of(item: tuple[str, str, str, str]) -> str:
    return "|".join(item)


def known_bodies() -> dict[str, list[str]]:
    """sha256 of every page and asset body the service holds -> its names there."""
    found: dict[str, list[str]] = {}

    def note(name: str, value: Any) -> None:
        if isinstance(value, str):
            value = value.encode("utf-8")
        if isinstance(value, bytes) and len(value) > 64:
            found.setdefault(hashlib.sha256(value).hexdigest(), []).append(name)
            found.setdefault(f"length:{len(value)}", []).append(name)      # (a HEAD answer has only its declared length to name its body by)

    for name, value in vars(service_module).items():
        if name.startswith("__") or name.isidentifier() is False or name == "_ROUTE_BODIES":      # (the table's index of bodies holds the constants named here, under their names again)
            continue
        if isinstance(value, (str, bytes)):
            note(name, value)
        elif isinstance(value, dict) and name != "__builtins__":
            for sub, item in value.items():
                if isinstance(item, tuple) and item and isinstance(item[0], (bytes, str)):
                    note(f"{name}[{sub}]", item[0])
                else:
                    note(f"{name}[{sub}]", item)
    for name in service_module._STATEMENT_PAGE_NAMES:      # noqa: SLF001 - (P1-02: the world's pretend listener has an address, which the statement pages then name; the page is still the one body by name)
        note(name, service_module.statement_page_body(getattr(service_module, name).encode("utf-8"), "https://forge.example.test"))      # (every statement links the address)
    return {sha: sorted(names) for sha, names in found.items()}


def describe(status: int, headers: dict[str, str], body: bytes, path: str, bodies: dict[str, list[str]], document: str = "") -> dict[str, Any]:
    kind = headers.get("content-type", "")
    shown: dict[str, Any] = {"status": status, "type": kind, "headers": {name: headers[name.lower()] for name in HEADERS if name.lower() in headers},
                             "length": [int(headers["content-length"]) if "content-length" in headers else None, len(body)]}
    if path in VARYING:      # (these answers hold the audit trail, the clock or the counts of the requests made so far: declared and actual length are still checked to agree on GET)
        if status == 200 and "json" in kind:
            shown["declared_matches_actual"] = shown["length"][0] == shown["length"][1] or shown["length"][1] == 0      # (a HEAD answer sends no body)
            shown["length"] = ["varies", "varies"]
    if shown["headers"].get("Content-Security-Policy") == service_module.CONTENT_SECURITY_POLICY:
        shown["headers"]["Content-Security-Policy"] = "<the service's CONTENT_SECURITY_POLICY>"      # (written once, not on every line)
    if "json" in kind and body:
        value = json.loads(body)
        meaning: dict[str, Any] = {"top": sorted(value) if isinstance(value, dict) else type(value).__name__}
        if isinstance(value, dict):
            data = value.get("data")
            if isinstance(data, dict):
                meaning["data"] = sorted(data)
            elif isinstance(data, list):
                meaning["data"] = ["varies" if path in VARYING else len(data), sorted({key for item in data if isinstance(item, dict) for key in item})]
            if "error" in value:
                meaning["error"] = value["error"]
                meaning["message"] = hashlib.sha256(str(value.get("message", "")).replace(document or "\0", "{document}").encode()).hexdigest()[:12]
        marker = MARKERS.get(path)
        if marker is not None and status == 200:
            meaning["marker"] = [marker, marker.encode() in body]
        shown["json"] = meaning
    elif body:
        sha = hashlib.sha256(body).hexdigest()
        names = bodies.get(sha, [])
        shown["body"] = {"named": names} if names else {"sha256": sha}      # (a page or asset is pinned by its name, so a later edit to one does not change the fixture; a body with no name is pinned by hash)
        if names:
            shown["declared_matches_actual"] = shown["length"][0] == shown["length"][1]
            shown["length"] = ["named", "named"]      # (likewise its length)
        marker = MARKERS.get(path)
        if marker is not None and status == 200:
            shown["body"]["marker"] = [marker, marker.encode() in body]
    elif "json" not in kind and bodies.get(f"length:{shown['length'][0]}"):
        shown["body"] = {"named_by_length": bodies[f"length:{shown['length'][0]}"]}
        shown["length"] = ["named", 0]
    return shown


class MatrixWorld(tar.ActivityWorld):
    """The seeded world and the four listeners.  Alex is an administrator, ``matrix-reader`` a read-only device of an operator, ``hub-poller`` a hub token."""

    def setUp(self) -> None:
        super().setUp()
        self.reader_token, _ = self.token_principal("matrix-reader", "human", "read")
        self.accounts.attach("matrix-reader", "team-reviewer", actor="test")
        with self.db.transaction() as connection:
            connection.execute(
                """INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""", (ATTEMPT, "T1", 1, "dispatch-" + ATTEMPT, "a" * 40, "/nowhere", "{}", "v", "p1", "1.0", "RUNNING"))
        from forgecommand.activity import ActivitySink
        sink = ActivitySink(self.db, ATTEMPT)
        for name in (EVENT_PATH, "src/second.py", "src/third.py"):
            sink.file_changed(name)
        for table in SEEDED_TABLES:      # (each projection that would otherwise answer an empty list gets a row holding a value unique to it, so two handlers cannot be swapped unseen)
            self.seed(table)
        headers = {**self.bearer(self.people["alex-phone"]), "X-ForgeCommand-Document-Name": "plan.md", "Content-Type": "text/markdown"}
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        connection.request("POST", "/api/v1/documents", body=DOCUMENT_BODY, headers=headers)
        response = connection.getresponse()
        uploaded = json.loads(response.read())
        connection.close()
        self.assertEqual(200, response.status, uploaded)
        self.document = uploaded["document_id"]
        settings = self.service.admin.settings      # PX-8a2: the Admin page reads one connection's tools, so the page-read example names a connection that exists
        record = settings.current()
        settings.change({"mcp.connections": [*record.mcp_connections, {"id": "tools-one", "name": "Tools one", "owner": "someone", "scope": "deployment", "kind": "external-http", "url": "https://tools.example.test/mcp",
                                                                       "auth_key": None, "command": None, "health": None, "status": "registered", "declared_tools": ["read_file"], "read_only_tools": []}]},
                        based_on=record.version, actor="test", reason="fixture", may_remove_lock=False)
        self.emergency_session = self.service.emergency_sign_in(self.service.emergency.initialize(actor="matrix")["passphrase"], address="127.0.0.1")["session"]
        self.ports = {"network": self.port}
        for shape, emergency in (("loopback", False), ("loopback-emergency", True)):
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                free = probe.getsockname()[1]
            kwargs: dict[str, Any] = {"intents": self.service, "emergency_admin": True} if emergency else {}
            server = ThreadingHTTPServer(("127.0.0.1", free), make_handler(str(self.db.path), host="127.0.0.1", port=free, **kwargs))
            self.addCleanup(BackgroundServer(server, f"matrix-{shape}").start().stop)
            self.ports[shape] = free
        self.socket = self.control_socket()
        self.bodies = known_bodies()
        self.tokens_by_identity = {"admin": self.people["alex-phone"], "reader": self.reader_token, "hub": self.hub_token}

    def seed(self, table: str) -> None:
        """One row in ``table``: every column that must be given gets a value naming the table (text), or 1 (a number); foreign keys are not enforced for this insert."""
        values: dict[str, Any] = {}
        with closing(sqlite3.connect(self.db.path)) as connection:      # (a plain connection: SQLite does not enforce foreign keys on it)
            for _cid, name, kind, not_null, default, primary in connection.execute(f"PRAGMA table_info({table})").fetchall():
                if default is not None or (not not_null and not primary):
                    continue
                values[name] = 1 if kind.upper().startswith(("INT", "REAL", "NUM")) else ("1.0" if name == "schema_version" else "{}" if name.endswith("_json") else "0123456789abcdef" * 4 if "sha256" in name or "digest" in name else f"matrix-{table}-{name}")
            values.update(SEED_OVERRIDES.get(table, {}))
            connection.execute(f"INSERT INTO {table}({','.join(values)}) VALUES({','.join('?' * len(values))})", tuple(values.values()))
            connection.commit()

    def connection(self, shape: str) -> http.client.HTTPConnection:
        if shape == "socket":
            return UnixConnection(self.socket)
        return http.client.HTTPConnection("127.0.0.1", self.ports[shape], timeout=15)

    def send(self, shape: str, identity: str, method: str, template: str) -> dict[str, Any]:
        path = template.replace("{document}", self.document).replace(LONG, "a" * 5000)
        headers: dict[str, str] = {}
        if identity in self.tokens_by_identity:
            headers.update(self.bearer(self.tokens_by_identity[identity]))
        if identity == "session":
            headers[EMERGENCY_SESSION_HEADER] = self.emergency_session
        if identity == "badhost":
            headers["Host"] = "example.test"
        if identity == "forwarded":
            headers["X-Forwarded-For"] = "203.0.113.9"
        if method == "GET" and shape.startswith("loopback") and (path == "/review" or path.startswith("/review/")):
            headers["Accept"] = "text/html"      # UX-11: the Review address on a listener with no sign-in is a page for a browser and JSON for anything else; only these requests ask as a browser does
        body = None
        if method == "POST":
            body = b"{}"
            headers["Content-Type"] = "application/json"
            if path.startswith("/api/v1/documents"):
                headers.update({"Content-Type": "text/markdown", "X-ForgeCommand-Document-Name": "x.md"})
        for attempt in range(3):      # (a refusal that is sent before the body is read may close the connection under the client; the answer does not depend on how often it is asked)
            connection = self.connection(shape)
            try:
                connection.request(method, path, body=body, headers=headers)
                response = connection.getresponse()
                raw = response.read()
                received = {name.lower(): value for name, value in response.getheaders()}
                named, pinned = f"127.0.0.1:{self.ports.get(shape, 0)}/admin".encode(), b"127.0.0.1:8765/admin"      # (a refusal names the listener's real port, which is ephemeral here; the fixture pins the default one)
                if named in raw:
                    raw = raw.replace(named, pinned)
                    if "content-length" in received:
                        received["content-length"] = str(len(raw))
                return describe(response.status, received, raw, template, self.bodies, self.document)
            except (BrokenPipeError, ConnectionResetError):
                if attempt == 2:
                    raise
            finally:
                connection.close()
        raise AssertionError("unreachable")

    def run_all(self, order: list[tuple[str, str, str, str]]) -> dict[str, Any]:
        return {key_of(item): self.send(*item) for item in order}


def write_fixture(answers: dict[str, Any]) -> None:
    FIXTURE.parent.mkdir(exist_ok=True)
    lines = [f"{json.dumps(key)}: {json.dumps(answers[key], sort_keys=True, separators=(',', ':'))}" for key in sorted(answers)]
    FIXTURE.write_text("{\n" + ",\n".join(lines) + "\n}\n", encoding="utf-8")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class PlanTests(unittest.TestCase):
    def test_every_request_has_an_entry_and_every_entry_has_a_request(self) -> None:
        self.assertTrue(FIXTURE.exists(), f"no fixture at {FIXTURE}; generate it on purpose with {REGENERATE}=1 (see this file's docstring)")
        recorded = set(json.loads(FIXTURE.read_text(encoding="utf-8")))
        planned = {key_of(item) for item in plan()}
        self.assertEqual([], sorted(planned - recorded)[:10], "requests with no entry in the fixture")
        self.assertEqual([], sorted(recorded - planned)[:10], "entries in the fixture that no request makes")

    def test_the_plan_has_no_duplicates_and_covers_every_shape_and_identity(self) -> None:
        items = plan()
        self.assertEqual(len(items), len({key_of(item) for item in items}))
        self.assertEqual(set(SHAPES), {item[0] for item in items})
        self.assertEqual(set(IDENTITIES), {item[1] for item in items})
        self.assertEqual({"GET", "HEAD", "POST", "PUT", "OPTIONS"}, {item[2] for item in items})

    def test_no_answer_names_another_listeners_data_boundary_405_included(self) -> None:
        # FC-37.5c1: a 405 used to say "loopback" on the socket and the network too.  FC-37.5c4: every answer, refusals included, must carry the header.
        expected = {"loopback": "loopback", "loopback-emergency": "loopback", "socket": "local-socket", "network": "private-network"}
        recorded = json.loads(FIXTURE.read_text(encoding="utf-8"))
        wrong = [key for key, answer in recorded.items() if answer["headers"].get("X-ForgeCommand-Data-Boundary") != expected[key.split("|", 1)[0]]]
        self.assertEqual([], wrong[:10])
        self.assertTrue(any(key.startswith(("socket|", "network|")) and answer["status"] == 405 for key, answer in recorded.items()))

    def test_every_answer_carries_the_same_security_headers_refusals_included(self) -> None:
        # FC-37.5c5: a refusal (400, 401, 403, 404, 422, 429 ...) used to omit X-Frame-Options and Permissions-Policy, which a page or a 405 sent.
        expected = {"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                    "Permissions-Policy": "geolocation=(), microphone=(), camera=()", "Content-Security-Policy": "<the service's CONTENT_SECURITY_POLICY>"}
        recorded = json.loads(FIXTURE.read_text(encoding="utf-8"))
        sandboxed = {**expected, "Content-Security-Policy": "sandbox"}      # (a document download is an attachment under the stricter policy)

        def carries(answer: dict) -> bool:
            sent = {name: answer["headers"].get(name) for name in expected}
            return sent == expected or ("Content-Disposition" in answer["headers"] and sent == sandboxed)
        wrong = [key for key, answer in recorded.items() if not carries(answer)]
        self.assertEqual([], wrong[:10])
        self.assertTrue({200, 400, 401, 403, 404, 405} <= {answer["status"] for answer in recorded.values()})


class MatrixTests(MatrixWorld):
    def differences(self, got: dict[str, Any]) -> list[str]:
        expected = json.loads(FIXTURE.read_text(encoding="utf-8"))
        problems = [f"{key}: " + "; ".join(f"{field} expected {str(expected[key].get(field))[:160]} got {str(got[key].get(field))[:160]}" for field in sorted({*expected[key], *got[key]})
                                          if expected[key].get(field) != got[key].get(field)) for key in sorted(got) if key in expected and expected[key] != got[key]]
        problems += [f"{key}: no entry" for key in sorted(set(got) - set(expected))] + [f"{key}: no request" for key in sorted(set(expected) - set(got))]
        return problems

    def test_the_answers_are_the_fixture(self) -> None:
        answers = self.run_all(plan())
        if os.environ.get(REGENERATE) == "1":
            write_fixture(answers)
            return
        self.assertTrue(FIXTURE.exists(), f"no fixture at {FIXTURE}; generate it on purpose with {REGENERATE}=1 (see this file's docstring)")
        problems = self.differences(answers)
        self.assertFalse(problems, f"{len(problems)} answers differ from the fixture:\n" + "\n".join(problems[:40]))

    def test_the_answers_do_not_depend_on_the_order_of_the_requests(self) -> None:
        order = plan()
        random.Random(37).shuffle(order)
        problems = self.differences(self.run_all(order))
        self.assertFalse(problems, f"{len(problems)} answers differ from the fixture when asked in another order:\n" + "\n".join(problems[:60]))

    def test_a_head_answer_has_no_body_bytes_and_says_what_it_would_have_sent(self) -> None:
        """On the wire: the status line and headers of a HEAD, then nothing; what the connection does next is today's (HTTP/1.0: it is closed, so it is not reused)."""
        for shape, path, extra in (("network", "/api/v1/status", f"Authorization: Bearer {self.people['alex-phone']}\r\n"), ("loopback", "/status", "")):
            with self.subTest(shape), socket.create_connection(("127.0.0.1", self.ports[shape]), timeout=10) as raw:
                host = f"127.0.0.1:{self.ports[shape]}"
                raw.sendall(f"HEAD {path} HTTP/1.1\r\nHost: {host}\r\n{extra}\r\n".encode())
                received = b""
                while b"\r\n\r\n" not in received:
                    chunk = raw.recv(65536)
                    self.assertTrue(chunk, "closed before the headers ended")
                    received += chunk
                head, _, rest = received.partition(b"\r\n\r\n")
                self.assertEqual(b"", rest, "a HEAD answer carries no body bytes")
                lines = head.decode().split("\r\n")
                self.assertEqual("HTTP/1.0 200 OK", lines[0])
                declared = {name.lower(): value for name, _, value in (line.partition(": ") for line in lines[1:])}["content-length"]
                self.assertGreater(int(declared), 0)
                # Whatever the connection does next, no body arrives: it is closed (HTTP/1.0) or answers a second request on its own.
                raw.settimeout(5)
                with_second = False
                try:
                    raw.sendall(f"HEAD {path} HTTP/1.1\r\nHost: {host}\r\n{extra}\r\n".encode())
                    more = raw.recv(65536)
                    with_second = bool(more)
                except OSError:
                    more = b""
                self.assertEqual(False, with_second, "today a HEAD answer ends its connection (HTTP/1.0), so a second request on it is not answered")

    def test_a_stream_sends_its_headers_and_first_event_and_closes(self) -> None:
        with patch("forgecommand.service.ACTIVITY_STREAM_SECONDS", 30.0), patch("forgecommand.service.ACTIVITY_POLL_SECONDS", 0.05):
            connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
            connection.request("GET", STREAM, headers=self.bearer(self.people["alex-phone"]))
            response = connection.getresponse()
            try:
                headers = {name.lower(): value for name, value in response.getheaders()}
                self.assertEqual(200, response.status)
                self.assertEqual({"content-type": "text/event-stream; charset=utf-8", "cache-control": "no-store", "x-accel-buffering": "no", "x-content-type-options": "nosniff",
                                  "x-forgecommand-data-boundary": "private-network", "connection": "close", "x-frame-options": "DENY",
                                  "referrer-policy": "no-referrer", "permissions-policy": "geolocation=(), microphone=(), camera=()"},
                                 {name: headers.get(name) for name in ("content-type", "cache-control", "x-accel-buffering", "x-content-type-options", "x-forgecommand-data-boundary", "connection",
                                                                       "x-frame-options", "referrer-policy", "permissions-policy")})
                self.assertIn("content-security-policy", headers)
                self.assertNotIn("content-length", headers)
                lines: list[str] = []
                while True:
                    line = response.fp.readline().decode("utf-8").rstrip("\n")
                    if line == "" and any(item.startswith("event:") for item in lines):
                        break
                    if line != "":
                        lines.append(line)
                self.assertEqual("retry: 3000", lines[0])
                self.assertEqual(["id: 1", "event: file_changed"], lines[1:3])
                self.assertEqual(EVENT_PATH, json.loads(lines[3].removeprefix("data: "))["body"]["path"])
            finally:
                response.close()
                connection.close()
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as probe:   # (the stream's slot is given back once the viewer is gone)
            probe.close()

    def test_head_on_the_stream_keeps_its_json_answer(self) -> None:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("HEAD", STREAM, headers=self.bearer(self.people["alex-phone"]))
        response = connection.getresponse()
        self.assertEqual((200, "application/json; charset=utf-8", b""), (response.status, response.getheader("Content-Type"), response.read()))
        self.assertGreater(int(response.getheader("Content-Length") or 0), 0)
        connection.close()


if __name__ == "__main__":
    unittest.main()
