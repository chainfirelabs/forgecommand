"""FC-37.5a2: the route table agrees with what the route matrix measured, row by row and both ways, and its security pins hold.

``src/forgecommand/routes.py`` holds today's routing as rows; since FC-37.5a3 ``service.py`` dispatches by it.  This test reads the committed fixture of FC-37.5a1
(``tests/fixtures/route_matrix.json``, one answer per ``shape|identity|METHOD|target``) and checks the table against it:

* no row for a request  -> it is answered as unserved at the strongest identity on that shape (404, 405, or a path over 4,096 bytes; FC-37.5 Decision 5 made an unknown option on a path no row serves a 404 too);
* a row on a shape      -> some fixture entry reaches it and is answered by it (not as unserved); a row whose entries are all a handler's own refusal is in ``OWN_REFUSAL`` with a reason;
* a page or asset row   -> its handler is a name the fixture says the body is;
* a query on a 2xx answer -> the row accepts those options.

The security pins (S1, S2, S3, S6) are written out by hand, so a row added to any of those lists fails until the pin is changed on purpose.
"""
from __future__ import annotations

import dataclasses
import json
import os
import re
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from forgecommand import external_jobs, intents, routes, service, visibility
from forgecommand.errors import ConductorError
from forgecommand.routes import ROUTES, lookup

FIXTURE = json.loads((Path(__file__).resolve().parent / "fixtures" / "route_matrix.json").read_text(encoding="utf-8"))
SHAPES = routes.SHAPES
# The identity whose answer says most about a path on each shape (the first one the fixture holds for that request).
STRONGEST = {"loopback": ("none",), "loopback-emergency": ("session", "none"), "socket": ("peer",), "network": ("admin",)}
LONG_TARGET = "a" * 4100
# The two assets the fixture reads as JSON (so it holds no body name for them).
JSON_ASSETS = frozenset({"/manifest.webmanifest"})

# S1: every GET row with no credential on the signed-in shapes (socket, network).  A new row here fails until this list is changed by hand.
S1_PATTERNS = sorted([
    "/", "/dashboard", "/work", "^/work/[^/]{1,64}$", "^/work/pj-[0-9a-f]{16}/m-[0-9a-f]{16}$", "^/review/rq-[0-9a-f]{16}$", "/review", "/sign-in", "/status", "/status/waiting", "/status/repair",
    "/status/canceled", "/admin", "/account", "/skills", "/docs", "/agent-map", "/environments",
    "/assets/skills.js", "/assets/dashboard.css", "/assets/dashboard.js", "/assets/status.js", "/assets/fleet.js", "/assets/shell.js", "/assets/sidebar.js", "/assets/docs.js", "/assets/environments.js",
    "/assets/admin.js", "/assets/sign-in.js", "/assets/account.js", "/assets/agent-map.js", "/assets/agent-map.css", "/assets/review.js", "/assets/theme.js", "/manifest.webmanifest",
    "/assets/fonts/InterVariable.woff2", "/assets/fonts/Inter-OFL.txt", "/assets/brand/chainfire-icon.svg", "/assets/brand/favicon.ico", "/assets/brand/favicon-16.png",
    "/assets/brand/favicon-32.png", "/assets/brand/favicon-48.png", "/assets/brand/apple-touch-icon.png", "/assets/brand/icon-192.png", "/assets/brand/icon-512.png",
    "/assets/brand/icon-maskable-512.png"])
# `network` also has the identity provider's start, which needs no sign-in (it starts one).  A network listener built with no intent service does not serve it (service.py:
# `intents is not None`); the table says what the full listener serves, as the matrix's `network` shape is built.
S1_NETWORK_EXTRA = ["/api/v1/sign-in/oidc/start"]

# The part of S1 that the two listeners with no sign-in do not serve (service.py: `authenticated and ...`).
SIGNED_IN_ONLY = frozenset({"/agent-map", "/assets/agent-map.js", "/assets/agent-map.css", "/assets/review.js"})

# S2: every GET data row on a listener with no sign-in.  These answer anything on the machine with no credential, so this list is the boundary.
S2_LOOPBACK = sorted([
    "/health", "/api/v1/activity", "/api/v1/adapters", "^/api/v1/adapters/[A-Za-z0-9._:-]{1,128}/enable-plan$", "^/api/v1/adapters/[A-Za-z0-9._:-]{1,128}/restart-plan$","/api/v1/attempts", "/api/v1/audit-events", "/api/v1/blockers", "/api/v1/capabilities", "/api/v1/capacity", "/api/v1/dashboard", "/api/v1/dependencies",
    "/api/v1/environments", "/api/v1/environments/repositories", "^/api/v1/environments/.+$", "/api/v1/events", "/api/v1/fleet", "/api/v1/health-summary", "/api/v1/host", "/api/v1/jobs", "/api/v1/metrics", "/api/v1/objectives",
    "^/api/v1/objectives/.+$", "/api/v1/overview", "/api/v1/publications", "^/api/v1/publications/.+$", "/api/v1/readiness", "/api/v1/repositories", "^/api/v1/repositories/.+$",
    "/api/v1/retry-decisions", "/api/v1/status", "/api/v1/tasks", "^/api/v1/tasks/.+$", "^/api/v1/tasks/.+/capabilities$", "/api/v1/timeline", "/api/v1/workers"])
# (the capabilities row is the 404 that the read chain gives a task's capabilities on these listeners; it is a row so that the task projection does not answer it)
# (FC-PX-9 D7c: /api/v1/environments/repositories is signed-in only; on these listeners its row answers not_found with no data, so the environment projection does not answer it)
S2_EMERGENCY_EXTRA = ["/api/v1/admin/emergency/state", "/api/v1/admin/overview", "/api/v1/admin/preview", "^/api/v1/admin/.+$"]
# S3: the only writes on a listener with no sign-in.
S3_POSTS = [("loopback-emergency", "/api/v1/sign-in/emergency-link"), ("loopback-emergency", "/api/v1/admin/emergency/sign-in"), ("loopback-emergency", "/api/v1/intents"),
           ("loopback-emergency", "/api/v1/admin/preview"), ("loopback-emergency", "/api/v1/step-up")]      # R-b1b-R2 S2: the emergency step-up answers with the workstation command and never issues a proof   # POSTM2-P12-08d: the read-only twin of the emergency GET preview, with the emergency session; FC-EMERGENCY-EXEC (D-202): the one-time link is spent here too; nothing issues one

# A row whose entries are all the handler's own refusal (a 404 or 400 for an id the seeded world does not hold, or a refusal of a missing option) proves the path reaches the
# handler only by that refusal.  Keyed "METHOD pattern|shape".  A row proven by another answer must not be here (the stale check below).
_NO_RECORD = "the seeded world holds no such record, so the handler answers its own 404 or 400"
_NEEDS_PARAMS = "the matrix sends no complete option set, so the handler answers its own 400"
_BAD_ID = "(on the signed-in shapes) an id the world holds none of: the projection answers its own 404, and an id with a slash its own 400"
_SIGNED_IN_ONLY = "FC-PX-9 D7c: an administrator's read; on a listener with no sign-in its row answers not_found with no data"
_ADAPTER_SIGNED_IN = "PX-1f: an administrator's adapter read; on a listener with no sign-in its row answers not_found with no data (the workstation uses its command line)"
_STILL_404 = "a task has no capabilities route on a listener with no sign-in: the read chain answers 404 for it, and a 400 for its options"
OWN_REFUSAL: dict[str, str] = {
    "GET /api/v1/admin/preview|socket": _NEEDS_PARAMS,
    "GET /api/v1/admin/preview|network": _NEEDS_PARAMS,
    "GET /api/v1/folders/check|socket": _NEEDS_PARAMS,
    "GET /api/v1/folders/check|network": _NEEDS_PARAMS,
    "GET ^/api/v1/admin/.+$|loopback-emergency": "an unknown admin path with a valid session: the guard and the session pass, then its own 404 (FC-37.5 S7)",
    # M6-AUTH (AUTH-01): once accounts exist the no-sign-in loopback reads as visibility.NOBODY, who may read no project, so the handler answers
    # its own "unknown resource" 404 for every repository, the fixture's real ones included (nothing says which exist).
    "GET ^/api/v1/repositories/.+$|loopback": "the no-sign-in reader may read no project (M6-AUTH NOBODY), so the handler's own 404 for every repository",
    "GET ^/api/v1/repositories/.+$|loopback-emergency": "the no-sign-in reader may read no project (M6-AUTH NOBODY), so the handler's own 404 for every repository",
    "GET ^/api/v1/documents/doc-[0-9a-f]{16}$|socket": "the seeded document is not one the socket peer is shown, so the handler answers its own 404",
    "GET ^/docs/images/.+$|socket": "the shipped copy holds no image the fixture names, so the handler answers its own 404 (RC-DOCS-READER)",
    "GET ^/docs/images/.+$|network": "the shipped copy holds no image the fixture names, so the handler answers its own 404 (RC-DOCS-READER)",
    "GET /api/v1/environments/repositories|loopback": _SIGNED_IN_ONLY,
    "GET /api/v1/environments/repositories|loopback-emergency": _SIGNED_IN_ONLY,
    "GET /api/v1/adapters|loopback": _ADAPTER_SIGNED_IN,
    "GET /api/v1/adapters|loopback-emergency": _ADAPTER_SIGNED_IN,
    "GET ^/api/v1/adapters/[A-Za-z0-9._:-]{1,128}/enable-plan$|loopback": _ADAPTER_SIGNED_IN,
    "GET ^/api/v1/adapters/[A-Za-z0-9._:-]{1,128}/enable-plan$|loopback-emergency": _ADAPTER_SIGNED_IN,
    "GET ^/api/v1/adapters/[A-Za-z0-9._:-]{1,128}/enable-plan$|socket": _NO_RECORD,
    "GET ^/api/v1/adapters/[A-Za-z0-9._:-]{1,128}/restart-plan$|loopback": _ADAPTER_SIGNED_IN,
    "GET ^/api/v1/adapters/[A-Za-z0-9._:-]{1,128}/restart-plan$|loopback-emergency": _ADAPTER_SIGNED_IN,
    "GET ^/api/v1/adapters/[A-Za-z0-9._:-]{1,128}/restart-plan$|socket": _NO_RECORD,
    "GET ^/api/v1/environments/.+$|socket": _BAD_ID,
    "GET ^/api/v1/environments/.+$|network": _BAD_ID,
    "GET ^/api/v1/objectives/.+$|socket": _BAD_ID,
    "GET ^/api/v1/objectives/.+$|network": _BAD_ID,
    "GET ^/api/v1/publications/.+$|socket": _BAD_ID,
    "GET ^/api/v1/publications/.+$|network": _BAD_ID,
    "GET ^/api/v1/external-jobs/job-[0-9a-f]{16}(?:/result)?$|socket": _NO_RECORD,
    "GET ^/api/v1/external-jobs/job-[0-9a-f]{16}(?:/result)?$|network": _NO_RECORD,
    "GET ^/api/v1/external-jobs/job-[0-9a-f]{16}/files$|socket": _NO_RECORD,
    "GET ^/api/v1/external-jobs/job-[0-9a-f]{16}/files$|network": _NO_RECORD,
    "GET ^/api/v1/requests/rq-[0-9a-f]{16}(?:/review)?$|socket": _NO_RECORD,
    "GET ^/api/v1/requests/rq-[0-9a-f]{16}(?:/review)?$|network": _NO_RECORD,
    "GET ^/api/v1/requests/rq-[0-9a-f]{16}/diff$|socket": _NO_RECORD,
    "GET ^/api/v1/requests/rq-[0-9a-f]{16}/diff$|network": _NO_RECORD,
    "GET ^/api/v1/tasks/.+/capabilities$|loopback": _STILL_404,
    "GET ^/api/v1/tasks/.+/capabilities$|loopback-emergency": _STILL_404,
    "GET ^/api/v1/tasks/.+/diff$|socket": "the seeded world holds no reviewable task with that id, so the handler answers its own 404 or 400",
    "GET ^/api/v1/tasks/.+/diff$|network": "the seeded world holds no reviewable task with that id, so the handler answers its own 404 or 400",
    "GET ^/api/v1/work-plans/.+$|socket": _NO_RECORD,
    "GET ^/api/v1/work-plans/.+$|network": _NO_RECORD,
    "GET ^/api/v1/work-projects/pj-[0-9a-f]{16}(?:/(?:messages(?:/search)?|instructions|activity|grants))?$|socket": _NO_RECORD,
    "GET ^/api/v1/work-projects/pj-[0-9a-f]{16}(?:/(?:messages(?:/search)?|instructions|activity|grants))?$|network": _NO_RECORD,
}


OVERLAPS = {("^/api/v1/tasks/.+/capabilities$", "^/api/v1/tasks/.+$"), ("^/api/v1/tasks/.+/diff$", "^/api/v1/tasks/.+$"),
            ("^/api/v1/tasks/.+/publication-plan$", "^/api/v1/tasks/.+$")}      # PX-1g: the plan read sits before the task projection


def normalise(target: str) -> str:
    """The one place a request target becomes the path a row is looked up by: the stdlib's leading-slash collapse, the query removed, the trailing slash stripped (as `_do_get` does)."""
    if target.startswith("//"):
        target = "/" + target.lstrip("/")
    return urlsplit(target).path.rstrip("/") or "/"


def real_target(target: str) -> str:
    return target.replace("{document}", "doc-0123456789abcdef").replace("{long}", LONG_TARGET)


def is_too_long(target: str) -> bool:
    return len(real_target(target)) > 4096


def entries() -> dict[tuple[str, str, str], tuple[str, dict]]:
    """(shape, method, target) -> (key, entry) for the strongest identity the fixture holds for that request."""
    held: dict[tuple[str, str, str], dict[str, tuple[str, dict]]] = {}
    for key, entry in FIXTURE.items():
        shape, identity, method, target = key.split("|", 3)
        held.setdefault((shape, method, target), {})[identity] = (key, entry)
    return {request: next(by_identity[i] for i in STRONGEST[request[0]] if i in by_identity) for request, by_identity in held.items() if any(i in by_identity for i in STRONGEST[request[0]])}


def route_method(method: str) -> str:
    return "GET" if method == "HEAD" else method


def bad_query(target: str) -> bool:
    """A query that dispatch refuses before it looks up a row: not strictly parseable, or a name given twice (the order of FC-37.5 Decision 3)."""
    try:
        query = parse_qs(urlsplit(real_target(target)).query, keep_blank_values=True, strict_parsing=True)
    except ValueError:
        return True
    return any(len(values) != 1 for values in query.values())


def is_unserved(method: str, target: str, entry: dict) -> bool:
    """The answer to a path no row serves: 404 or 405, and 400 for a path over 4,096 bytes or (for a read) for a query that is malformed or repeats a name.  FC-37.5 Decision 5:
    a read of a path no row serves is a 404 whatever its options, so an unknown option is no longer a 400 here."""
    status = entry["status"]
    error = (entry.get("json") or {}).get("error")      # (a HEAD answer has no body, so no error name)
    return status in (404, 405) or (status == 400 and is_too_long(target)) or (status == 400 and error in ("invalid_request", None) and method in ("GET", "HEAD") and bad_query(target))


def proves(method: str, target: str, entry: dict) -> bool:
    """An answer that only a row's handler could give: not a 404 or 405, and (for a read) not a 400, which a handler's refusal and the option gate share."""
    status = entry["status"]
    return status not in (404, 405) and not is_too_long(target) and not (status == 400 and method in ("GET", "HEAD"))


def proof_map() -> dict[str, list[str]]:
    """'METHOD pattern|shape' -> the fixture keys that reach that row on that shape and are answered by it."""
    proof: dict[str, list[str]] = {f"{row.method} {row.pattern}|{shape}": [] for row in ROUTES for shape in row.shapes}
    for (shape, method, target), (key, entry) in entries().items():
        row = lookup(route_method(method), normalise(real_target(target)), shape)
        if row is not None and proves(method, target, entry):
            proof[f"{row.method} {row.pattern}|{shape}"].append(key)
    return proof


def reached_map() -> dict[str, list[str]]:
    """As proof_map, for every answer (including a handler's own refusal): the entries a row has at all."""
    reached: dict[str, list[str]] = {f"{row.method} {row.pattern}|{shape}": [] for row in ROUTES for shape in row.shapes}
    for (shape, method, target), (key, _entry) in entries().items():
        row = lookup(route_method(method), normalise(real_target(target)), shape)
        if row is not None:
            reached[f"{row.method} {row.pattern}|{shape}"].append(key)
    return reached


def head(row: routes.Route) -> str:
    return re.split(r"[/$.(\[]", row.pattern.removeprefix("^").removeprefix("/api/v1/").removeprefix("/"))[0]


def unsafe_pattern(pattern: str) -> str | None:
    """The reason a pattern may backtrack badly, or None: not anchored, a lookaround or back-reference, a group repeated more than once, or an unbounded repeat inside an optional group."""
    if not (pattern.startswith("^") and pattern.endswith("$")):
        return "not anchored at both ends"
    bare = re.sub(r"\[(?:\\.|[^\]\\])*\]", "[]", pattern)      # character classes hold no repeats of their own
    if re.search(r"\(\?[=!<]|\\[1-9]", bare):
        return "a lookaround or back-reference"
    open_at: list[int] = []
    for position, char in enumerate(bare):
        if char == "(":
            open_at.append(position)
        elif char == ")":
            start = open_at.pop()
            after = bare[position + 1:position + 2]
            if after in ("*", "+", "{"):
                return "a group repeated more than once"
            if re.search(r"[*+]|\{\d+,\}", bare[start:position]):
                return "an unbounded repeat inside a group"
    return None


class RowShapeTests(unittest.TestCase):
    def test_method_shapes_and_floor_have_no_default(self) -> None:
        fields = {field.name: field for field in dataclasses.fields(routes.Route)}
        for name in ("method", "shapes", "floor"):
            self.assertIs(fields[name].default, dataclasses.MISSING, name)
            self.assertIs(fields[name].default_factory, dataclasses.MISSING, name)

    def test_a_row_is_frozen_and_checked_when_built(self) -> None:
        row = ROUTES[0]
        with self.assertRaises(dataclasses.FrozenInstanceError):
            row.floor = "none"  # type: ignore[misc]
        with self.assertRaises(ValueError):
            routes.Route("GET", "/x", "data", frozenset({"loopback"}), "read", routes.NO_QUERY, "h")   # a data read without a reader
        with self.assertRaises(ValueError):
            routes.Route("GET", "/x", "page", frozenset({"loopback"}), "read", routes.NO_QUERY, "h")   # a page that needs a credential
        with self.assertRaises(ValueError):
            routes.Route("GET", "^/x", "page", frozenset({"loopback"}), "none", routes.NO_QUERY, "h")   # a regular expression that is not anchored
        with self.assertRaises(ValueError):
            routes.Route("GET", "/x", "page", frozenset({"elsewhere"}), "none", routes.NO_QUERY, "h")

    def test_a_duplicate_row_is_an_error_when_the_table_is_built(self) -> None:
        with patch.object(routes, "ROUTES", (*ROUTES, ROUTES[0])), self.assertRaises(ValueError):
            routes.build_index()

    def test_the_vocabulary_is_used_in_full_and_only(self) -> None:
        self.assertEqual({"page", "asset", "data", "credential"}, {row.kind for row in ROUTES})
        self.assertEqual({"none", "read", "read_or_hub", "emergency_guard", "emergency_session", "own"}, {row.floor for row in ROUTES})
        self.assertEqual({"admin_only", "reading", "all_readers", "own_judgement"}, {row.reader for row in ROUTES if row.reader})
        self.assertEqual({"GET", "POST"}, {row.method for row in ROUTES})
        self.assertEqual({routes.OWN_CHECK}, {row.options for row in ROUTES if not isinstance(row.options, frozenset)})
        self.assertEqual({"POST"}, {row.method for row in ROUTES if not isinstance(row.options, frozenset)})


class LiteralTests(unittest.TestCase):
    """Values written out in routes.py equal the originals they stand for."""

    def test_literals_equal_their_originals(self) -> None:
        self.assertEqual(service.OIDC_START_PATH, routes.OIDC_START_PATH)
        self.assertEqual(service.SIGN_IN_PAGE_PARAMETERS, routes.SIGN_IN_PAGE_PARAMETERS)
        self.assertEqual(service.DOCUMENTS_PATH, routes.DOCUMENTS_PATH)
        self.assertEqual("/api/v1/admin/emergency/sign-in", routes.EMERGENCY_SIGN_IN_PATH)
        self.assertEqual(external_jobs.CONTRACT_PARAMETER, routes.CONTRACT_PARAMETER)
        self.assertEqual(frozenset(external_jobs.FILE_PARAMETERS), routes.FILE_PARAMETERS)
        self.assertEqual("/api/v1/intents", routes.INTENTS_PATH)
        self.assertEqual(("^/review/rq-[0-9a-f]{16}$", "^/work/[^/]{1,64}$", "^/work/pj-[0-9a-f]{16}/m-[0-9a-f]{16}$"), routes.PAGE_REGEX)

    def test_the_hub_rows_are_the_hub_routes(self) -> None:
        hub = {row.pattern for row in ROUTES if row.floor == "read_or_hub"}
        self.assertEqual(set(intents.HUB_ROUTES), hub)
        self.assertEqual({"GET"}, {row.method for row in ROUTES if row.floor == "read_or_hub"})

    def test_regex_rows_match_what_the_handlers_pattern_match(self) -> None:
        # (the patterns a handler still uses, in service.py and external_jobs.py, and the three that dispatch read before the table: written out here)
        document_route = re.compile(r"^/api/v1/documents/doc-[0-9a-f]{16}$")
        request_route = re.compile(r"^requests/rq-[0-9a-f]{16}(?:/(?:review|diff))?$")
        samples = ["", "/x", "/api/v1/", "/api/v1/documents/doc-0123456789abcdef", "/api/v1/documents/doc-0123456789abcdeF", "/api/v1/documents/doc-bad", "/api/v1/attempts/a/activity",
                   "/api/v1/attempts/a/activity/stream", "/api/v1/attempts/!!/activity", f"/api/v1/attempts/{'a' * 128}/activity", f"/api/v1/attempts/{'a' * 129}/activity",
                   "/api/v1/attempts/a/activity/stream/x", "/api/v1/requests/rq-0123456789abcdef", "/api/v1/requests/rq-0123456789abcdef/review", "/api/v1/requests/rq-0123456789abcdef/diff",
                   "/api/v1/requests/rq-0123456789abcdef/other", "/api/v1/requests/rq-bad", "/api/v1/work-projects", "/api/v1/work-projects/pj-0123456789abcdef",
                   "/api/v1/work-projects/pj-0123456789abcdef/messages", "/api/v1/work-projects/pj-0123456789abcdef/messages/search", "/api/v1/work-projects/pj-0123456789abcdef/grants",
                   "/api/v1/work-projects/pj-0123456789abcdef/other", "/api/v1/work-projects/nothing", "/api/v1/external-jobs/job-0123456789abcdef",
                   "/api/v1/external-jobs/job-0123456789abcdef/result", "/api/v1/external-jobs/job-0123456789abcdef/files", "/api/v1/external-jobs/job-0123456789abcdef/other",
                   "/api/v1/external-jobs/job-0123456789abcdeF", "/api/v1/external-jobs/contract", "/api/v1/change-sets/set-0123456789abcdef", "/api/v1/work-plans/wp-bad",
                   "/review", "/review/rq-0123456789abcdef", "/review/rq-xyz", "/work/x", "/work/a/b", f"/work/{'a' * 64}", f"/work/{'a' * 65}", "/work/pj-0123456789abcdef/m-0123456789abcdef"]

        def matched(shape: str, path: str, prefix: str) -> set[str]:
            return {row.handler for row in ROUTES if row.regex is not None and prefix in row.pattern and shape in row.shapes and row.regex.fullmatch(path)}

        for path in samples:
            route = path.removeprefix("/api/v1/")
            self.assertEqual(bool(document_route.fullmatch(path)), "document_get" in matched("network", path, "documents/"), path)
            self.assertEqual(bool(service._ACTIVITY_ROUTE.fullmatch(path)), "activity_get" in matched("network", path, "/activity"), path)
            self.assertEqual(bool(request_route.fullmatch(route)), "requests_read" in matched("network", path, "requests/"), path)
            self.assertEqual(bool(service._WORK_PROJECT_ROUTE.fullmatch(route) and route != "work-projects"), "work_project_read" in matched("network", path, "work-projects/"), path)
            self.assertEqual(bool(external_jobs.JOB_ROUTE.fullmatch(route)), "job_read" in matched("network", path, "external-jobs/"), path)
            for page in map(re.compile, routes.PAGE_REGEX):
                self.assertEqual(bool(page.fullmatch(path)), page.pattern in {row.pattern for row in ROUTES if row.regex is not None and row.regex.fullmatch(path) and "network" in row.shapes}, (page.pattern, path))


class SecurityPinTests(unittest.TestCase):
    def patterns(self, shape: str, *, method: str = "GET", kind: str | None = None, floor: str | None = None) -> list[str]:
        return sorted(row.pattern for row in ROUTES if row.method == method and shape in row.shapes and (kind is None or row.kind == kind) and (floor is None or row.floor == floor))

    def test_s1_no_credential_rows_are_exactly_the_pinned_list(self) -> None:
        self.assertEqual(S1_PATTERNS, self.patterns("socket", floor="none"))
        self.assertEqual(sorted([*S1_PATTERNS, *S1_NETWORK_EXTRA]), self.patterns("network", floor="none"))
        # a listener with no sign-in serves the same list less the pages and assets that name a request or an agent map
        self.assertEqual(sorted(set(S1_PATTERNS) - SIGNED_IN_ONLY), self.patterns("loopback", floor="none"))
        self.assertEqual(sorted(set(S1_PATTERNS) - SIGNED_IN_ONLY), self.patterns("loopback-emergency", floor="none"))
        self.assertEqual({"page", "asset", "credential"}, {row.kind for row in ROUTES if row.floor == "none"})
        self.assertEqual([], [row.key for row in ROUTES if row.floor == "none" and row.kind == "data"])

    def test_s1_the_index_that_dispatch_reads_before_a_credential_is_the_pinned_list(self) -> None:
        # dispatch asks routes.needs_no_credential(path, shape) and nothing else (the matrix proves it over HTTP): its index is the pinned list, exact paths and the page patterns
        for shape, extra in (("socket", []), ("network", S1_NETWORK_EXTRA)):
            paths, patterns = routes.PRE_CREDENTIAL[shape]
            self.assertEqual(sorted([*S1_PATTERNS, *extra]), sorted([*paths, *(pattern.pattern for pattern in patterns)]), shape)

    def test_the_pre_credential_index_is_exact_paths_and_the_three_page_patterns(self) -> None:
        for shape in SHAPES:
            paths, patterns = routes.PRE_CREDENTIAL[shape]
            self.assertTrue(all(path.startswith("/") for path in paths), shape)
            self.assertEqual(set(routes.PAGE_REGEX), {p.pattern for p in patterns}, shape)      # UX-11: a listener with no sign-in answers the Review address with a page too
            self.assertFalse([p for p in paths if "/api/v1/" in p and p != routes.OIDC_START_PATH], shape)
        self.assertTrue(routes.needs_no_credential("/work/pj-0123456789abcdef", "network"))
        self.assertTrue(routes.needs_no_credential(routes.OIDC_START_PATH, "network"))
        self.assertFalse(routes.needs_no_credential(routes.OIDC_START_PATH, "socket"))
        self.assertFalse(routes.needs_no_credential("/api/v1/status", "network"))
        self.assertFalse(routes.needs_no_credential("/api/v1/nothing", "network"))

    def test_s2_the_reads_with_no_credential_are_exactly_the_pinned_list(self) -> None:
        self.assertEqual(S2_LOOPBACK, self.patterns("loopback", kind="data"))
        self.assertEqual(sorted([*S2_LOOPBACK, *S2_EMERGENCY_EXTRA]), self.patterns("loopback-emergency", kind="data"))
        self.assertEqual([], [row.key for row in ROUTES if row.shapes & routes.LOOPBACKS and row.kind == "credential" and row.method == "GET"])

    def test_s3_the_only_writes_without_sign_in_are_the_two_emergency_paths(self) -> None:
        writes = sorted((shape, row.pattern) for row in ROUTES if row.method == "POST" for shape in row.shapes if shape in routes.LOOPBACKS)
        self.assertEqual(sorted(S3_POSTS), writes)
        self.assertEqual([], self.patterns("loopback", method="POST"))
        self.assertEqual(["credential", "data"], sorted({row.kind for row in ROUTES if row.method == "POST" and "loopback-emergency" in row.shapes}))

    def test_s6_every_projection_declares_a_reader_and_admin_only_equals_the_visibility_list(self) -> None:
        projections = [row for row in ROUTES if row.handler.startswith("project:")]
        self.assertEqual(31, len(projections))
        self.assertEqual([], [row.key for row in projections if row.reader not in routes.READERS])
        self.assertEqual(set(visibility.ADMIN_ONLY_ROUTES), {head(row) for row in projections if row.reader == "admin_only"})
        self.assertEqual([], [row.key for row in projections if visibility.route_is_admin_only(head(row)) != (row.reader == "admin_only")])
        self.assertEqual({"fleet"}, {head(row) for row in projections if row.reader == "all_readers" and row.floor == "read"})      # D-033: everyone sees the Fleet; FC-37.5r cut the repositories to what the reader may read
        self.assertEqual([], [row.key for row in ROUTES if row.reader and row.reader not in routes.READERS])

    def test_s6_a_projection_is_served_on_every_shape_with_the_same_reader(self) -> None:
        readers: dict[str, set[tuple[str, str | None]]] = {}
        for row in ROUTES:
            if row.handler.startswith("project:"):
                readers.setdefault(row.handler, set()).add((",".join(sorted(row.shapes)), row.reader))
        self.assertEqual([], [handler for handler, found in readers.items() if len({reader for _shapes, reader in found}) != 1])


class PatternTests(unittest.TestCase):
    def regex_rows(self) -> list[routes.Route]:
        return [row for row in ROUTES if row.regex is not None]

    def test_every_pattern_is_anchored_and_has_no_nested_quantifier_or_backtracking_group(self) -> None:
        self.assertEqual({}, {row.key: unsafe_pattern(row.pattern) for row in self.regex_rows() if unsafe_pattern(row.pattern)})
        self.assertGreaterEqual(len(self.regex_rows()), 20)

    def test_the_checker_flags_the_forms_it_exists_for(self) -> None:
        for bad in ("^(a+)+$", "^(?:ab)*$", "^(?:ab){1,}$", "^(?=x).+$", "^(a)\\1$", "a+$", "^a+", "^(?:a|b+)?$"):
            self.assertIsNotNone(unsafe_pattern(bad), bad)
        for good in ("^/x/.+$", "^/x/[^/]{1,64}$", "^/a(?:/b)?$", "^/a(?:/(?:b(?:/c)?|d))?$"):
            self.assertIsNone(unsafe_pattern(good), good)

    def test_a_4096_byte_near_miss_returns_at_once(self) -> None:
        for row in self.regex_rows():
            literal = re.split(r"[\[(.+*?{\\]", row.pattern.removeprefix("^"))[0]
            for tail in ("a" * 4096, "/" * 4096, "a" * 4095 + "\x01"):
                started = time.perf_counter()
                row.regex.fullmatch((literal + tail)[:4096])  # type: ignore[union-attr]
                self.assertLess(time.perf_counter() - started, 0.25, row.key)


class FixtureAgreementTests(unittest.TestCase):
    def test_the_fixture_is_read_in_full(self) -> None:
        self.assertEqual(4343, len(FIXTURE))      # RC-DOCS-READER: +26 for the image route; R23-ADAPTER-RESTART: +26 for the restart-plan read; PX1h-2c: +46 for the add-plan read; FC-UPLOAD-INTENT W1: +10 for POST /api/v1/uploads; PX-1f: +39 for the two adapter reads (4196 before join part 33)
        self.assertEqual(set(SHAPES), {request[0] for request in entries()})

    def test_a_request_with_no_row_is_answered_as_unserved(self) -> None:
        wrong = []
        for (shape, method, target), (key, entry) in entries().items():
            if lookup(route_method(method), normalise(real_target(target)), shape) is None and not is_unserved(method, target, entry):
                wrong.append(f"{key}: {entry['status']} {(entry.get('json') or {}).get('error')}")
        self.assertEqual([], wrong)

    def test_only_the_named_regex_rows_overlap_and_the_specific_one_comes_first(self) -> None:
        # Regular expressions cannot be proven apart when the table is built, so a new overlap has to be named here, in the order lookup tries them.
        found = set()
        for (shape, method, target), _answer in entries().items():
            path = normalise(real_target(target))
            matches = tuple(row.pattern for row in ROUTES if row.regex is not None and row.method == route_method(method) and shape in row.shapes and row.regex.fullmatch(path) is not None)
            if len(matches) > 1:
                found.add(matches)
        self.assertEqual(OVERLAPS, found)

    def test_the_unserved_forms_are_exactly_the_listed_ones(self) -> None:
        forms = {(method in ("GET", "HEAD"), entry["status"], (entry.get("json") or {}).get("error"), is_too_long(target), bad_query(target), method == "HEAD")
                 for (shape, method, target), (_key, entry) in entries().items() if lookup(route_method(method), normalise(real_target(target)), shape) is None}
        # (is a read, status, error name, path over 4,096 bytes, query malformed or repeating a name, is HEAD)
        self.assertEqual({(False, 400, "invalid_intent", True, False, False), (False, 404, "not_found", False, False, False), (False, 405, None, False, False, False),
                          (False, 405, None, True, False, False), (True, 400, "invalid_request", True, False, False),
                          (True, 400, "invalid_request", False, True, False), (True, 400, None, True, False, True), (True, 404, "not_found", False, False, False),
                          (True, 404, None, False, False, True)}, forms)

    def test_every_row_on_every_shape_has_a_proving_entry_or_a_named_own_refusal(self) -> None:
        proof, reached = proof_map(), reached_map()
        missing = {name: reached[name] for name, keys in proof.items() if not keys and name not in OWN_REFUSAL}
        self.assertEqual({}, missing, "rows with no proving entry (the value is the entries that reach the row at all)")
        self.assertEqual([], [name for name, keys in reached.items() if not keys], "rows no fixture entry reaches")
        self.assertEqual([], [name for name in OWN_REFUSAL if name not in proof or proof[name]], "OWN_REFUSAL entries that are stale: the row is proven by another answer, or is gone")

    def test_each_row_names_its_proving_entries(self) -> None:
        report = [f"{name}: {', '.join(sorted(keys)[:3])}{' ...' if len(keys) > 3 else ''}" for name, keys in sorted(proof_map().items())]
        self.assertEqual(sum(len(row.shapes) for row in ROUTES), len(report))
        if os.environ.get("FORGECOMMAND_PRINT_ROUTE_PROOFS"):
            print("\n".join(report))

    def test_a_page_or_asset_handler_is_the_body_the_fixture_names(self) -> None:
        wrong = []
        for (shape, method, target), (key, entry) in entries().items():
            row = lookup(route_method(method), normalise(real_target(target)), shape)
            if row is None or row.kind not in ("page", "asset") or entry["status"] != 200:
                continue
            body = entry.get("body", {})
            names = body.get("named") or body.get("named_by_length") or []
            if row.handler not in names and not (not names and row.pattern in JSON_ASSETS and entry["type"].startswith(("application/json", "application/manifest+json"))):
                wrong.append(f"{key}: {row.handler} not in {names}")
        self.assertEqual([], wrong)

    def test_an_answer_with_a_query_comes_from_a_row_that_takes_those_options(self) -> None:
        wrong = []
        for key, entry in FIXTURE.items():
            shape, _identity, method, target = key.split("|", 3)
            if not 200 <= entry["status"] < 300:
                continue
            row = lookup(route_method(method), normalise(real_target(target)), shape)
            if row is None:
                wrong.append(f"{key}: answered 2xx with no row")
                continue
            query = set(parse_qs(urlsplit(real_target(target)).query, keep_blank_values=True))
            if isinstance(row.options, frozenset) and not query <= row.options:
                wrong.append(f"{key}: {sorted(query - row.options)} not in {row.key} options")
        self.assertEqual([], wrong)


class HandlerResolutionTests(unittest.TestCase):
    """FC-37.5a3: every row's handler is found when the handler class is built, so a row with no handler fails at start and never at request time."""

    def build(self, rows: tuple[routes.Route, ...]) -> type:
        with tempfile.TemporaryDirectory() as directory, patch.object(routes, "ROUTES", rows):
            return service.make_handler(str(Path(directory) / "controller.db"))

    def first(self, **where: object) -> routes.Route:
        return next(row for row in ROUTES if all(getattr(row, name) == value for name, value in where.items()))

    def test_the_real_table_builds_for_every_shape_and_the_retired_chains_are_gone(self) -> None:
        handler = self.build(ROUTES)
        self.assertFalse(hasattr(handler, "_act_read"))
        for row in ROUTES:
            if row.method == "GET" and row.kind not in ("page", "asset"):
                self.assertTrue(callable(getattr(handler, "_read_" + row.handler.split(":", 1)[-1].lstrip("_"), None)) or row.handler.startswith("project:"), row.key)
        self.assertEqual(set(), {row.handler for row in ROUTES if row.kind in ("page", "asset")} - set(service._ROUTE_BODIES))

    def test_a_data_row_with_no_handler_fails_at_start(self) -> None:
        row = dataclasses.replace(self.first(method="GET", kind="data", handler="act_read:session"), handler="act_read:no_such_read")
        with self.assertRaisesRegex(ConductorError, "no_such_read"):
            self.build((*ROUTES, dataclasses.replace(row, pattern="/api/v1/no-such-read")))

    def test_a_post_row_with_no_handler_fails_at_start(self) -> None:
        row = dataclasses.replace(self.first(method="POST", handler="document_post"), handler="no_such_post", pattern="/api/v1/no-such-post")
        with self.assertRaisesRegex(ConductorError, "no_such_post"):
            self.build((*ROUTES, row))

    def test_a_page_row_with_no_body_fails_at_start(self) -> None:
        row = dataclasses.replace(self.first(method="GET", kind="page", handler="DOCS_PAGE"), handler="NO_SUCH_PAGE", pattern="/no-such-page")
        with self.assertRaisesRegex(ConductorError, "NO_SUCH_PAGE"):
            self.build((*ROUTES, row))

    def test_a_projection_row_with_no_projection_fails_at_start(self) -> None:
        row = dataclasses.replace(self.first(method="GET", handler="project:fleet"), handler="project:no-such-projection", pattern="/api/v1/no-such-projection")
        with self.assertRaisesRegex(ConductorError, "no-such-projection"):
            self.build((*ROUTES, row))


if __name__ == "__main__":
    unittest.main()
