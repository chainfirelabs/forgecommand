"""FC-37.5a2: the route table.  Declarative rows of what the operator API serves today, and nothing else.

This module imports no handler, no database and no intent service.  A row says which method and path, on which listener shape, what kind of thing it is, what credential it
needs before anything else is decided, which query options it takes, and the name of the handler that answers it.  ``service.py`` dispatches from this table.

The four shapes (one handler class, four listeners):

* ``loopback``           no sign-in and no intent service; peer and exact Host are checked, no credential exists;
* ``loopback-emergency`` no sign-in, with the intent service and the emergency administrator (the normal ``serve``); two writes;
* ``socket``             a peer identity on a Unix socket (the local control socket);
* ``network``            a token or a session, on the private network.

``floor`` is the credential floor, decided before anything is said about whether the path exists:

* ``none``              no credential on any shape (a page, an asset, the identity provider's start);
* ``read``              the ``read`` scope where the listener has sign-in (socket, network); the two loopback listeners have no credential at all;
* ``read_or_hub``       as ``read``, and the hub's narrow token may also open it (``HUB_ROUTES``);
* ``emergency_guard``   the emergency guard (peer, Host, no forwarded header) and no session;
* ``emergency_session`` the emergency guard, then the emergency administrator's session;
* ``own``               a POST: the handler authenticates and refuses by itself.

``reader`` is the per-reader judgement of a data route and stays where it is: ``admin_only`` (refused to anyone who does not see all work, ``visibility.ADMIN_ONLY_ROUTES``),
``reading`` (the answer is cut to what the reader may see), ``all_readers`` (any account with ``read`` sees all of it) and ``own_judgement`` (the handler decides).

Matching: a path is first looked up as an exact row, then against the anchored regular-expression rows in table order, so a general row follows the specific rows that it
overlaps.  ``lookup`` takes a path already normalised (query removed, trailing slash stripped) and answers the row or None.  Rows cover the same namespace as today, not only
well-formed ids, so a handler's own refusal of a bad id survives.
"""
from __future__ import annotations

import enum
import re
from dataclasses import dataclass, field

SHAPES = ("loopback", "loopback-emergency", "socket", "network")
KINDS = ("page", "asset", "data", "credential")
FLOORS = ("none", "read", "read_or_hub", "emergency_guard", "emergency_session", "own")
READERS = ("admin_only", "reading", "all_readers", "own_judgement")
METHODS = ("GET", "POST")

LOOPBACKS = frozenset({"loopback", "loopback-emergency"})
SIGNED_IN = frozenset({"socket", "network"})
_ALL = frozenset(SHAPES)
_NETWORK = frozenset({"network"})
_SOCKET = frozenset({"socket"})
_EMERGENCY = frozenset({"loopback-emergency"})
_PLAIN_LOOPBACK = frozenset({"loopback"})


class _OwnCheck(enum.Enum):
    OWN_CHECK = "own_check"


OWN_CHECK = _OwnCheck.OWN_CHECK   # the handler validates its own options (every POST: there is no query)

DEFAULT_QUERY = frozenset({"limit", "offset", "after"})
NO_QUERY: frozenset[str] = frozenset()

# Values that live in service.py and external_jobs.py are written out here and pinned by a test, so this module imports nothing of theirs.
OIDC_START_PATH = "/api/v1/sign-in/oidc/start"
SIGN_IN_PAGE_PARAMETERS = frozenset({"code", "state", "error", "error_description", "error_uri", "iss", "session_state", "next"})
CONTRACT_PARAMETER = "contract_version"
FILE_PARAMETERS = frozenset({"commit", "path"})
DOCUMENTS_PATH = "/api/v1/documents"
DOCS_ADD_PATH = "/api/v1/docs"      # FC-40.1d1: POST adds one Markdown document (the text is the body; GET of /api/v1/docs is the index)
UPLOADS_PATH = "/api/v1/uploads"    # FC-UPLOAD-INTENT: POST stages one file (the raw body) for the intent that names it
INTENTS_PATH = "/api/v1/intents"
PREVIEW_PATH = "/api/v1/admin/preview"      # POSTM2-P12-08d: POST previews one admin change with its params in the body (GET of the same path takes them in the address)
EMERGENCY_SIGN_IN_PATH = "/api/v1/admin/emergency/sign-in"
EMERGENCY_LINK_PATH = "/api/v1/sign-in/emergency-link"      # POST: spend a one-time emergency sign-in link (issued only at the command line)

PAGE_REGEX = ("^/review/rq-[0-9a-f]{16}$", "^/work/[^/]{1,64}$", "^/work/pj-[0-9a-f]{16}/m-[0-9a-f]{16}$")


@dataclass(frozen=True)
class Route:
    """One row.  ``method``, ``shapes`` and ``floor`` have no default, so a row cannot be added without saying who may call it and what it needs."""

    method: str
    pattern: str
    kind: str
    shapes: frozenset[str]
    floor: str
    options: frozenset[str] | _OwnCheck
    handler: str
    reader: str | None = None
    regex: re.Pattern[str] | None = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.method not in METHODS or self.kind not in KINDS or self.floor not in FLOORS:
            raise ValueError(f"route row {self.method} {self.pattern}: unknown method, kind or floor")
        if not self.shapes or not self.shapes <= _ALL:
            raise ValueError(f"route row {self.method} {self.pattern}: shapes must be a non-empty subset of {SHAPES}")
        if not self.handler or not self.pattern.startswith(("/", "^/")):
            raise ValueError(f"route row {self.method} {self.pattern}: a row needs a handler and a path")
        if (self.kind == "data" and self.method == "GET") != (self.reader is not None) or (self.reader is not None and self.reader not in READERS):
            raise ValueError(f"route row {self.method} {self.pattern}: exactly the GET data rows declare a reader")
        if self.kind in ("page", "asset") and (self.floor != "none" or self.method != "GET"):
            raise ValueError(f"route row {self.method} {self.pattern}: a page or asset is a GET with no credential")
        if self.pattern.startswith("^"):
            if not self.pattern.endswith("$"):
                raise ValueError(f"route row {self.pattern}: a regular expression is anchored at both ends")
            object.__setattr__(self, "regex", re.compile(self.pattern))

    @property
    def key(self) -> str:
        return f"{self.method} {self.pattern} [{','.join(s for s in SHAPES if s in self.shapes)}]"


def _row(method: str, pattern: str, kind: str, shapes: frozenset[str], floor: str, options: frozenset[str] | _OwnCheck, handler: str, reader: str | None = None) -> Route:
    return Route(method, pattern, kind, shapes, floor, options, handler, reader)


def _build() -> tuple[Route, ...]:
    rows: list[Route] = []

    def page(path: str, handler: str, shapes: frozenset[str] = _ALL, options: frozenset[str] = DEFAULT_QUERY) -> None:
        rows.append(_row("GET", path, "page", shapes, "none", options, handler))

    def asset(path: str, handler: str, shapes: frozenset[str] = _ALL) -> None:
        rows.append(_row("GET", path, "asset", shapes, "none", DEFAULT_QUERY, handler))

    # --- pages: a signed-in listener serves the real page; a listener with no sign-in serves Status or the statement that projects need a sign-in.
    for path, loopback_handler in (("/", "STATUS"), ("/dashboard", "STATUS"), ("/work", "PROJECTS_NEED_SIGN_IN_PAGE")):
        page(path, loopback_handler, LOOPBACKS)
        page(path, "DASHBOARD", SIGNED_IN)
    for pattern in PAGE_REGEX[1:]:      # one work project, one message of it
        page(pattern, "PROJECTS_NEED_SIGN_IN_PAGE", LOOPBACKS)
        page(pattern, "DASHBOARD", SIGNED_IN)
    page(PAGE_REGEX[0], "REVIEW_NEEDS_SIGN_IN_PAGE", LOOPBACKS)      # UX-11: a browser on the listener with no sign-in is told where to review; a script keeps the JSON 404
    page("/review", "REVIEW_NEEDS_SIGN_IN_PAGE", LOOPBACKS)
    page(PAGE_REGEX[0], "REVIEW", SIGNED_IN)
    page("/review", "REVIEW", SIGNED_IN)     # FC-31.8b: the list of requests waiting for review (read only); the same page file, the script tells the two apart by the address
    page("/sign-in", "PROJECTS_NEED_SIGN_IN_PAGE", LOOPBACKS, SIGN_IN_PAGE_PARAMETERS)
    page("/sign-in", "SIGN_IN_PAGE", SIGNED_IN, SIGN_IN_PAGE_PARAMETERS)
    for path in ("/status", "/status/waiting", "/status/repair", "/status/canceled"):
        page(path, "STATUS")
    # FC-37.5b: a page on a listener with no sign-in asks only for what that listener serves.  Account, Skills and Docs have none of their data there, and Admin has none on plain `loopback`
    # (`loopback-emergency` keeps it: it serves the emergency reads), so those get the statement; no data row is ever added to a listener to close a gap.
    page("/admin", "ADMIN_NEEDS_SIGN_IN_PAGE", _PLAIN_LOOPBACK)
    page("/admin", "ADMIN", SIGNED_IN | _EMERGENCY)
    page("/account", "ACCOUNT_NEEDS_SIGN_IN_PAGE", LOOPBACKS)
    page("/account", "ACCOUNT_PAGE", SIGNED_IN)
    page("/skills", "SKILLS_NEED_SIGN_IN_PAGE", LOOPBACKS)
    page("/skills", "SKILLS_PAGE", SIGNED_IN)
    page("/docs", "DOCS_NEED_SIGN_IN_PAGE", LOOPBACKS)      # FC-40.1b3a: its documents are read behind sign-in (Decision 6)
    page("/docs", "DOCS_PAGE", SIGNED_IN)
    page("/agent-map", "AGENT_MAP", SIGNED_IN)
    page("/environments", "ENVIRONMENTS_NEED_SIGN_IN_PAGE", LOOPBACKS)      # FC-PX-9 W3: its data is read behind sign-in (an administrator's page)
    page("/environments", "ENVIRONMENTS_PAGE", SIGNED_IN)

    # --- assets
    for path, handler in (("/assets/skills.js", "_SKILLS_ASSETS[js]"), ("/assets/dashboard.css", "_DASHBOARD_ASSETS[css]"), ("/assets/dashboard.js", "_DASHBOARD_ASSETS[js]"),
                          ("/assets/status.js", "_STATUS_ASSETS[js]"), ("/assets/fleet.js", "_FLEET_JS"), ("/assets/shell.js", "_SHELL_JS"), ("/assets/sidebar.js", "_SIDEBAR_JS"), ("/assets/docs.js", "_DOCS_ASSETS[js]"),
                          ("/assets/admin.js", "_ADMIN_ASSETS[js]"), ("/assets/sign-in.js", "_SIGN_IN_ASSETS[js]"),
                          ("/assets/account.js", "_ACCOUNT_ASSETS[js]"), ("/assets/environments.js", "_ENVIRONMENTS_ASSETS[js]")):
        asset(path, handler)
    for path in ("/assets/theme.js", "/manifest.webmanifest", "/assets/fonts/InterVariable.woff2", "/assets/fonts/Inter-OFL.txt", "/assets/brand/chainfire-icon.svg",
                 "/assets/brand/favicon.ico", *(f"/assets/brand/{name}.png" for name in ("favicon-16", "favicon-32", "favicon-48", "apple-touch-icon", "icon-192", "icon-512", "icon-maskable-512"))):
        asset(path, f"_STATIC_ASSETS[{path}]")
    asset("/assets/agent-map.js", "_AGENT_MAP_ASSETS[js]", SIGNED_IN)
    asset("/assets/agent-map.css", "_AGENT_MAP_ASSETS[css]", SIGNED_IN)
    asset("/assets/review.js", "_REVIEW_ASSETS[js]", SIGNED_IN)

    # --- the identity provider's start: no credential (it starts one), the private network only.  (A network listener built with no intent service does not serve it.)
    rows.append(_row("GET", OIDC_START_PATH, "credential", _NETWORK, "none", frozenset({"check"}), "_oidc_start"))

    def data(route: str, shapes: frozenset[str], floor: str, options: frozenset[str], handler: str, reader: str) -> None:
        pattern = f"/api/v1/{route}" if not route.startswith("^") else f"^/api/v1/{route[1:]}"
        rows.append(_row("GET", pattern, "data", shapes, floor, options, handler, reader))

    # --- projections: every shape.  The answer is built by the query layer; `reader` says how it is cut.
    rows.append(_row("GET", "/health", "data", _ALL, "read_or_hub", DEFAULT_QUERY, "project:health", "all_readers"))
    data("activity", _ALL, "read_or_hub", NO_QUERY, "project:activity", "all_readers")
    for route, reader in (("dashboard", "reading"), ("overview", "reading"), ("status", "reading"), ("fleet", "all_readers"), ("environments", "admin_only"),
                          ("publications", "admin_only"), ("tasks", "admin_only"), ("objectives", "admin_only"), ("repositories", "reading"), ("dependencies", "admin_only"),
                          ("attempts", "admin_only"), ("workers", "reading"), ("blockers", "admin_only"), ("jobs", "admin_only"), ("capabilities", "reading"),
                          ("retry-decisions", "admin_only"), ("readiness", "reading"), ("metrics", "reading"), ("health-summary", "reading"), ("host", "reading"),
                          ("capacity", "reading"), ("events", "admin_only"), ("audit-events", "admin_only")):
        data(route, _ALL, "read", DEFAULT_QUERY, f"project:{route}", reader)
    data("timeline", _ALL, "read", frozenset({"limit", "kind", "log"}), "project:timeline", "reading")

    # --- signed-in only, in the order the specific rows must come: a row that overlaps a general one is listed first.
    data("^tasks/.+/capabilities$", LOOPBACKS, "read", DEFAULT_QUERY, "not_found", "own_judgement")      # the projection chain refuses it on a listener with no sign-in: 404, not a task
    data("^tasks/.+/capabilities$", SIGNED_IN, "read", NO_QUERY, "act_read:task_capabilities", "own_judgement")
    data("^tasks/.+/diff$", SIGNED_IN, "read", NO_QUERY, "act_read:task_diff", "own_judgement")
    data("^tasks/.+/publication-plan$", SIGNED_IN, "read", frozenset({"ref", "expected_ref_sha"}), "act_read:task_publication_plan", "own_judgement")      # PX-1g: the plan to check before a local publication approval (the Review page)
    data("adapters", LOOPBACKS, "read", DEFAULT_QUERY, "not_found", "own_judgement")      # PX-1f: signed-in only (the registered adapters and what serves each role; an administrator's read)
    data("adapters", SIGNED_IN, "read", NO_QUERY, "act_read:adapters", "own_judgement")
    data("^adapters/[A-Za-z0-9._:-]{1,128}/enable-plan$", LOOPBACKS, "read", DEFAULT_QUERY, "not_found", "own_judgement")
    data("^adapters/[A-Za-z0-9._:-]{1,128}/enable-plan$", SIGNED_IN, "read", frozenset({"benchmark_run_id"}), "act_read:adapter_enable_plan", "own_judgement")      # PX-1f: the plan to check before turning an adapter on
    data("^adapters/[A-Za-z0-9._:-]{1,128}/restart-plan$", LOOPBACKS, "read", DEFAULT_QUERY, "not_found", "own_judgement")
    data("^adapters/[A-Za-z0-9._:-]{1,128}/restart-plan$", SIGNED_IN, "read", frozenset({"benchmark_run_id"}), "act_read:adapter_restart_plan", "own_judgement")      # the plan to check before restarting a turned-on adapter
    data("environments/repositories", LOOPBACKS, "read", DEFAULT_QUERY, "not_found", "own_judgement")      # FC-PX-9 D7c: signed-in only (the registered repositories with their checkout state; an administrator's read)
    data("environments/repositories", SIGNED_IN, "read", NO_QUERY, "act_read:environment_repositories", "admin_only")
    for route, reader in (("environments", "admin_only"), ("publications", "admin_only"), ("tasks", "admin_only"), ("objectives", "admin_only"), ("repositories", "reading")):
        data(f"^{route}/.+$", _ALL, "read", DEFAULT_QUERY, f"project:{route}/id", reader)
    for route, handler in (("session", "act_read:session"), ("account", "act_read:account"), ("attention", "act_read:attention"), ("work-plans", "act_read:work_plans"),
                           ("job-lists", "act_read:job_lists"), ("capabilities/projects", "act_read:capabilities_projects"),
                           ("capabilities/deployment", "act_read:capabilities_deployment"), ("skills/offers", "act_read:skill_offers"), ("skills/registry", "act_read:skills_registry"),
                           ("keys/names", "act_read:key_names"), ("preferences", "work_project_read")):
        data(route, SIGNED_IN, "read", NO_QUERY, handler, "own_judgement")
    data("^work-plans/.+$", SIGNED_IN, "read", NO_QUERY, "act_read:work_plan", "own_judgement")
    data("^change-sets/.+$", SIGNED_IN, "read", NO_QUERY, "act_read:change_set", "own_judgement")
    data("docs", SIGNED_IN, "read", NO_QUERY, "act_read:docs_index", "own_judgement")      # FC-40.1b2: the user documents (read only)
    data("docs-sync/last", SIGNED_IN, "read", NO_QUERY, "act_read:docs_sync_last", "own_judgement")      # FC-40.1c4b: the last sync's log (the docs:write scope is checked in the handler)
    data("^docs/.+$", SIGNED_IN, "read", NO_QUERY, "act_read:docs_document", "own_judgement")
    # RC-DOCS-READER (DOC-19): an image a served document shows, from the images folder of the same documents source; the same audience as the documents themselves.
    rows.append(_row("GET", "^/docs/images/.+$", "data", SIGNED_IN, "read", NO_QUERY, "act_read:docs_image", "own_judgement"))
    data("agent-map", SIGNED_IN, "read", frozenset({"filter", "since", "project", "schema"}), "act_read:agent_map", "own_judgement")
    data("fleet-requalify", SIGNED_IN, "read", frozenset({"agent_tool"}), "act_read:fleet_requalify", "own_judgement")      # FC-48g1: agent_tool=1 adds the agent tool state (it hashes the configured tool, so it is asked for only by the Admin card)
    data("ui-layouts", SIGNED_IN, "read", frozenset({"page", "project"}), "act_read:ui_layout", "own_judgement")
    data("folders/check", SIGNED_IN, "read", frozenset({"path"}), "act_read:folder_check", "own_judgement")
    data("projects/add-plan", SIGNED_IN, "read", frozenset({"path", "credential_profile", "project_id", "setup"}), "act_read:project_add_plan", "own_judgement")      # PX1h-2c: the plan project.add checks (a person's session; project_add.read_plan)
    data("decisions", SIGNED_IN, "read", frozenset({"state", "work_project_id", "limit", "offset"}), "work_project_read", "own_judgement")
    data("requests", SIGNED_IN, "read", frozenset({"cleared", "waiting"}), "requests_read", "own_judgement")
    data("^requests/rq-[0-9a-f]{16}/diff$", SIGNED_IN, "read", frozenset({"task", "limit", "offset"}), "requests_read", "own_judgement")
    data("^requests/rq-[0-9a-f]{16}(?:/review)?$", SIGNED_IN, "read", NO_QUERY, "requests_read", "own_judgement")
    work_options = frozenset({"limit", "offset", "after", "before", "around", "q", "detail", "state"})      # the gate; each read narrows it
    data("work-projects", SIGNED_IN, "read", work_options, "work_project_read", "own_judgement")
    data("^work-projects/pj-[0-9a-f]{16}(?:/(?:messages(?:/search)?|instructions|activity|grants))?$", SIGNED_IN, "read", work_options, "work_project_read", "own_judgement")
    data("external-jobs/contract", SIGNED_IN, "read", frozenset({CONTRACT_PARAMETER}), "act_read:contract", "own_judgement")
    data("^external-jobs/job-[0-9a-f]{16}(?:/result)?$", SIGNED_IN, "read", frozenset({CONTRACT_PARAMETER}), "job_read", "own_judgement")
    data("^external-jobs/job-[0-9a-f]{16}/files$", SIGNED_IN, "read", frozenset({CONTRACT_PARAMETER}) | FILE_PARAMETERS, "job_read", "own_judgement")
    data("^documents/doc-[0-9a-f]{16}$", SIGNED_IN, "read", DEFAULT_QUERY, "document_get", "own_judgement")
    data("^attempts/[A-Za-z0-9][A-Za-z0-9._:-]{0,127}/activity(?:/stream)?$", SIGNED_IN, "read", DEFAULT_QUERY, "activity_get", "own_judgement")
    data("intents/precondition", SIGNED_IN, "read", frozenset({"type", "target", "task_id", "attempt_id", "write_id", "position", "path", "visibility", "policy_profile", "credential_profile", "provider", "init", "setup", "agent_tool_machine"}), "precondition", "own_judgement")
    # admin: the emergency listener's namespace row keeps guard, then session, then 404 for an unknown admin path; signed-in listeners keep _admin_read's own refusals.
    data("admin/emergency/state", _EMERGENCY, "emergency_guard", DEFAULT_QUERY, "emergency_get", "own_judgement")
    data("admin/overview", _EMERGENCY, "emergency_session", DEFAULT_QUERY, "emergency_get", "own_judgement")
    data("admin/preview", _EMERGENCY, "emergency_session", frozenset({"type", "target", "params"}), "emergency_get", "own_judgement")
    data("^admin/.+$", _EMERGENCY, "emergency_session", DEFAULT_QUERY, "emergency_get", "own_judgement")
    data("admin/preview", SIGNED_IN, "read", frozenset({"type", "target", "params"}), "act_read:admin", "own_judgement")
    data("^admin/.+$", SIGNED_IN, "read", NO_QUERY, "act_read:admin", "own_judgement")

    # --- POST: the path decision only.  Each handler keeps its own credential, body and framing checks; there is no query option.
    for path in ("/api/v1/sign-in", "/api/v1/sign-out", "/api/v1/step-up"):
        rows.append(_row("POST", path, "credential", _NETWORK, "own", OWN_CHECK, "credential_post"))
    for path, handler in (("/api/v1/sign-in/oidc/test", "oidc_test_post"), ("/api/v1/skills/adapt", "skill_adapt_post"), ("/api/v1/keys/control", "keys_control_post")):
        rows.append(_row("POST", path, "data", _SOCKET, "own", OWN_CHECK, handler))
    rows.append(_row("POST", DOCUMENTS_PATH, "data", SIGNED_IN, "own", OWN_CHECK, "document_post"))
    rows.append(_row("POST", DOCS_ADD_PATH, "data", SIGNED_IN, "own", OWN_CHECK, "docs_add_post"))
    rows.append(_row("POST", UPLOADS_PATH, "data", SIGNED_IN, "own", OWN_CHECK, "uploads_post"))
    rows.append(_row("POST", INTENTS_PATH, "data", SIGNED_IN, "own", OWN_CHECK, "intents_post"))
    rows.append(_row("POST", PREVIEW_PATH, "data", SIGNED_IN, "own", OWN_CHECK, "admin_preview_post"))      # POSTM2-P12-08d: the GET preview's twin for params too long for an address (read-only, the same authority)
    rows.append(_row("POST", PREVIEW_PATH, "data", _EMERGENCY, "emergency_session", OWN_CHECK, "emergency_post"))
    rows.append(_row("POST", EMERGENCY_SIGN_IN_PATH, "credential", _EMERGENCY, "emergency_guard", OWN_CHECK, "emergency_post"))
    rows.append(_row("POST", INTENTS_PATH, "data", _EMERGENCY, "emergency_session", OWN_CHECK, "emergency_post"))
    rows.append(_row("POST", "/api/v1/step-up", "data", _EMERGENCY, "emergency_session", OWN_CHECK, "emergency_post"))      # R-b1b-R2 S2: answers every step-up with the workstation command or a plain refusal; it never issues a proof
    rows.append(_row("POST", EMERGENCY_LINK_PATH, "credential", _NETWORK, "own", OWN_CHECK, "credential_post"))
    rows.append(_row("POST", EMERGENCY_LINK_PATH, "credential", _EMERGENCY, "emergency_guard", OWN_CHECK, "emergency_post"))
    return tuple(rows)


ROUTES: tuple[Route, ...] = _build()


def build_index() -> tuple[dict[tuple[str, str, str], Route], dict[tuple[str, str], tuple[Route, ...]]]:
    exact: dict[tuple[str, str, str], Route] = {}
    regex_rows: dict[tuple[str, str], list[Route]] = {}
    seen: set[tuple[str, str, str]] = set()
    for row in ROUTES:
        for shape in row.shapes:
            identity = (row.method, row.pattern, shape)
            if identity in seen:
                raise ValueError(f"route table: {row.method} {row.pattern} is declared twice for {shape}")
            seen.add(identity)
            if row.regex is None:
                exact[identity] = row
            else:
                regex_rows.setdefault((row.method, shape), []).append(row)
    return exact, {key: tuple(rows) for key, rows in regex_rows.items()}


_EXACT, _REGEX = build_index()


def lookup(method: str, path: str, shape: str) -> Route | None:
    """The row that serves ``method`` ``path`` (already normalised: no query, no trailing slash) on ``shape``, or None.  Exact rows first, then regular expressions in table order."""
    row = _EXACT.get((method, path, shape))
    if row is not None:
        return row
    for candidate in _REGEX.get((method, shape), ()):
        if candidate.regex is not None and candidate.regex.fullmatch(path) is not None:
            return candidate
    return None


def _pre_credential() -> dict[str, tuple[frozenset[str], tuple[re.Pattern[str], ...]]]:
    """Per shape, what a GET may open before any credential is looked at: a frozenset of exact paths and the page regular expressions.  No data row is ever in it."""
    index = {}
    for shape in SHAPES:
        rows = [row for row in ROUTES if row.method == "GET" and row.floor == "none" and shape in row.shapes]
        index[shape] = (frozenset(row.pattern for row in rows if row.regex is None), tuple(row.regex for row in rows if row.regex is not None))
    return index


PRE_CREDENTIAL = _pre_credential()


def needs_no_credential(path: str, shape: str) -> bool:
    """True when a GET of the normalised ``path`` on ``shape`` is decided before the credential is read."""
    paths, patterns = PRE_CREDENTIAL[shape]
    return path in paths or any(pattern.fullmatch(path) is not None for pattern in patterns)


# --- FC-37.5b: what each page asks for.  ``PAGE_READS`` is keyed by the page's body name (the constants of ``service.py``); a page's scripts are its own, ``shell.js`` and ``sidebar.js``
# (the sign-in page has only its own; ``theme.js`` reads nothing and is left out).  Each read is the literal as written in the script (a prefix before a concatenation stands for every
# route it builds, one entry each), its method, and an example path.  A test reads the scripts and the template and fails when this table and they disagree.
@dataclass(frozen=True)
class PageRead:
    literal: str
    method: str
    example: str


def _g(literal: str, example: str | None = None) -> PageRead:
    return PageRead(literal, "GET", example or literal)


def _p(literal: str) -> PageRead:
    return PageRead(literal, "POST", literal)


_ID = "pj-0123456789abcdef"
_REQUEST = "rq-0123456789abcdef"
_ADAPTER = "orbit-planner-v1"
_CONNECTION = "tools-one"
_PRECONDITION = _g("/api/v1/intents/precondition?type=", "/api/v1/intents/precondition?type=task.cancel&target=T1")
_PREVIEW = _g("/api/v1/admin/preview?type=", "/api/v1/admin/preview?type=task.cancel&target=T1&params=%7B%7D")
_SESSION = _g("/api/v1/session")

SCRIPT_READS: dict[str, tuple[PageRead, ...]] = {
    "shell.js": (_g("/api/v1/health-summary"), _p("/api/v1/intents"), _PRECONDITION, _SESSION),
    "sidebar.js": (_g("/api/v1/decisions?state=PENDING&limit=100"), _p("/api/v1/sign-out"), _g("/api/v1/ui-layouts?page=sidebar-folders"),
                   _g("/api/v1/requests?waiting=review"), _g("/api/v1/work-projects/", f"/api/v1/work-projects/{_ID}"), _g("/api/v1/work-projects?limit=", "/api/v1/work-projects?limit=50"),
                   _g("/api/v1/work-projects?state=deleted&limit=", "/api/v1/work-projects?state=deleted&limit=50")),
    "account.js": (_g("/api/v1/account"), _PRECONDITION, _g("/api/v1/preferences"), _p("/api/v1/sign-out")),
    "admin.js": (_g("/api/v1/admin/emergency/state"), _g("/api/v1/admin/overview"), _PREVIEW, _p("/api/v1/admin/preview"), _p("/api/v1/intents"), _SESSION, _p("/api/v1/admin/emergency/sign-in"), _p("/api/v1/uploads"),
                 _g("/api/v1/fleet?limit=50"), _g("/api/v1/fleet-requalify?agent_tool=1"), _g("/api/v1/job-lists"),
                 _g("/api/v1/admin/connections/", f"/api/v1/admin/connections/{_CONNECTION}/tools"), _g("/api/v1/adapters"), _g("/api/v1/adapters/", f"/api/v1/adapters/{_ADAPTER}/enable-plan"), _g("/api/v1/adapters/", f"/api/v1/adapters/{_ADAPTER}/restart-plan"),_g("/api/v1/intents/precondition?type=adapter.disable&target=", f"/api/v1/intents/precondition?type=adapter.disable&target={_ADAPTER}"), _g("/api/v1/account"), _p("/api/v1/step-up")),      # PX-1f-3: the Adapters card (the list, the enable plan, the disable precondition, the account's factors, the step-up). AK2b: the job lists for the Admin card. FC-48g2: Admin also asks for the agent tool state. FC-43d2b: the Admin Fleet and qualification card makes these two reads for fleet.js
    "agent-map.js": (_g("/api/v1/agent-map?", "/api/v1/agent-map?filter=all"), _g("/api/v1/capabilities/projects"), _g("/api/v1/tasks/", "/api/v1/tasks/T1/capabilities"),
                     _g("/api/v1/ui-layouts?", "/api/v1/ui-layouts?page=agent-map"), _g("/api/v1/account"), _p("/api/v1/step-up")),      # R23-HIGH-RISK-HOLD: an administrator's Release plan asks the account's factors and earns the step-up proof (purpose plan.release_high_risk)
    "review.js": (_g("/api/v1/requests?waiting=review"), _p("/api/v1/intents"), _PRECONDITION, _SESSION, _g("/api/v1/requests/", f"/api/v1/requests/{_REQUEST}/review"), _g("/api/v1/requests/", f"/api/v1/requests/{_REQUEST}/diff?task=T1"),
                  _g("/api/v1/tasks/", "/api/v1/tasks/T1/publication-plan?ref=refs/heads/example&expected_ref_sha=ABSENT"), _g("/api/v1/account"), _p("/api/v1/step-up")),      # PX-1g-2: the publication plan read, the account's factors and the step-up
    "sign-in.js": (_p("/api/v1/sign-in"), _p("/api/v1/sign-in/emergency-link"), _g("/api/v1/sign-in/oidc/start"), _g("/api/v1/sign-in/oidc/start?check=true")),
    "skills.js": (_g("/api/v1/account"), _PREVIEW, _g("/api/v1/keys/names"), _g("/api/v1/skills/offers"), _g("/api/v1/skills/registry"), _g("/api/v1/repositories?limit=50"), _p("/api/v1/step-up"), _p("/api/v1/uploads")),
    "status.js": (_PREVIEW, _g("/api/v1/admin/preview?type=jobs.qualify&target=", "/api/v1/admin/preview?type=jobs.qualify&target=c1"), _g("/api/v1/capacity?limit=50"),
                  _g("/api/v1/dashboard?limit=50"), _g("/api/v1/decisions?state=PENDING&limit=1"), _g("/api/v1/fleet?limit=50"), _g("/api/v1/fleet-requalify"), _g("/api/v1/job-lists"),
                  _g("/api/v1/tasks/", "/api/v1/tasks/T1"), _g("/api/v1/timeline?limit=100"), _g("/api/v1/timeline?log=", "/api/v1/timeline?log=x&limit=25")),
    "docs.js": (_g("/api/v1/docs"), _g("/api/v1/docs/", "/api/v1/docs/sign-in"), _g("/api/v1/docs-sync/last"), _p("/api/v1/docs")),      # FC-40.1b3a: the index, then one document. FC-40.1h: intents and preconditions go through shell.js
    "environments.js": (_g("/api/v1/environments?limit=50"), _g("/api/v1/environments/", "/api/v1/environments/execution-0123456789abcdef?limit=100"), _g("/api/v1/environments/repositories"), _SESSION, _g("/api/v1/account"),
                        _PRECONDITION, _p("/api/v1/step-up")),      # FC-PX-9 W3 (intents go through shell.js, which holds that row): the list, one execution, the registered repositories; draft, edit, confirm, queue and start are intents; confirm steps up
    "fleet.js": (),      # FC-43d2a: draws what the page hands it; the page makes the reads
    "dashboard.js": (
        _g("/api/v1/account"), _p("/api/v1/step-up"),      # PX-1i-2: Finalize this result asks the account's factors and earns the step-up proof (purpose task.finalize_candidate)
        _p("/api/v1/intents"), _PRECONDITION, _g("/api/v1/intents/precondition?type=decision.answer&target=", "/api/v1/intents/precondition?type=decision.answer&target=D1"),
        _SESSION, _g("/api/v1/folders/check?path=", "/api/v1/folders/check?path=nothing"), _g("/api/v1/projects/add-plan?path=", "/api/v1/projects/add-plan?path=nothing"), _PREVIEW, _g("/api/v1/repositories?limit=50"),
        _g("/api/v1/admin/preview?type=cloud.grant&target=cloud&params=", "/api/v1/admin/preview?type=cloud.grant&target=cloud&params=%7B%7D"),      # the sheet's cloud tick previews the grant after an add
        _p("/api/v1/documents"), _g("/api/v1/documents/", "/api/v1/documents/doc-0123456789abcdef"), _g("/api/v1/attempts/", "/api/v1/attempts/attempt-1/activity?after=1"),
        _g("/api/v1/capabilities?limit=50"), _g("/api/v1/capabilities/projects"), _g("/api/v1/capabilities/deployment"), _g("/api/v1/tasks/", "/api/v1/tasks/T1/capabilities"), _g("/api/v1/tasks/", "/api/v1/tasks/T1/diff"),
        _g("/api/v1/requests/", f"/api/v1/requests/{_REQUEST}"), _g("/api/v1/requests"), _g("/api/v1/requests?cleared=1"), _g("/api/v1/attention"), _g("/api/v1/preferences"),
        _g("/api/v1/decisions?work_project_id=", f"/api/v1/decisions?work_project_id={_ID}&limit=100"),
        _g("/api/v1/work-plans/", "/api/v1/work-plans/wp-0123456789abcdef"),      # RC-ANSWER-IN-THREAD (issue 182): the Confirm card reads the plan it confirms
        _g("/api/v1/work-projects/", f"/api/v1/work-projects/{_ID}"), _g("/api/v1/work-projects/", f"/api/v1/work-projects/{_ID}/instructions"),
        _g("/api/v1/work-projects/", f"/api/v1/work-projects/{_ID}/grants"), _g("/api/v1/work-projects/", f"/api/v1/work-projects/{_ID}/messages?limit=50"),
        _g("/api/v1/work-projects/", f"/api/v1/work-projects/{_ID}/messages/search?q=x&limit=50"), _g("/api/v1/work-projects/", f"/api/v1/work-projects/{_ID}/activity")),
}
OWN_SCRIPT = {"DASHBOARD": "dashboard.js", "STATUS": "status.js", "ADMIN": "admin.js", "ACCOUNT_PAGE": "account.js", "SKILLS_PAGE": "skills.js", "DOCS_PAGE": "docs.js", "ENVIRONMENTS_PAGE": "environments.js",
               "AGENT_MAP": "agent-map.js", "REVIEW": "review.js", "SIGN_IN_PAGE": "sign-in.js"}


@dataclass(frozen=True)
class PageReads:
    scripts: tuple[str, ...]
    reads: tuple[PageRead, ...]


def _page_reads(name: str) -> PageReads:
    own = OWN_SCRIPT[name]
    scripts = (own,) if name == "SIGN_IN_PAGE" else (own, "shell.js", "sidebar.js")
    if name in ("STATUS", "ADMIN"):
        scripts += ("fleet.js",)      # FC-43d2a/b: the Status and Admin pages draw the fleet panel with fleet.js (it makes no reads)
    reads = tuple(dict.fromkeys(read for script in scripts for read in SCRIPT_READS[script]))
    return PageReads(scripts, reads)


PAGE_READS: dict[str, PageReads] = {name: _page_reads(name) for name in OWN_SCRIPT}

# (page, shape, route, reason): a read that the page makes where its route is not served, and why that is right.  `route` is the read's literal.
#   signal           the page asks the session probe first and does not make the read when the controller says there is no sign-in here;
#   behind_sign_in   the read is made only after a sign-in, so a listener with no sign-in never reaches it;
#   no_browser       the shape has no browser (the control socket): the page is served there, and a person does not open it;
#   emergency_only   the route is served only on the listener that has the emergency administrator, never on a signed-in shape.
def _not_asked(pages: tuple[str, ...], shapes: tuple[str, ...], reasons: dict[str, str]) -> tuple[tuple[str, str, str, str], ...]:
    return tuple((page, shape, route, reason) for page in pages for shape in shapes for route, reason in reasons.items())


_SIGNED_IN_PAGES = ("DASHBOARD", "STATUS", "ADMIN", "ACCOUNT_PAGE", "SKILLS_PAGE", "DOCS_PAGE", "AGENT_MAP", "REVIEW", "ENVIRONMENTS_PAGE")
# What the shell and the sidebar make on a page: the session probe is the signal itself, and the sidebar and the Status page stay quiet once it says there is no sign-in.
_NO_SIGN_IN_SHELL = {
    "/api/v1/session": "signal", "/api/v1/intents/precondition?type=task.cancel&target=T1": "behind_sign_in", "/api/v1/decisions?state=PENDING&limit=100": "signal",
    "/api/v1/sign-out": "behind_sign_in", "/api/v1/ui-layouts?page=sidebar-folders": "signal", f"/api/v1/work-projects/{_ID}": "signal",
    "/api/v1/requests?waiting=review": "behind_sign_in", "/api/v1/work-projects?limit=50": "signal", "/api/v1/work-projects?state=deleted&limit=50": "signal"}
NOT_ASKED_HERE: tuple[tuple[str, str, str, str], ...] = (
    *_not_asked(("STATUS",), ("loopback", "loopback-emergency"), _NO_SIGN_IN_SHELL),
    *_not_asked(("ADMIN",), ("loopback-emergency",), _NO_SIGN_IN_SHELL),
    # FC-43d2b: the Admin fleet card's second read is an act read for a signed-in account; the emergency administrator is not one, so it is not served there (the card says it could not be read)
    *_not_asked(("ADMIN",), ("loopback-emergency",), {"/api/v1/fleet-requalify?agent_tool=1": "behind_sign_in", "/api/v1/job-lists": "behind_sign_in"}),
    # FC-UPLOAD-INTENT W2: the Settings card's file import stages the file for a person signed in with a password; the emergency administrator cannot upload, so the card makes no upload there
    *_not_asked(("ADMIN",), ("loopback-emergency",), {"/api/v1/uploads": "behind_sign_in"}),
    # PX-1f-3: the Adapters card reads for a signed-in administrator; the emergency administrator is refused by the controller, so the card makes none of these reads there (it says so)
    *_not_asked(("ADMIN",), ("loopback-emergency",), {"/api/v1/adapters": "behind_sign_in", f"/api/v1/adapters/{_ADAPTER}/enable-plan": "behind_sign_in", f"/api/v1/adapters/{_ADAPTER}/restart-plan": "behind_sign_in", "/api/v1/account": "behind_sign_in",
                                                       f"/api/v1/intents/precondition?type=adapter.disable&target={_ADAPTER}": "behind_sign_in"}),
    *_not_asked(("STATUS",), ("loopback", "loopback-emergency"), {"/api/v1/decisions?state=PENDING&limit=1": "signal", "/api/v1/fleet-requalify": "signal", "/api/v1/job-lists": "behind_sign_in"}),
    *_not_asked(("STATUS",), ("loopback",), {"/api/v1/admin/preview?type=task.cancel&target=T1&params=%7B%7D": "behind_sign_in",
                                              "/api/v1/admin/preview?type=jobs.qualify&target=c1": "behind_sign_in", "/api/v1/intents": "behind_sign_in"}),
    # the control socket has no browser; the emergency routes are served on the listener that has the emergency administrator, never on a signed-in shape
    *_not_asked(_SIGNED_IN_PAGES, ("socket",), {"/api/v1/sign-out": "no_browser"}),
    *_not_asked(("ADMIN",), ("socket", "network"), {"/api/v1/admin/emergency/sign-in": "emergency_only", "/api/v1/admin/emergency/state": "emergency_only"}),
    *_not_asked(("SKILLS_PAGE", "REVIEW", "ENVIRONMENTS_PAGE", "ADMIN", "DASHBOARD", "AGENT_MAP"), ("socket",), {"/api/v1/step-up": "no_browser"}),      # PX-1g-2: the Review page steps up for a publication approval; PX-1f-3: so does the Admin Adapters card
    *_not_asked(("SIGN_IN_PAGE",), ("socket",), {"/api/v1/sign-in": "no_browser", "/api/v1/sign-in/emergency-link": "no_browser", "/api/v1/sign-in/oidc/start": "no_browser", "/api/v1/sign-in/oidc/start?check=true": "no_browser"}),
)
