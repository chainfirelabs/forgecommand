"""Walking a job's ordered list of connections (Stage 17b.1, D-027, D-038; FR-44 keeps routing in a module the neutrality scan reads).

Each job (planner, reviewer, approval recommender, answerer) has an ordered list of connections, empty until an operator assigns it, that implicitly ends with "ask a person".
For one call the router walks the list from the top:

* an entry is **skipped**, with the reason recorded and no call made, when it is not ready (not qualified for the job, qualified for another model, expired, unreadable), when
  the caller's gate refuses it (a cloud route the project may not use right now, an operating-policy allowlist, a self-review), or when it is a reviewer or advisor whose identity
  matches the executor's;
* it **falls through** to the next entry only when the entry is unavailable: not running, out of quota or rate limited, timed out, a transport error, or an answer that failed its
  schema after the adapter's own retry.  A valid answer is never second-guessed: a reviewer that says REWORK, a recommender that says reject, a planner that asks a question are all
  final answers;
* high- and critical-risk planning uses only the first entry that is not skipped and never falls through;
* when the list is used up the call ends with ``NoRoute``: a plain message that a person has to act, naming every entry and why it was not used.

Nothing here names a provider, a model or a tool.  The route evidence (which entry answered, at which position, whether it is a cloud route, every skipped entry and why) is carried in
the ``Trace`` that every outcome and every ``NoRoute`` holds, for the caller to record.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

from .failure_detail import clean_detail, plan_check_of
from .review_policy import same_model_identity_text
from .structured_agents import (
    MAX_PLAN_TASKS, PlannerRequest, ReviewRequest, StructuredAgentError, StructuredAgentMalformed, StructuredAgentUnavailable,
)

Refusal = tuple[str, str]   # (stable code, plain words) for an entry that is not used
EntryCheck = Callable[["RouteEntry"], "Refusal | None"]
JOBS_SHOW = "forgecommand jobs show"
HIGH_RISK = frozenset({"HIGH", "CRITICAL"})

# Stable codes recorded with a skipped entry.
NOT_QUALIFIED = "NOT_QUALIFIED"
STALE_IDENTITY = "STALE_IDENTITY"
EXPIRED = "EXPIRED"
CLOUD_NOT_ALLOWED = "CLOUD_NOT_ALLOWED"
POLICY_ALLOWLIST = "POLICY_ALLOWLIST"
SELF_REVIEW = "SELF_REVIEW"
UNKNOWN_CONNECTION = "UNKNOWN_CONNECTION"
IDENTITY_UNREADABLE = "IDENTITY_UNREADABLE"
KEY_REFUSED = "KEY_REFUSED"            # a hosted entry whose stored key the provider refused (Stage 17b.2): unavailable until a new version of the key is in place
KEY_NOT_USABLE = "KEY_NOT_USABLE"      # a hosted entry whose stored key does not exist or may not be sent to the entry's host
KEY_UNREADABLE = "KEY_UNREADABLE"      # the state of the stored key could not be read at all: nothing is known about whether it may be used
# Skips that end a high-risk walk instead of moving on: the entry cannot be identified, so nothing is known about whether it is the one that was qualified.  (A skip that is a
# policy, a boundary or a durable qualification verdict is a skip: the next entry is the first usable one.)
STOPS_FIRST_ONLY = frozenset({IDENTITY_UNREADABLE, UNKNOWN_CONNECTION, KEY_UNREADABLE})
LOCAL_ONLY = "LOCAL_ONLY"
PICTURES = "PICTURES"


# The fixed failure categories of an agent command-line tool run (agent_tools.FAILURE_HINTS holds the words for each); only these are kept in the route evidence.
FAILURE_CATEGORIES = frozenset({"RATE_LIMITED", "REJECTED_FORMAT", "REJECTED_SETTINGS", "SIGNED_OUT", "MODEL_UNKNOWN", "NETWORK", "EXITED", "TIMED_OUT", "NOT_STARTED"})


@dataclass(frozen=True)
class RouteEntry:
    """One connection of a job list, ready to be asked.  ``adapter`` does the job; ``ready`` (set by the controller for real entries) says why it may not be used."""

    position: int
    connection_id: str
    kind: str
    cloud: bool
    identity: str
    adapter: Any
    label: str = ""
    dimensions: Mapping[str, str | None] = field(default_factory=dict)   # provider / model / runtime / machine, for the operating profile's allowlists (FR-18)
    ready: EntryCheck | None = None
    connection: Mapping[str, Any] = field(default_factory=dict)

    @property
    def named(self) -> str:
        return f"{self.label or self.connection_id} ({self.connection_id})"


@dataclass(frozen=True)
class SkippedEntry:
    position: int
    connection_id: str
    code: str
    words: str
    retry_after: int | None = None     # seconds a rate-limited provider asked us to wait (Stage 17b.2); recorded with the evidence, never acted on by the walk
    category: str | None = None        # F-083: a fixed failure category of an agent command-line tool run (never the tool's own words)
    exit_status: int | None = None     # F-083: the tool's exit status (negative: stopped by that signal)
    detail: Mapping[str, Any] | None = None   # issue 189: exit code, redacted error tail, answer length and plan check (failure_detail), never the request text

    def to_object(self) -> dict[str, Any]:
        out: dict[str, Any] = {"position": self.position, "connection_id": self.connection_id, "reason_code": self.code, "reason": self.words[:300]}
        if self.retry_after is not None:
            out["retry_after_seconds"] = self.retry_after
        if self.category is not None:
            out["failure_category"] = self.category
        if self.exit_status is not None:
            out["exit_status"] = self.exit_status
        if self.detail:
            out["detail"] = dict(self.detail)
        return out


@dataclass
class Trace:
    """What one walk of a list did: the list it used, who was skipped or unavailable, and who answered."""

    job: str
    list_digest: str
    entries: int
    skipped: list[SkippedEntry] = field(default_factory=list)
    unavailable: list[SkippedEntry] = field(default_factory=list)
    used: RouteEntry | None = None

    def key_used(self) -> tuple[str, str] | None:
        """The stored key (name, version id) a hosted entry used for the call that answered; ``None`` for every other kind of entry.  Never a value."""
        value = getattr(getattr(self.used, "adapter", None), "key_used", None)
        return value if isinstance(value, tuple) and len(value) == 2 and all(isinstance(item, str) for item in value) else None

    def evidence(self) -> dict[str, Any]:
        used = self.used
        key = self.key_used()
        out = {"job": self.job, "outcome": "USED" if used is not None else "NO_ROUTE", "list_digest": self.list_digest,
               "connection_id": None if used is None else used.connection_id, "list_position": None if used is None else used.position,
               "cloud_route": None if used is None else bool(used.cloud),
               "skipped": [item.to_object() for item in self.skipped], "unavailable": [item.to_object() for item in self.unavailable]}
        if key is not None:
            out["key"] = {"name": key[0], "version": key[1]}
        return out

    def reasons(self) -> list[str]:
        return [f"{item.connection_id}: {item.words}" for item in [*self.skipped, *self.unavailable]]


@dataclass(frozen=True)
class RouteOutcome:
    value: Any
    entry: RouteEntry
    trace: Trace


NO_ROUTE_WORDS = {
    "planner": ("No planner could plan this", "The request was not planned because no planner is connected or usable."),
    "reviewer": ("No reviewer could review this", "A person must review the work."),
    "approval_recommender": ("No recommendation", "You decide without advice."),
    "answerer": ("No answerer could answer this", "You are asked to choose whether it is a question or work."),
}
FIX_WORDS = {
    "planner": "Assign or qualify one: `forgecommand jobs show`, then (example: forgecommand jobs assign planner local-one) or (example: forgecommand jobs qualify tool-one planner).",
    "reviewer": "Assign or qualify one: `forgecommand jobs show`, then (example: forgecommand jobs assign reviewer local-one) or (example: forgecommand jobs qualify tool-one reviewer).",
    "approval_recommender": "To get advice, assign and qualify one: `forgecommand jobs show`, then (example: forgecommand jobs assign approval_recommender tool-one).",
    "answerer": "Assign or qualify one: `forgecommand jobs show`, then (example: forgecommand jobs assign answerer local-one) or (example: forgecommand jobs qualify tool-one answerer).",
}


def planner_unassigned_words(endpoint_ids: Sequence[str]) -> tuple[str, str]:
    """The reason and the first command status and doctor give when the planner list is empty although the active Fleet holds a qualified planner role.

    It shares its head and its example connection name with the refusal ``NoRoute`` raises for the same cause."""
    head = NO_ROUTE_WORDS["planner"][0]
    endpoint = endpoint_ids[0] if endpoint_ids else "ENDPOINT"
    names = ", ".join(endpoint_ids) if endpoint_ids else "an endpoint"
    reason = (f"{head}: no planner is assigned, so the first request would be refused (NO_PLANNER). The active Fleet holds a qualified planner role on {names}, "
              "but no model connection uses it yet. After adding one, assign it: forgecommand jobs assign planner local-one.")
    return reason, f"forgecommand models add local-one --kind local-model --endpoint {endpoint}"


_WHAT_IT_GIVES = {"planner": "a plan", "reviewer": "a review", "approval_recommender": "a recommendation", "answerer": "an answer"}
_WHO = {"planner": "planner", "reviewer": "reviewer", "approval_recommender": "adviser", "answerer": "answerer"}
CHECK_WORDS = {
    "PLAN_TOO_MANY_TASKS": f"made a plan with more than {MAX_PLAN_TASKS} steps, which is too big for one plan",
    "REQUEST_TOO_LONG": "was not started, because the request is longer than a planner tool reads (16384 characters)",
    "PLAN_SHAPE_INVALID": "answered with a plan in a shape ForgeCommand cannot read",
    "TASK_BRIEF_INVALID": "answered with a plan whose task brief cannot be used",
    "IDENTITY_BINDING_INVALID": "answered with a plan for a different project or version than this request",
    "TOOL_ROLE_VIOLATION": "answered with a plan that asks for a tool or role a planner may not use",
    "USER_BOUNDS_VIOLATION": "answered with a plan that goes outside the files or checks this request set",
}
TOO_BIG = "PLAN_TOO_MANY_TASKS"
HIGH_RISK_STOP_WORDS = ("High and critical risk work is planned by the first usable {who} only, so the {who}s after it were not asked. "
                        "That keeps one plan for a person to check.")
HELP_WORDS = "The Ask for work guide, under \"Why planning failed\", lists what to do next."
SPLIT_WORDS = "Split the request into smaller requests and send them one at a time."
MAX_TRIED_WORDS = 900


def _last_words(detail: Mapping[str, Any], limit: int = 100) -> str:
    """The last non-empty line of the redacted error output, whole words only, for one sentence."""
    lines = [line.strip() for line in str(detail.get("error_tail") or "").splitlines() if line.strip()]
    if not lines:
        return ""
    last = " ".join(lines[-1].split())
    if len(last) > limit:
        last = last[:limit].rsplit(" ", 1)[0].rstrip(".,;:") + " ..."
    return last.replace('"', "'")


_CONTROLLER_REFUSALS = frozenset({
    "the group planning request names no repositories",
    "clarification questions are invalid or exceed bounds",
    "a group answer must contain questions or members",
    "the group answer is larger than the bound for the whole set",
    "a group answer must give a plan for at least one of the group's repositories",
    "a member of a group answer must have exactly repository_id, task_brief and plan_spec",
    "the plans have no steps",
    "the group answer's JSON arrays are not readable",
    "the group answer needs one task brief and one plan spec for each member",
    "each plan spec of a group answer must name its own repository once",
    "each task brief of a group answer must name a repository that has a plan spec",
})
# Refusals whose fixed words echo a name from the answer: the name is dropped and the fixed words kept.
_CONTROLLER_REFUSAL_PATTERNS = (
    (re.compile(r"^the answer names .{0,200}, which is not one of the group's repositories$", re.S), "the answer names a repository that is not one of the group's repositories"),
    (re.compile(r"^.{0,200} is not one of the group's repositories$", re.S), "the answer names a repository that is not one of the group's repositories"),
    (re.compile(r"^the answer gives .{0,200} twice$", re.S), "the answer gives one repository twice"),
    (re.compile(r"^the plans have (\d{1,4}) steps in all, and a set of work may have at most (\d{1,4})$"), None),
    (re.compile(r"^a step of .{0,200} depends on a step of another repository \(.{0,200}\); steps of different repositories cannot depend on each other$", re.S),
     "a step depends on a step of another repository; steps of different repositories cannot depend on each other"),
)


def controller_refusal_words(words: str) -> str:
    """The controller's own fixed words for a group plan it refused, or "" for any other message.  Only these fixed sentences are shown (a name taken from the answer is dropped), never a tool's words."""
    text = " ".join(str(words or "").split())
    if text in _CONTROLLER_REFUSALS:
        return text
    for pattern, fixed in _CONTROLLER_REFUSAL_PATTERNS:
        found = pattern.fullmatch(text)
        if found:
            return fixed if fixed is not None else text
    return ""


def tried_sentence(job: str, item: SkippedEntry) -> str:
    """One plain sentence for one entry that was asked and failed: what happened, from the fixed words and the bounded detail kept with the evidence."""
    who, gives = _WHO[job], _WHAT_IT_GIVES[job]
    name = f"The {who} {item.connection_id}"
    detail = item.detail or {}
    check = detail.get("check")
    if job == "planner" and check in CHECK_WORDS:
        return f"{name} {CHECK_WORDS[check]}."
    if item.code == "StructuredAgentTimedOut" or item.category == "TIMED_OUT":
        return f"{name} ran out of time before it gave {gives}."
    if item.code == "StructuredAgentRateLimited" or item.category == "RATE_LIMITED":
        return f"{name} was rate limited or out of quota."
    exit_code = detail.get("exit_code", item.exit_status)
    if isinstance(exit_code, int) and exit_code != 0:
        said = _last_words(detail)
        return f"{name} stopped with exit code {exit_code}" + (f" and said \"{said}\"." if said else " and said nothing.")
    if job == "planner" and item.code == "StructuredAgentMalformed" and detail.get("output_chars") != 0:
        refusal = controller_refusal_words(item.words)
        if refusal:
            return f"{name} answered with a plan ForgeCommand refused: {refusal}."
    if item.code == "StructuredAgentMalformed" or check:
        silent = detail.get("output_chars") == 0
        return f"{name} " + ("printed nothing, so there was no " + gives.split(' ', 1)[1] + " to use." if silent else f"answered, but its answer was not {gives} ForgeCommand could use.")
    if item.code == "StructuredAgentConfiguration":
        return f"{name} rejected the settings it was given."
    words = " ".join(item.words.split()).rstrip(". ")
    if len(words) > 220:
        words = words[:220].rsplit(" ", 1)[0] + " ..."
    return f"{name} could not be used: {words}." if words else f"{name} did not answer."


def tried_words(job: str, trace: Trace, *, high_risk_stop: bool) -> str:
    """The words for a list that was walked and ended with entries that failed: one sentence for each, why the next entry was not asked, and the next step."""
    sentences = [tried_sentence(job, item) for item in trace.unavailable]
    skipped = [item for item in trace.skipped if item.code != CLOUD_NOT_ALLOWED]
    if skipped:
        sentences.append(f"Not asked: {'; '.join(f'{item.connection_id}: {item.words}' for item in skipped)}.")
    kept, size = [], 0
    for index, sentence in enumerate(sentences):
        if size + len(sentence) > MAX_TRIED_WORDS // 2 and kept:
            kept.append(f"{len(sentences) - index} more were tried and failed.")
            break
        kept.append(sentence)
        size += len(sentence) + 1
    text = " ".join(kept)
    if high_risk_stop and job == "planner":
        text += " " + HIGH_RISK_STOP_WORDS.format(who=_WHO[job])
    too_big = job == "planner" and any((item.detail or {}).get("check") in {TOO_BIG, "REQUEST_TOO_LONG"} for item in trace.unavailable)
    return f"{text} {SPLIT_WORDS + ' ' if too_big else ''}{HELP_WORDS}"


class NoRoute(StructuredAgentUnavailable):
    """The end of a list: nobody on it could be used, so a person has to act.  ``trace`` says why for every entry."""

    def __init__(self, job: str, trace: Trace, *, high_risk_stop: bool = False, entered_empty: bool = False) -> None:
        head, tail = NO_ROUTE_WORDS[job]
        if trace.unavailable and not entered_empty:
            # A connected entry was asked and failed: say what happened to each one, never that nothing is connected.
            super().__init__(f"{head}. {tried_words(job, trace, high_risk_stop=high_risk_stop)}")
            self.job, self.trace = job, trace
            return
        if entered_empty:
            reasons = f"no {job.replace('_', ' ')} is assigned"
        elif high_risk_stop:
            reasons = "high-risk work uses only the first usable entry and never falls through to the next; " + "; ".join(trace.reasons())
        else:
            reasons = "; ".join(trace.reasons()) or "nothing on the list could be used"
        super().__init__(f"{head}: {reasons.rstrip('. ')}. {tail} {FIX_WORDS[job]}")
        self.job, self.trace = job, trace

    @property
    def no_planner(self) -> bool:
        """True when a planner job ended with nobody to plan it for a reason other than cloud access (a request that only needs cloud access has its own fix).  A planner that was asked and failed
        is not "no planner": the person is told what happened to it instead."""
        return self.job == "planner" and not self.trace.unavailable and not any(item.code == CLOUD_NOT_ALLOWED for item in self.trace.skipped)


def list_digest(entries: Sequence[RouteEntry]) -> str:
    """The digest of the list actually used (the stored connections, in order), recorded with every call."""
    body = [{"id": entry.connection_id, "kind": entry.kind, **{key: value for key, value in dict(entry.connection).items() if key not in {"executable", "label", "id", "kind"}}} for entry in entries]
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _check_only(exc: BaseException) -> dict[str, Any] | None:
    """An answer the controller refused names its plan check in its fixed words (``[PLAN_SHAPE_INVALID]``): keep the name when nothing richer came with the error."""
    check = plan_check_of(str(exc)) if isinstance(exc, StructuredAgentMalformed) else None
    return {"check": check} if check else None


def walk(job: str, entries: Sequence[RouteEntry], call: Callable[[RouteEntry], Any], *, gate: EntryCheck | None = None, first_only: bool = False,
         extra: EntryCheck | None = None) -> RouteOutcome:
    """Try the entries in order.  See the module note for what skips an entry and what falls through; ``gate`` is read immediately before each entry (so a decision that
    changes between two entries is honoured by the second)."""
    trace = Trace(job, list_digest(entries), len(entries))
    if not entries:
        raise NoRoute(job, trace, entered_empty=True)
    for entry in entries:
        refusal = (entry.ready(entry) if entry.ready is not None else None) or (extra(entry) if extra is not None else None) or (gate(entry) if gate is not None else None)
        if refusal is not None:
            trace.skipped.append(SkippedEntry(entry.position, entry.connection_id, refusal[0], refusal[1]))
            if first_only and refusal[0] in STOPS_FIRST_ONLY:
                raise NoRoute(job, trace, high_risk_stop=True)
            continue
        try:
            value = call(entry)
        except StructuredAgentError as exc:
            wait = getattr(exc, "retry_after_seconds", None)
            category, status = getattr(exc, "failure_category", None), getattr(exc, "exit_status", None)
            trace.unavailable.append(SkippedEntry(entry.position, entry.connection_id, type(exc).__name__, str(exc), wait if isinstance(wait, int) and not isinstance(wait, bool) else None,
                                                  category if isinstance(category, str) and category in FAILURE_CATEGORIES else None,
                                                  status if isinstance(status, int) and not isinstance(status, bool) and -256 <= status <= 255 else None,
                                                  clean_detail(getattr(exc, "diagnostic", None)) or _check_only(exc)))
            if first_only:
                raise NoRoute(job, trace, high_risk_stop=True) from exc
            continue
        trace.used = entry
        return RouteOutcome(value, entry, trace)
    raise NoRoute(job, trace)


def self_review_refusal(entry: RouteEntry, executor_identity: str | None) -> Refusal | None:
    """A reviewer or advisor never judges its own work: an entry whose model is the executor's is skipped."""
    if executor_identity and same_model_identity_text(entry.identity, executor_identity):
        return (SELF_REVIEW, "this model did the work itself, so it may not review or advise on it")
    return None


class _Router:
    """Entries come from a list or from a function called for every walk, so a change to the stored lists applies to the next call."""

    job = ""

    def __init__(self, entries: Sequence[RouteEntry] | Callable[[], Sequence[RouteEntry]]):
        self._entries = entries

    def entries(self) -> list[RouteEntry]:
        return list(self._entries() if callable(self._entries) else self._entries)


class PlannerRouter(_Router):
    """Planning and steering through the planner list."""

    job = "planner"

    def complete(self, request: PlannerRequest, *, risk_class: str, gate: EntryCheck | None = None, call: Callable[[RouteEntry], Any] | None = None,
                 entries: Sequence[RouteEntry] | None = None) -> RouteOutcome:
        """Ask the planner list.  ``entries`` freezes a caller's already-inspected list for this planning attempt; the gate still runs immediately before every entry."""
        if risk_class not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise StructuredAgentMalformed("unknown planner risk class")
        return walk(self.job, self.entries() if entries is None else entries, call or (lambda entry: entry.adapter.complete(request)), gate=gate,
                    first_only=risk_class in HIGH_RISK)

    def steer(self, payload: Any, *, gate: EntryCheck | None = None, timeout_seconds: int | None = None) -> RouteOutcome:
        """Ask the planner list a steering question (Stage 17c).  An entry that cannot answer it is unavailable for it; the reply is the raw text for the caller to check."""
        def ask(entry: RouteEntry) -> str:
            method = getattr(entry.adapter, "steer", None)
            if not callable(method):
                raise StructuredAgentUnavailable("this planner cannot answer a steering question")
            reply = method(payload, timeout_seconds=timeout_seconds)
            if not isinstance(reply, str):
                raise StructuredAgentMalformed("the steering reply was not text")
            return reply
        return walk(self.job, self.entries(), ask, gate=gate)


class ReviewRouter(_Router):
    """Automated review (LOW and MEDIUM work only) through the reviewer list; a reviewer never approves its own execution."""

    job = "reviewer"

    def review(self, request: ReviewRequest, *, risk_class: str, gate: EntryCheck | None = None,
               request_for: Callable[[RouteEntry], ReviewRequest] | None = None) -> RouteOutcome:
        """``request_for`` gives each entry its own copy of the request (a cloud entry is given the one with secrets removed)."""
        if risk_class not in {"LOW", "MEDIUM"}:
            raise StructuredAgentUnavailable("automated review is limited to LOW/MEDIUM run plans")
        return walk(self.job, self.entries(), lambda entry: entry.adapter.review(request if request_for is None else request_for(entry)), gate=gate,
                    extra=lambda entry: self_review_refusal(entry, request.executor_model_identity))


class AdviceRouter(_Router):
    """Approval advice through the approval recommender list; an advisor never advises on its own work."""

    job = "approval_recommender"

    def advise(self, request: Mapping[str, Any], *, executor_identity: str | None, gate: EntryCheck | None = None) -> RouteOutcome:
        return walk(self.job, self.entries(), lambda entry: entry.adapter.advise(request), gate=gate, extra=lambda entry: self_review_refusal(entry, executor_identity))


class AnswerRouter(_Router):
    """The answerer: ``call`` is given each usable entry in turn (the answerer's calls differ: a free-text answer, a sort, a steering question)."""

    job = "answerer"

    def ask(self, call: Callable[[RouteEntry], Any], *, gate: EntryCheck | None = None) -> RouteOutcome:
        return walk(self.job, self.entries(), call, gate=gate)
