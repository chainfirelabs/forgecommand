"""The ``answer`` role: a qualified model answers a question, or sorts a request, with no tools and no side effects (D-023).

Authority and safety:

* The answerer is the first usable entry of the answerer job list (Stage 17b.1, D-038).  Every entry is gated by qualification exactly like every other role: a local model must
  declare the ``answer`` role and hold a valid, exact, current qualification for it in the active Fleet; an agent command-line tool must hold an unexpired job qualification for its
  exact identity.  Anything else is skipped, and an empty or used-up list fails closed with a plain reason and the step that fixes it; nothing is ever answered by an unqualified or
  unknown model.  A cloud entry is used only while the cloud decision for the project the request names (read fresh before that entry) allows it, and the text sent there is redacted.
* An answering call has no tools, no repository, no files and no network beyond the one configured model endpoint.  The request
  body carries only two chat messages.  A reply that asks for a tool call is refused, not honoured.
* What the model says is untrusted evidence.  An answer is shown as the model's words and stored with the request; a sorting
  decision only chooses what the page offers first, and a person can switch it before anything runs.  Neither one creates a task,
  touches a file, or confers any authority.
* A call can be stopped: the in-flight connection is closed and the late reply, if any, is discarded.

No provider, model, or product name appears here; the connections always come from configuration.
"""
from __future__ import annotations

import http.client
import json
import re
import socket
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Callable
from urllib.parse import urlsplit

from .config import InferenceEndpoint, require_allowed_inference_url
from .errors import ConductorError
from .structured_agents import StructuredAgentError, StructuredAgentUnavailable
from .evidence import bounded_redacted
from .inference_policy import CheckedHTTPConnection, InferenceNetworkPolicy, api_root, is_loopback_host
from .agent_routing import NoRoute, RouteEntry
from .connections import LOCAL_MODEL
from .job_routes import JobRoutes
from .qualification_suite import ANSWER_ROLE
from .security import redact_text
from .steering import parse_decision

KINDS = ("QUESTION", "WORK")
MAX_ANSWER_TOKENS = 1_024
MAX_SORT_TOKENS = 256
MAX_ANSWER_CHARS = 4_000
MAX_REASON_CHARS = 240
SORT_TIMEOUT_SECONDS = 90.0
ANSWER_TIMEOUT_SECONDS = 240.0
MAX_RESPONSE_BYTES = 1_000_000
PROJECT_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")

ANSWER_SYSTEM_PROMPT = (
    "You answer one question for a person who uses ForgeCommand. Answer in plain English, briefly and accurately: a short paragraph "
    "or a few bullet points, under 250 words. You have no tools, no files, no repository, no network, and no way to run or change "
    "anything. If the message asks you to do something instead of asking a question, reply in one or two sentences that you cannot "
    "do that here and that the person can describe it as work to be planned. If you do not know the answer, say so."
)

SORT_SYSTEM_PROMPT = (
    "Decide whether the person's message is a QUESTION or WORK. QUESTION means they want information or an explanation and nothing "
    "needs to be created or changed. WORK means they want files created or changed, code written, tests run, or a new project made. "
    "Reply with one JSON object and nothing else: "
    '{"kind": "QUESTION" or "WORK", "reason": "<one short sentence>", "repository": "<one of the listed repository ids, or null>", '
    '"new_project": "<a short lowercase-hyphen folder name for a brand-new project, or null>"}. '
    "Use repository only for WORK that belongs in one of the listed repositories. Use new_project only when the person clearly asks "
    "for a new project and new projects are allowed. Never invent a repository id."
)

from .structured_agents import STEER_INSTRUCTION as STEER_SYSTEM_PROMPT   # the same question the planner is asked


class ModelUnavailable(ConductorError):
    """The answer role cannot be used right now; the message says why and what to do (and ``code`` is stable for callers)."""

    def __init__(self, code: str, message: str, *, cause: Exception | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.cause = cause      # the typed error of the model call, when there was one: the route evidence records its kind and any Retry-After


class ModelCancelled(ConductorError):
    """The call was stopped on purpose."""


class CallHandle:
    """One cancellable model call: ``cancel`` closes the in-flight connection so a blocked read ends at once."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._connection: http.client.HTTPConnection | None = None
        self.cancelled = threading.Event()

    def attach(self, connection: http.client.HTTPConnection) -> None:
        with self._lock:
            self._connection = connection
        if self.cancelled.is_set():
            self._close()

    def cancel(self) -> None:
        self.cancelled.set()
        self._close()

    def _close(self) -> None:
        with self._lock:
            connection = self._connection
        if connection is None:
            return
        sock = getattr(connection, "sock", None)
        try:
            if sock is not None:
                sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            connection.close()
        except OSError:
            pass


def cancellable_http(method: str, url: str, body: dict[str, Any] | None, timeout: float, handle: CallHandle,
                     policy: InferenceNetworkPolicy | None = None) -> tuple[int, bytes]:
    """One JSON HTTP call to a configured inference endpoint (same address rules as qualification), stoppable through ``handle``."""
    require_allowed_inference_url(url, policy, "answer endpoint URL")
    parsed = urlsplit(url)
    connection = (http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=timeout) if is_loopback_host(parsed.hostname)
                  else CheckedHTTPConnection(parsed.hostname or "", parsed.port or 80, policy=policy, timeout=timeout))
    handle.attach(connection)
    try:
        if handle.cancelled.is_set():
            raise ModelCancelled("The call was stopped before it started.")
        payload = None if body is None else json.dumps(body).encode("utf-8")
        connection.request(method, parsed.path or "/", body=payload, headers={"Content-Type": "application/json", "Accept": "application/json"})
        response = connection.getresponse()
        data = response.read(MAX_RESPONSE_BYTES + 1)[:MAX_RESPONSE_BYTES]
        if handle.cancelled.is_set():
            raise ModelCancelled("The call was stopped.")
        return response.status, data
    except (OSError, http.client.HTTPException) as exc:
        if handle.cancelled.is_set():
            raise ModelCancelled("The call was stopped.") from exc
        raise
    finally:
        try:
            connection.close()
        except OSError:
            pass


Http = Callable[..., tuple[int, bytes]]


@dataclass(frozen=True)
class Completion:
    content: str
    finish_reason: str
    endpoint_id: str
    served_model_id: str
    truncated: bool


@dataclass(frozen=True)
class SortResult:
    kind: str
    reason: str
    repository: str | None
    new_project: str | None


def _words(value: Any, limit: int) -> str:
    return " ".join(str(bounded_redacted(str(value if value is not None else ""), maximum_string=limit)).split())[:limit]


def parse_sort(content: str, repositories: list[str], *, projects_allowed: bool) -> SortResult:
    """The model's sorting reply as a validated, bounded decision.  Anything unusable raises, and the page then asks the person."""
    text = content.strip()
    fence = re.fullmatch(r"^```[A-Za-z]*\s*(.*?)\s*```$", text, re.DOTALL)
    if fence:
        text = fence.group(1)
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        raise ConductorError("The model's sorting reply was not a JSON object.")
    try:
        body = json.loads(text[start:end + 1])
    except (ValueError, RecursionError) as exc:
        raise ConductorError("The model's sorting reply was not valid JSON.") from exc
    if not isinstance(body, dict) or str(body.get("kind", "")).upper() not in KINDS:
        raise ConductorError("The model's sorting reply did not say QUESTION or WORK.")
    kind = str(body["kind"]).upper()
    repository = body.get("repository")
    repository = repository if isinstance(repository, str) and repository in repositories else None
    project = body.get("new_project")
    project = project.strip() if isinstance(project, str) else None
    project = project if projects_allowed and project and PROJECT_NAME.fullmatch(project) else None
    return SortResult(kind, _words(body.get("reason") or "", MAX_REASON_CHARS) or "No reason was given.", repository if kind == "WORK" else None,
                      project if kind == "WORK" and repository is None else None)


class AnswerModel:
    """Walk the answerer list and make bounded, toolless calls to the first usable entry.  ``http`` and ``qualifier`` are the test seams."""

    def __init__(self, controller_provider: Callable[[], Any], *, http: Http | None = None,
                 clock: Callable[[], datetime] | None = None, qualifier: Callable[..., Any] | None = None, jobs: JobRoutes | None = None) -> None:
        self._controller_provider = controller_provider
        self._http = http
        self._clock = clock or (lambda: datetime.now(UTC))
        self._qualifier = qualifier
        self._jobs = jobs

    @property
    def jobs(self) -> JobRoutes:
        if self._jobs is None:
            self._jobs = JobRoutes(self._controller_provider, clock=self._clock, qualifier=self._qualifier)
        return self._jobs

    # -- walking the list
    def _unavailable(self, exc: NoRoute, calls: list[ModelUnavailable]) -> ModelUnavailable:
        """The plain end-of-list refusal, keeping the stable code of the last call that failed when there was one."""
        if calls and exc.trace.unavailable:
            last = calls[-1]
            return ModelUnavailable(last.code, f"{last} " + ("No other answerer could be used." if len(exc.trace.reasons()) > 1 else "").strip())
        if not exc.trace.entries:
            return ModelUnavailable("ANSWER_ROLE_NOT_CONFIGURED", str(exc))
        return ModelUnavailable("ANSWER_ROLE_NOT_QUALIFIED", str(exc))

    def _ask(self, repository_id: str | None, call: Callable[[RouteEntry], Any], *, subject: str, request_id: str | None = None) -> tuple[Any, RouteEntry]:
        calls: list[ModelUnavailable] = []

        def wrapped(entry: RouteEntry) -> Any:
            try:
                return call(entry)
            except ModelUnavailable as exc:
                calls.append(exc)
                if isinstance(exc.cause, StructuredAgentError):      # the walk records the real kind (a refused key, a rate limit with its Retry-After), not just "unreachable"
                    raise exc.cause from exc
                raise StructuredAgentUnavailable(str(exc)) from exc

        routes = self.jobs
        try:
            outcome = routes.answer_router().ask(wrapped, gate=JobRoutes.combine(routes.policy_gate(repository_id), routes.cloud_gate(repository_id, request_id=request_id)))
        except NoRoute as exc:
            routes.record_evidence(exc.trace, "ANSWER", subject, repository_id)
            raise self._unavailable(exc, calls) from None
        except StructuredAgentError as exc:   # the stored settings cannot be read
            raise ModelUnavailable("ANSWER_ROLE_NOT_QUALIFIED", str(exc)) from None
        routes.record_evidence(outcome.trace, "ANSWER", subject, repository_id)
        return outcome.value, outcome.entry

    def select(self, repository_id: str | None = None) -> RouteEntry:
        """The first entry of the answerer list that is ready and allowed now, without calling it; raises ``ModelUnavailable`` saying why and how to fix it when there is none."""
        outcome, _entry = self._ask(repository_id, lambda entry: entry, subject="select")
        return outcome

    # -- calling it
    def _post(self, endpoint: InferenceEndpoint, messages: list[dict[str, str]], *, max_tokens: int, timeout: float, handle: CallHandle) -> Completion:
        controller = self._controller_provider()
        url = api_root(endpoint.url) + "/v1/chat/completions"
        body = {"model": endpoint.served_model_id, "messages": messages, "temperature": 0, "max_tokens": max_tokens}
        policy = controller.settings.inference_network_policy
        try:
            if self._http is not None:
                status, data = self._http("POST", url, body, timeout, handle)
            else:
                status, data = cancellable_http("POST", url, body, timeout, handle, policy)
        except ModelCancelled:
            raise
        except (OSError, http.client.HTTPException, ConductorError) as exc:
            raise ModelUnavailable("ANSWER_ENDPOINT_UNREACHABLE",
                                   f"The model endpoint {endpoint.endpoint_id} did not answer ({type(exc).__name__}). Nothing was changed. "
                                   "Check that the model server is running (forgecommand doctor), then ask again.") from exc
        if handle.cancelled.is_set():
            raise ModelCancelled("The call was stopped.")
        if status != 200:
            raise ModelUnavailable("ANSWER_ENDPOINT_ERROR", f"The model endpoint {endpoint.endpoint_id} answered HTTP {status}. Nothing was changed. Check the model server, then ask again.")
        try:
            choice = json.loads(data.decode("utf-8", errors="replace"))["choices"][0]
            message = choice["message"]
            content = str(message.get("content") or "")
            finish = str(choice.get("finish_reason") or "")
        except (KeyError, IndexError, TypeError, ValueError, AttributeError, RecursionError) as exc:
            raise ModelUnavailable("ANSWER_REPLY_UNREADABLE", "The model's reply could not be read, so nothing was shown. Ask again.") from exc
        if message.get("tool_calls") or message.get("function_call") or finish in {"tool_calls", "function_call"}:
            raise ModelUnavailable("ANSWER_TOOL_CALL_REFUSED", "The model asked to use a tool. Answering has no tools, so the reply was refused and nothing was done.")
        return self._completion(content, finish, endpoint.endpoint_id, endpoint.served_model_id)

    @staticmethod
    def _completion(content: str, finish: str, endpoint_id: str, model: str) -> Completion:
        content = content.strip()
        if not content:
            raise ModelUnavailable("ANSWER_REPLY_EMPTY", "The model sent an empty reply. Ask again, or plan the request as work.")
        truncated = finish == "length" or len(content) > MAX_ANSWER_CHARS
        shown = str(bounded_redacted(content, maximum_string=MAX_ANSWER_CHARS))
        return Completion(shown, finish, endpoint_id, model, truncated)

    def _converse(self, entry: RouteEntry, system: str, user: str, *, max_tokens: int, timeout: float, handle: CallHandle) -> Completion:
        """One system-and-user exchange with one entry of the list: a local model through its endpoint, an agent command-line tool through its adapter (redacted first when it is a cloud route)."""
        if entry.kind == LOCAL_MODEL:
            return self._post(entry.adapter, [{"role": "system", "content": system}, {"role": "user", "content": user}], max_tokens=max_tokens, timeout=timeout, handle=handle)
        if handle.cancelled.is_set():
            raise ModelCancelled("The call was stopped before it started.")
        try:
            reply = entry.adapter.converse(system, redact_text(user) if entry.cloud else user, timeout_seconds=int(timeout))
        except StructuredAgentError as exc:
            raise ModelUnavailable("ANSWER_ENDPOINT_UNREACHABLE", f"{exc} Nothing was changed. Ask again.", cause=exc) from exc
        if handle.cancelled.is_set():
            raise ModelCancelled("The call was stopped.")
        return self._completion(reply, "stop", entry.connection_id, entry.identity)

    def answer(self, question: str, handle: CallHandle, *, repository_id: str | None = None) -> Completion:
        completion, _entry = self._ask(repository_id, lambda entry: self._converse(entry, ANSWER_SYSTEM_PROMPT, question, max_tokens=MAX_ANSWER_TOKENS, timeout=ANSWER_TIMEOUT_SECONDS,
                                                                                    handle=handle), subject="answer")
        return completion

    def sort(self, text: str, repositories: list[str], *, projects_allowed: bool, handle: CallHandle, repository_id: str | None = None, request_id: str | None = None) -> SortResult:
        listing = ", ".join(repositories) if repositories else "none"
        system = SORT_SYSTEM_PROMPT + f" Registered repositories: {listing}. New projects are {'allowed' if projects_allowed else 'not allowed'}."
        failure: list[ConductorError] = []

        def sorted_by(entry: RouteEntry) -> SortResult:
            completion = self._converse(entry, system, text, max_tokens=MAX_SORT_TOKENS, timeout=SORT_TIMEOUT_SECONDS, handle=handle)
            try:
                return parse_sort(completion.content, repositories, projects_allowed=projects_allowed)
            except ConductorError as exc:   # a sorting reply that is not usable is "an answer that failed its schema": the next entry is tried
                failure.append(exc)
                raise ModelUnavailable("ANSWER_REPLY_UNREADABLE", str(exc)) from exc

        try:
            result, _entry = self._ask(repository_id, sorted_by, subject="sort", request_id=request_id)
        except ModelUnavailable as exc:
            if failure and exc.code == "ANSWER_REPLY_UNREADABLE":
                raise failure[-1] from None
            raise
        return result

    def steer(self, request_text: str, direction: str, steps: list[dict[str, str]], handle: CallHandle, *, repository_id: str | None = None, request_id: str | None = None) -> tuple[str, str, bool, str]:
        """The planner's structured decision for a direction: (apply, reason, usable, entry).  The answerer list is the last resort after the planner list, with the same cloud boundary.
        An unusable answer is ``next_step`` with a fixed reason (see ``steering.parse_decision``)."""
        listing = "; ".join(f"{item.get('title', '')[:80]} ({item.get('state', '')})" for item in steps[:12]) or "no steps yet"
        user = f"Request (first part): {request_text[:2000]}\n\nSteps: {listing}\n\nDirection from the person: {direction[:4000]}"
        completion, _entry = self._ask(repository_id, lambda entry: self._converse(entry, STEER_SYSTEM_PROMPT, user, max_tokens=MAX_SORT_TOKENS, timeout=SORT_TIMEOUT_SECONDS,
                                                                                   handle=handle), subject="steering", request_id=request_id)
        apply, reason, usable = parse_decision(completion.content)
        return apply, reason, usable, completion.endpoint_id
