"""Hosted API adapters: the three request/response mappings and the transport (Stage 17b.2, D-027, D-038, D-040).

A connection of kind ``hosted-api`` names an ``api`` (the wire format), a ``base_url`` (https, a host name, no user name, query or fragment), a ``model``, the name of a stored key and
an optional ``effort``.  It is a cloud route by definition.  This module is the adapter implementation for those connections.  It owns the provider names (the table ``HOSTED_APIS`` and
the wire formats); nothing outside the adapter modules and configuration values names one.

Every call has the same safety shape:

* the key is read fresh from its source just before the call (``key_store``), and only for a host the key is bound to; the value lives in one local variable of the call that sends it;
* the request goes through ``https_client``: TLS with certificate and host-name checking, exactly the connection's host, no proxy, no redirect, a 10 second connect limit, a total
  limit for the whole call, a 1 MiB answer;
* request and answer bodies are never logged or kept; the answer is untrusted data, decoded and checked against the job's exact schema by the controller, never obeyed;
* an error body is never read or repeated: a status becomes a typed error with fixed words (429 rate limited, with any ``Retry-After`` kept as a number of seconds; 401 and 403 "the provider
  refused the stored key" - recorded against that key version so the entry stays unavailable until a new version is in place; other 4xx the request settings were rejected; 5xx and
  timeouts unavailable).

The same job adapters that the local models and the agent command-line tools have exist here (planner with steering, reviewer, approval recommender, answerer), built on the same prompt
builders and response checks.
"""
from __future__ import annotations

import json
import ssl
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence

from . import approval_advice as advice_module
from . import https_client as http
from .adapter_builtins import ANTHROPIC_MESSAGES_API as ANTHROPIC_MESSAGES, GOOGLE_GEMINI_API as GOOGLE_GEMINI, HOSTED_APIS, HOSTED_KIND, OPENAI_CHAT_API as OPENAI_CHAT, TOOL_MODEL_NAME
from .agent_tools import extract_json_object
from .key_store import KeyStore, KeyUnavailable, Secret
from .structured_agents import (
    REVIEW_RESPONSE_SCHEMA, STEER_RESPONSE_SCHEMA, PlannerRequest, ReviewRequest, StructuredAgentConfiguration,
    StructuredAgentError, StructuredAgentMalformed, StructuredAgentRateLimited, StructuredAgentTimedOut, StructuredAgentUnavailable, StructuredResult, StructuredReview,
    bounded_review_prompt, planning_contract, steer_prompt, structured_schema_for, validate_review_response, validate_structured_response,
)

MODEL_NAME = TOOL_MODEL_NAME
PLANNER_SECONDS = 240.0
REVIEWER_SECONDS = 240.0
ADVICE_SECONDS = 120.0
ANSWER_SECONDS = 120.0
PLANNER_TOKENS = 4096
REVIEW_TOKENS = 2048
ADVICE_TOKENS = 1024
ANSWER_TOKENS = 1024
STEER_TOKENS = 512
LIST_PAGE = 1000
ANTHROPIC_VERSION = "2023-06-01"


# ===================================================================================================== the connection
@dataclass(frozen=True)
class HostedSpec:
    api: str
    base_url: str
    model: str
    key: str
    effort: str | None = None
    connection_id: str = ""       # only for words in messages; never part of the identity

    @classmethod
    def from_connection(cls, connection: Mapping[str, Any]) -> "HostedSpec":
        return cls(str(connection["api"]), str(connection["base_url"]), str(connection["model"]), str(connection["key"]), connection.get("effort"), str(connection.get("id") or ""))

    @property
    def host(self) -> str:
        return str(urllib.parse.urlsplit(self.base_url).hostname or "").lower()

    @property
    def normalised_address(self) -> str:
        return normalised_base_url(self.base_url)

    @property
    def provider(self) -> str:
        """The provider fact an operating-profile allowlist matches: the API's provider only for the API's own official host; for any other host (a third party that speaks the same wire
        format, a gateway, a private endpoint) the host itself, so a profile that admits one provider does not admit another company's server."""
        info = HOSTED_APIS[self.api]
        return info.provider if self.host in info.official_hosts else f"hosted:{self.host}"

    @property
    def machine(self) -> str:
        """The machine fact an allowlist matches: a hosted API is never this machine."""
        return f"hosted:{self.host}"

    def identity(self) -> dict[str, Any]:
        """What a qualification is bound to: the kind, the API, the address (lower-case host, port and path without a trailing slash), the model and the effort.  Never the key (D-040), so a
        rotation does not disturb it."""
        return {"kind": HOSTED_KIND, "api": self.api, "host": self.host, "base_url": self.normalised_address, "model": self.model, "effort": self.effort}


def normalised_base_url(value: str) -> str:
    """An address in one spelling: https, lower-case host, the port only when it is not 443, the path without a trailing slash."""
    parts = urllib.parse.urlsplit(value.strip())
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    return f"https://{host}" + ("" if port in (None, 443) else f":{port}") + parts.path.rstrip("/")


# ===================================================================================================== wire mappings
def _url(spec: HostedSpec, path: str) -> str:
    return spec.base_url.rstrip("/") + path


def _headers(spec: HostedSpec, secret: Secret) -> dict[str, str]:
    if spec.api == OPENAI_CHAT:
        return {"Authorization": "Bearer " + secret.reveal()}
    if spec.api == ANTHROPIC_MESSAGES:
        return {"x-api-key": secret.reveal(), "anthropic-version": ANTHROPIC_VERSION}
    return {"x-goog-api-key": secret.reveal()}      # (a key is never put in a web address)


def request_for(spec: HostedSpec, system: str | None, user: str, *, json_mode: bool, max_tokens: int) -> tuple[str, dict[str, Any]]:
    """``(address, body)`` for one exchange."""
    if spec.api == OPENAI_CHAT:
        messages = ([{"role": "system", "content": system}] if system else []) + [{"role": "user", "content": user}]
        body: dict[str, Any] = {"model": spec.model, "messages": messages, "max_completion_tokens": max_tokens}
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        if spec.effort:
            body["reasoning_effort"] = spec.effort
        return _url(spec, "/chat/completions"), body
    if spec.api == ANTHROPIC_MESSAGES:
        body = {"model": spec.model, "max_tokens": max_tokens, "messages": [{"role": "user", "content": user}]}
        if system:
            body["system"] = system
        return _url(spec, "/v1/messages"), body
    body = {"contents": [{"role": "user", "parts": [{"text": user}]}], "generationConfig": {"maxOutputTokens": max_tokens, **({"responseMimeType": "application/json"} if json_mode else {})}}
    if system:
        body["systemInstruction"] = {"parts": [{"text": system}]}
    return _url(spec, "/v1beta/models/" + urllib.parse.quote(spec.model, safe="") + ":generateContent"), body


def text_from(spec: HostedSpec, body: Any, *, operation: str) -> str:
    """The model's words from an answer; anything else is ``StructuredAgentMalformed`` with fixed words (the answer is not repeated)."""
    try:
        if spec.api == OPENAI_CHAT:
            choice = body["choices"][0]
            message = choice["message"]
            if message.get("tool_calls") or message.get("function_call") or choice.get("finish_reason") in {"tool_calls", "function_call"}:
                raise StructuredAgentMalformed(f"The hosted API asked to use a tool ({operation}); the reply was refused and nothing was done.")
            reason, text = choice.get("finish_reason"), message.get("content")
            finished = reason == "stop"
        elif spec.api == ANTHROPIC_MESSAGES:
            blocks = body["content"]
            if any(isinstance(block, dict) and block.get("type") == "tool_use" for block in blocks):
                raise StructuredAgentMalformed(f"The hosted API asked to use a tool ({operation}); the reply was refused and nothing was done.")
            text = "".join(block["text"] for block in blocks if isinstance(block, dict) and block.get("type") == "text")
            finished = body.get("stop_reason") in {"end_turn", "stop_sequence"}
        else:
            candidate = body["candidates"][0]
            parts = candidate["content"]["parts"]
            if any(isinstance(part, dict) and "functionCall" in part for part in parts):
                raise StructuredAgentMalformed(f"The hosted API asked to use a tool ({operation}); the reply was refused and nothing was done.")
            text = "".join(part["text"] for part in parts if isinstance(part, dict) and isinstance(part.get("text"), str))
            finished = candidate.get("finishReason") == "STOP"
    except StructuredAgentMalformed:
        raise
    except (KeyError, IndexError, TypeError, AttributeError):
        raise StructuredAgentMalformed(f"The hosted API's reply could not be read ({operation}).") from None
    if not finished:
        raise StructuredAgentMalformed(f"The hosted API's reply was cut short or not completed ({operation}).")
    if not isinstance(text, str) or not text.strip():
        raise StructuredAgentMalformed(f"The hosted API sent an empty reply ({operation}).")
    return text


def list_request(spec: HostedSpec) -> str:
    if spec.api == OPENAI_CHAT:
        return _url(spec, "/models")
    if spec.api == ANTHROPIC_MESSAGES:
        return _url(spec, f"/v1/models?limit={LIST_PAGE}")
    return _url(spec, f"/v1beta/models?pageSize={LIST_PAGE}")


def listed_models(spec: HostedSpec, body: Any) -> set[str]:
    """The model names in a model-list answer (an unexpected shape is an empty list, never an error: the call itself was the proof)."""
    items = body.get("models") if spec.api == GOOGLE_GEMINI and isinstance(body, dict) else body.get("data") if isinstance(body, dict) else None
    names: set[str] = set()
    for item in items if isinstance(items, list) else []:
        if isinstance(item, dict):
            value = item.get("name") if spec.api == GOOGLE_GEMINI else item.get("id")
            if isinstance(value, str):
                names.add(value.removeprefix("models/"))
    return names


# ===================================================================================================== the runner
class RefusedKey(StructuredAgentConfiguration):
    """The provider refused the key (401 or 403).  ``key``/``version`` say which stored key version, so the refusal can be recorded and the entry stays unavailable."""

    def __init__(self, message: str, key: str, version: str) -> None:
        super().__init__(message)
        self.key, self.version = key, version


class CloudNotAsked(StructuredAgentUnavailable):
    """The cloud decision refused a request just before it would have been sent.  Its words are fixed (the host and the reason only), so they may be shown as they are."""


class HostedRateLimited(StructuredAgentRateLimited):
    def __init__(self, message: str, retry_after: int | None) -> None:
        super().__init__(message)
        self.retry_after_seconds = retry_after


def _failure(spec: HostedSpec, status: int, response: http.Response, key: str, version: str, operation: str) -> StructuredAgentError:
    where = f"The hosted API ({spec.api}) at {spec.host}"
    if status in {401, 403}:
        return RefusedKey(f"The provider refused the stored key `{key}` ({operation}). Replace it: forgecommand secrets rotate {key}", key, version)
    if status == 429:
        wait = http.seconds_from(response.headers.get("retry-after"))
        return HostedRateLimited(f"{where} was rate limited or out of quota ({operation})" + (f"; it asks for {wait} seconds before the next call" if wait is not None else "") + ".", wait)
    if status in {408, 409, 425} or status >= 500:
        return StructuredAgentUnavailable(f"{where} is not available right now (it answered with an error; {operation}).")
    return StructuredAgentConfiguration(f"{where} rejected the request settings (the model name, effort or address may be wrong; {operation}). Check the connection's settings: forgecommand models list")


def _transport_failure(spec: HostedSpec, exc: http.HttpsFailure, operation: str) -> StructuredAgentError:
    where = f"The hosted API ({spec.api}) at {spec.host}"
    if exc.kind == http.TIMEOUT:
        return StructuredAgentTimedOut(f"{where} did not answer in time ({operation}).")
    if exc.kind == http.CERTIFICATE:
        return StructuredAgentUnavailable(f"{where} was not used because its certificate was not accepted, so nothing was sent ({operation}). Check its address, or the certificate authority the service trusts.")
    if exc.kind == http.REDIRECT:
        return StructuredAgentUnavailable(f"{where} answered with a redirect, which is never followed, so the key was not sent anywhere else ({operation}). Check the connection's address.")
    if exc.kind == http.TOO_LARGE:
        return StructuredAgentMalformed(f"{where} sent an answer larger than the controller reads ({operation}).")
    return StructuredAgentUnavailable(f"{where} could not be reached ({operation}).")


class HostedRunner:
    """One connection's calls: read the key, send one request, check the status, hand back the model's words.  ``keys`` is the key store; ``context`` replaces the TLS settings (tests)."""

    def __init__(self, spec: HostedSpec, keys: KeyStore, *, context: ssl.SSLContext | None = None, sender: Callable[..., http.Response] | None = None,
                 cloud_check: Callable[[], str | None] | None = None) -> None:
        self.spec, self.keys = spec, keys
        self._cloud_check = cloud_check      # None = allowed, words = refused; absent means every send is refused (a hosted API is always cloud)
        self._context = context
        self._send = sender or http.request
        self.key_used: tuple[str, str] | None = None     # (key name, version id) of the call that answered, for the route evidence

    def _may_send(self) -> None:
        """The cloud decision, read immediately before each outbound request.  A refusal (or a check that cannot be read) sends nothing."""
        if self._cloud_check is None:
            words: str | None = "no cloud decision was given for this connection"
        else:
            try:
                words = self._cloud_check()
            except Exception:  # noqa: BLE001 - an unreadable decision is a refusal
                words = "the cloud settings could not be read"
        if words is not None:
            raise CloudNotAsked(f"The hosted API at {self.spec.host} was not asked: {words}.")

    def _tls(self) -> ssl.SSLContext:
        if self._context is None:
            try:
                self._context = http.tls_context(None)
            except http.HttpsFailure:
                raise StructuredAgentUnavailable(f"The hosted API at {self.spec.host} was not used: the certificate store could not be loaded.") from None
        return self._context

    def _secret(self, operation: str) -> tuple[Secret, str]:
        try:
            resolved = self.keys.resolve(self.spec.key, host=self.spec.host)
        except KeyUnavailable as exc:
            if exc.code == "HOST_NOT_ALLOWED":
                raise StructuredAgentConfiguration(str(exc)) from None
            raise StructuredAgentUnavailable(str(exc)) from None
        return resolved.value, resolved.version_id

    def _roundtrip(self, url: str, *, method: str, body: Mapping[str, Any] | None, total_seconds: float, operation: str) -> Any:
        """One authenticated call.  Returns the decoded JSON answer of a success; raises the typed errors."""
        secret, version = self._secret(operation)
        data = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else None
        self._may_send()
        try:
            response = self._send(url, method=method, headers=_headers(self.spec, secret), body=data, allowed_host=self.spec.host, context=self._tls(), total_seconds=total_seconds)
        except http.HttpsFailure as exc:
            raise _transport_failure(self.spec, exc, operation) from None
        if response.status == 403:
            raise self._after_403(secret, version, operation)
        if response.status != 200:
            failure = _failure(self.spec, response.status, response, self.spec.key, version, operation)
            if isinstance(failure, RefusedKey):
                self.keys.mark_refused(self.spec.key, version)
            raise failure
        self.key_used = (self.spec.key, version)
        try:
            decoded = json.loads(response.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            raise StructuredAgentMalformed(f"The hosted API's reply was not JSON ({operation}).") from None
        if not isinstance(decoded, dict):
            raise StructuredAgentMalformed(f"The hosted API's reply was not a JSON object ({operation}).")
        return decoded

    def _after_403(self, secret: Secret, version: str, operation: str) -> StructuredAgentError:
        """A 403 on a job call may mean the key is refused or only that this request (the model, a permission) is: one model-list call with the same key tells them apart.  The key is marked
        refused only if that call is refused too; otherwise the error belongs to this connection alone and the key is not touched."""
        where = f"the connection `{self.spec.connection_id}`" if self.spec.connection_id else "this connection"
        try:
            self._may_send()
            response = self._send(list_request(self.spec), method="GET", headers=_headers(self.spec, secret), body=None, allowed_host=self.spec.host, context=self._tls(), total_seconds=30.0)
        except http.HttpsFailure as exc:
            return _transport_failure(self.spec, exc, "checking the key after a refusal")
        if response.status in {401, 403}:
            self.keys.mark_refused(self.spec.key, version)
            return RefusedKey(f"The provider refused the stored key `{self.spec.key}` ({operation}). Replace it: forgecommand secrets rotate {self.spec.key}", self.spec.key, version)
        return StructuredAgentConfiguration(f"The provider refused this request for {where} ({operation}), but it accepted the key `{self.spec.key}` for other requests, so the key was not touched. "
                                            "The model or a permission of the key may not allow this. Check the connection: forgecommand models test " + (self.spec.connection_id or "ID"))

    def exchange(self, system: str | None, user: str, *, json_mode: bool, max_tokens: int, total_seconds: float, operation: str) -> str:
        url, body = request_for(self.spec, system, user, json_mode=json_mode and HOSTED_APIS[self.spec.api].structured, max_tokens=max_tokens)
        answer = self._roundtrip(url, method="POST", body=body, total_seconds=total_seconds, operation=operation)
        return text_from(self.spec, answer, operation=operation)

    def ask_object(self, prompt: str, schema: Mapping[str, Any], *, operation: str, max_tokens: int, total_seconds: float, attempts: int = 2) -> dict[str, Any]:
        """One JSON object back.  A reply that is not the JSON object asked for is asked again once (the adapter's own retry); a second one is malformed."""
        text = prompt + "\n\nReply with one JSON object and nothing else, matching exactly this JSON schema: " + json.dumps(schema, sort_keys=True, separators=(",", ":"))
        last: StructuredAgentError | None = None
        for _ in range(max(1, attempts)):
            reply = self.exchange(None, text, json_mode=True, max_tokens=max_tokens, total_seconds=total_seconds, operation=operation)
            try:
                return extract_json_object(reply)
            except StructuredAgentMalformed as exc:
                last = exc
        raise last or StructuredAgentMalformed("the hosted API did not return the object asked for")

    def list_models(self, *, total_seconds: float = 30.0, secret_version: tuple[Secret, str] | None = None, hosts: Sequence[str] | None = None) -> "ModelListing":
        """The one small call that proves a key: the API's model list (no prompt).  ``secret_version`` proves a value that is not yet current (a pending version); then ``hosts`` (the hosts the
        key will be allowed to go to) must include this connection's host, checked right before the value is sent."""
        operation = "model list"
        info = self.keys.get(self.spec.key)
        if info is not None and info.purpose != "api":            # an SSH key is never sent to a provider, whoever supplies the value
            raise StructuredAgentConfiguration(self.keys._purpose_words(info, "api") + ". Nothing was sent.")
        if secret_version is not None and (hosts is None or self.spec.host not in {item.lower() for item in hosts}):
            raise StructuredAgentConfiguration(f"The stored key `{self.spec.key}` is not allowed to go to {self.spec.host} (it is bound to {', '.join(hosts or ()) or 'no host'}), so nothing was sent.")
        secret, version = secret_version or self._secret(operation)
        self._may_send()
        try:
            response = self._send(list_request(self.spec), method="GET", headers=_headers(self.spec, secret), body=None, allowed_host=self.spec.host, context=self._tls(),
                                  total_seconds=total_seconds)
        except http.HttpsFailure as exc:
            raise _transport_failure(self.spec, exc, operation) from None
        if response.status != 200:
            failure = _failure(self.spec, response.status, response, self.spec.key, version, operation)
            if isinstance(failure, RefusedKey) and secret_version is None:
                self.keys.mark_refused(self.spec.key, version)
            raise failure
        try:
            decoded = json.loads(response.body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            decoded = None
        names = listed_models(self.spec, decoded)
        return ModelListing(version, self.spec.model in names, len(names))


@dataclass(frozen=True)
class ModelListing:
    version: str
    found: bool
    count: int


# ===================================================================================================== the adapters, one per job
class _Adapter:
    accepts_images = False

    def __init__(self, spec: HostedSpec, keys: KeyStore, **seams: Any) -> None:
        self.spec = spec
        self.runner = HostedRunner(spec, keys, **seams)
        self.model_identity = spec.model

    @property
    def key_used(self) -> tuple[str, str] | None:
        return self.runner.key_used


class HostedPlannerAdapter(_Adapter):
    """Planning and steering questions through a hosted API."""

    def complete(self, request: PlannerRequest) -> StructuredResult:
        prompt = json.dumps({"instruction": "Return JSON only; produce only a bounded read-only planning draft that obeys planning_contract.", "request": json.loads(request.canonical_bytes()),
                             "planning_contract": planning_contract(request)}, sort_keys=True, separators=(",", ":"))
        body = self.runner.ask_object(prompt, structured_schema_for(request), operation="planning request", max_tokens=PLANNER_TOKENS, total_seconds=PLANNER_SECONDS)
        return validate_structured_response(body, request)

    def steer(self, payload: Mapping[str, Any], *, timeout_seconds: int | None = None) -> str:
        """A steering question: the model's raw reply, which the caller checks (one JSON object with exactly ``apply`` and ``reason``)."""
        limit = float(min(PLANNER_SECONDS, timeout_seconds)) if timeout_seconds else PLANNER_SECONDS
        return json.dumps(self.runner.ask_object(steer_prompt(payload), STEER_RESPONSE_SCHEMA, operation="steering question", max_tokens=STEER_TOKENS, total_seconds=limit))


class HostedReviewAdapter(_Adapter):
    """Review of a bounded evidence packet through a hosted API.  It has no controller authority."""

    def review(self, request: ReviewRequest) -> StructuredReview:
        return self.review_mapping(json.loads(request.canonical_bytes()))

    def review_mapping(self, request: Mapping[str, Any]) -> StructuredReview:
        body = self.runner.ask_object(bounded_review_prompt(request), REVIEW_RESPONSE_SCHEMA, operation="review", max_tokens=REVIEW_TOKENS, total_seconds=REVIEWER_SECONDS)
        return validate_review_response(body)


class HostedAdviceAdapter(_Adapter):
    """The approval recommender's question through a hosted API."""

    def advise(self, request: Mapping[str, Any]) -> advice_module.Advice:
        body = self.runner.ask_object(advice_module.advice_prompt(request), advice_module.ADVICE_RESPONSE_SCHEMA, operation="approval advice", max_tokens=ADVICE_TOKENS, total_seconds=ADVICE_SECONDS)
        return advice_module.validate_advice_response(body)


class HostedAnswerAdapter(_Adapter):
    """The answerer's free-text answers, and its sorting and steering questions, through a hosted API."""

    def converse(self, system: str, user: str, *, timeout_seconds: int | None = None) -> str:
        limit = float(min(ANSWER_SECONDS, timeout_seconds)) if timeout_seconds else ANSWER_SECONDS
        return self.runner.exchange(system, user, json_mode=False, max_tokens=ANSWER_TOKENS, total_seconds=limit, operation="answer")


def adapter_for(job: str, spec: HostedSpec, keys: KeyStore, **seams: Any) -> Any:
    """The adapter that does ``job`` through this hosted connection."""
    classes = {"planner": HostedPlannerAdapter, "reviewer": HostedReviewAdapter, "approval_recommender": HostedAdviceAdapter, "answerer": HostedAnswerAdapter}
    if job not in classes:
        raise StructuredAgentConfiguration("this job is not one the controller knows")
    return classes[job](spec, keys, **seams)


def prove(spec: HostedSpec, keys: KeyStore, secret: Secret, version: str, *, hosts: Sequence[str], **seams: Any) -> ModelListing:
    """Prove one value for one connection: the API's model list, asked with that value.  ``hosts`` are the hosts the key is (or, for a rotation, will be) bound to; the value is not sent to
    this connection's host unless it is one of them.  Raises the typed errors (a refused key is ``RefusedKey``)."""
    return HostedRunner(spec, keys, **seams).list_models(secret_version=(secret, version), hosts=hosts)
