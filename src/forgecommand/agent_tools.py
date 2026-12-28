"""Agent command-line tool adapters for every job (Stage 17b.1, D-027, D-038).

A connection to an agent command-line tool (``connections.py``) names a kind of tool, the model to ask it for and an optional effort level.  This module is the adapter
implementation for those kinds: how each tool is started for one bounded, toolless, read-only, non-interactive question, and how its reply is read.  It owns the names of the
tools, so the neutrality scan treats it like the other adapter implementation modules; nothing outside the adapters and the option values names a tool.

Every call has the same safety shape, for every kind:

* the program is found on the controller's ``PATH`` or is the absolute path an administrator set at the workstation command line, and is inspected (a regular file, not
  writable by anyone else) before it runs;
* it runs with a small fixed environment (no key, no token: the tool uses the account it was signed in with by the operator), in an empty private temporary directory, in a
  new session, with a wall-clock limit and bounded output;
* its tools are switched off and its sandbox is read-only, so it can answer but cannot read the repository, run a command or change a file;
* what it says is untrusted data: it is decoded and checked against the job's exact schema by the controller, never obeyed.

The invocations were written from each tool's documented non-interactive, JSON-output mode.  Tests use fake executables; nothing here signs in or calls a model unless an
operator configures a connection and asks for it.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from . import approval_advice as advice_module
from .adapter_builtins import CLAUDE_CODE_CLI_KIND, CODEX_CLI_KIND, GEMINI_CLI_KIND, TOOL_DESCRIPTORS, TOOL_KINDS, TOOL_MODEL_NAME
from .failure_detail import failure_detail, plan_check_of
from .structured_agents import (
    CODEX_STRUCTURED_RESPONSE_SCHEMA, MAX_RESPONSE_BYTES, REVIEW_RESPONSE_SCHEMA, STEER_RESPONSE_SCHEMA, PictureSource, PlannerRequest, ReviewRequest,
    StructuredAgentConfiguration, StructuredAgentError, StructuredAgentMalformed, StructuredAgentRateLimited, StructuredAgentTimedOut, StructuredAgentUnavailable,
    StructuredResult, StructuredReview, attached_pictures, bounded_review_prompt, decode_codex_structured_response, planning_contract, steer_prompt, validate_review_response,
    write_picture_files,
)

ENVIRONMENT_NAMES = ("CODEX_HOME", "HOME", "HTTPS_PROXY", "HTTP_PROXY", "LANG", "LC_ALL", "NO_PROXY", "PATH", "SSL_CERT_DIR", "SSL_CERT_FILE")
DEFAULT_TIMEOUT_SECONDS = 120
MAX_EXECUTABLE_BYTES = 512 * 1024 * 1024
VERSION_TIMEOUT_SECONDS = 8
VERSION_CACHE_SECONDS = 60.0
TOOLLESS_AGENT_TOOLS: tuple[str, ...] = ()                # the tools an agent command-line tool is given for a structured question: none (FC-20.5a: named once)
IMAGE_KINDS = frozenset({CODEX_CLI_KIND})                 # the kinds whose tool takes a picture as a file
SCHEMA_FILE_KINDS = frozenset({CODEX_CLI_KIND})           # the kinds that are given the response schema as a file
STDIN_PROMPT_FOR_GEMINI = "Follow the instructions given on standard input and reply exactly as they say."
_FENCE = re.compile(r"^```[A-Za-z]*\s*(.*?)\s*```$", re.DOTALL)
_RATE_WORDS = ("rate limit", "rate_limit", "429", "quota", "overloaded", "too many requests", "resource exhausted", "resource_exhausted")


def runtime_name(kind: str) -> str:
    """The runtime name an operating profile's allowlist matches for this kind of tool (its implementation id)."""
    return TOOL_DESCRIPTORS[kind].implementation_id


def process_environment(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """The small environment a tool is started with: where it finds its own account and certificates, nothing else."""
    source = os.environ if environ is None else environ
    return {name: source[name] for name in ENVIRONMENT_NAMES if name in source}


@dataclass(frozen=True)
class ToolSpec:
    """Everything that makes one connection to a tool what it is."""

    kind: str
    model: str
    effort: str | None = None
    executable: str | None = None          # an absolute path set at the workstation command line; None: the kind's program on PATH
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        if self.kind not in TOOL_KINDS:
            raise StructuredAgentConfiguration("this kind of agent command-line tool is not one the controller knows")

    @classmethod
    def from_connection(cls, connection: Mapping[str, Any], *, timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS) -> "ToolSpec":
        return cls(str(connection["kind"]), str(connection["model"]), connection.get("effort"), connection.get("executable"), timeout_seconds)

    @property
    def provider(self) -> str:
        return TOOL_KINDS[self.kind].provider

    @property
    def program(self) -> str:
        return TOOL_KINDS[self.kind].program


# ---------------------------------------------------------------------------------------------------------------- finding and inspecting the program
def resolve_executable(spec: ToolSpec, *, which: Callable[[str], str | None] = shutil.which) -> str:
    """The absolute path of the program a connection runs, or ``StructuredAgentUnavailable`` saying how to fix it."""
    if spec.executable:
        return spec.executable
    found = which(spec.program)
    if not found:
        raise StructuredAgentUnavailable(f"The agent command-line tool ({spec.kind}) was not found on the controller's PATH, so nothing was asked of it. Install it for the controller's "
                                         "user, or set its program at the workstation: (example: forgecommand models edit tool-one --executable /full/path/to/program).")
    return found


def inspect_tool_identity(spec: ToolSpec, *, runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
                          which: Callable[[str], str | None] = shutil.which) -> dict[str, str]:
    """The exact build of the program: ``{build, harness_digest, executable_path}``.  Reads the file, runs ``--version`` once, never reads an account."""
    found = resolve_executable(spec, which=which)
    try:
        path = Path(found).resolve(strict=True)
        info = path.stat()
        if not path.is_file() or info.st_size < 1 or info.st_size > MAX_EXECUTABLE_BYTES or info.st_mode & 0o022:
            raise StructuredAgentUnavailable(f"The program for the agent command-line tool ({spec.kind}) is not safe to run (it must be a regular file that nobody else can write to).")
        hasher = hashlib.sha256()
        with path.open("rb") as handle:
            while chunk := handle.read(1024 * 1024):
                hasher.update(chunk)
        completed = runner([str(path), *TOOL_KINDS[spec.kind].version_arguments], text=True, capture_output=True, timeout=VERSION_TIMEOUT_SECONDS, check=False,
                           env=process_environment())
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise StructuredAgentUnavailable(f"The agent command-line tool ({spec.kind}) could not be inspected, so nothing was asked of it.") from exc
    build = (completed.stdout or "").strip().splitlines()[0].strip() if (completed.stdout or "").strip() else ""
    if completed.returncode != 0 or not build or len(build) > 128 or any(ord(char) < 32 or ord(char) == 127 for char in build):
        raise StructuredAgentUnavailable(f"The agent command-line tool ({spec.kind}) did not report a usable version, so nothing was asked of it.")
    return {"build": build, "harness_digest": hasher.hexdigest(), "executable_path": str(path)}


class VersionReader:
    """The version a program reports, cached briefly (it changes only when the tool is upgraded).  Used by the qualification gate before every call."""

    def __init__(self, *, runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run, which: Callable[[str], str | None] = shutil.which,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._runner, self._which, self._clock = runner, which, clock
        self._cache: dict[tuple[str, str, int, int], tuple[float, str]] = {}
        self._lock = threading.Lock()

    def read(self, spec: ToolSpec) -> str:
        """The reported version, or raises ``StructuredAgentUnavailable``."""
        path = resolve_executable(spec, which=self._which)
        try:
            info = os.stat(path)
        except OSError as exc:
            raise StructuredAgentUnavailable(f"The agent command-line tool ({spec.kind}) cannot be read.") from exc
        key = (spec.kind, path, info.st_mtime_ns, info.st_size)
        now = self._clock()
        with self._lock:
            cached = self._cache.get(key)
        if cached is not None and now - cached[0] < VERSION_CACHE_SECONDS:
            return cached[1]
        try:
            completed = self._runner([path, *TOOL_KINDS[spec.kind].version_arguments], text=True, capture_output=True, timeout=VERSION_TIMEOUT_SECONDS, check=False,
                                     env=process_environment())
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise StructuredAgentUnavailable(f"The agent command-line tool ({spec.kind}) did not report its version.") from exc
        lines = (completed.stdout or "").strip().splitlines()
        version = lines[0].strip() if lines else ""
        if completed.returncode != 0 or not version or len(version) > 128 or any(ord(char) < 32 or ord(char) == 127 for char in version):
            raise StructuredAgentUnavailable(f"The agent command-line tool ({spec.kind}) did not report a usable version.")
        with self._lock:
            self._cache[key] = (now, version)
        return version


# ---------------------------------------------------------------------------------------------------------------- starting a tool
def unsupported_reason(kind: str) -> str | None:
    """Why the controller does not run this kind of tool (it cannot be isolated to a read-only model call), in plain words; ``None`` when it does."""
    info = TOOL_KINDS.get(kind)
    return None if info is None or info.isolated else info.not_isolated_words


def _option_values(spec: ToolSpec) -> None:
    """The model name and the effort are the only caller-chosen values on a tool's command line: neither may start with "-" (and so be read as an option)."""
    placeholder = re.compile(r"^\{[a-z_]+\}$")          # the argument template of a recorded profile carries "{model}" and "{reasoning_effort}"
    if not (TOOL_MODEL_NAME.fullmatch(spec.model) or placeholder.fullmatch(spec.model)):
        raise StructuredAgentConfiguration("The model name is not one the controller passes to a tool (it must start with a letter or a digit).")
    if spec.effort is not None and not (spec.effort in TOOL_KINDS[spec.kind].efforts or placeholder.fullmatch(spec.effort)):
        raise StructuredAgentConfiguration("The effort is not one this kind of tool offers.")


def tool_argv(spec: ToolSpec, executable: str, *, directory: str, schema_path: str | None = None, schema: Mapping[str, Any] | None = None,
              images: tuple[str, ...] = ()) -> list[str]:
    """The exact argument list for one non-interactive, toolless question; the prompt itself arrives on standard input.  Each caller-chosen value is one token (``--model=NAME``)."""
    kind = spec.kind
    reason = unsupported_reason(kind)
    if reason is not None:
        raise StructuredAgentConfiguration(reason)
    _option_values(spec)
    if kind == CODEX_CLI_KIND:
        pictures = [item for path in images for item in ("--image", path)]
        effort = ["--config", f'model_reasoning_effort="{spec.effort}"'] if spec.effort else []
        return [executable, "exec", *pictures, "--ephemeral", "--ignore-user-config", "--ignore-rules", "--strict-config", "--sandbox", "read-only", "--skip-git-repo-check",
                "--disable", "shell_tool", "--disable", "browser_use", "--disable", "computer_use", "--disable", "apps", "--disable", "multi_agent", "--disable", "skill_search",
                f"--model={spec.model}", *effort, *(["--output-schema", schema_path] if schema_path else []), "--color", "never", "--cd", directory, "-"]
    if kind == CLAUDE_CODE_CLI_KIND:
        effort = [f"--effort={spec.effort}"] if spec.effort else []
        return [executable, "-p", "--output-format", "json", f"--model={spec.model}", *effort,
                *(["--json-schema", json.dumps(schema, sort_keys=True, separators=(",", ":"))] if schema is not None else []),
                "--tools", ",".join(TOOLLESS_AGENT_TOOLS), "--no-session-persistence", "--disable-slash-commands", "--strict-mcp-config", "--safe-mode"]
    raise StructuredAgentConfiguration("this kind of agent command-line tool is not one the controller knows")


def prompt_with_schema(spec: ToolSpec, prompt: str, schema: Mapping[str, Any] | None) -> str:
    """Tools that take the schema as an option read it there; the others are told the shape in the prompt as well (every kind is told, which does no harm)."""
    if schema is None or spec.kind == CODEX_CLI_KIND:
        return prompt
    return prompt + "\n\nReply with one JSON object and nothing else, matching exactly this JSON schema: " + json.dumps(schema, sort_keys=True, separators=(",", ":"))


# ---------------------------------------------------------------------------------------------------------------- reading a tool's reply
# A failed run is described with a fixed category and, when there is one, its exit status: never the tool's own words (they can hold secrets or private text).
# The hint for each category is a fixed sentence that tells a person whether to try again or to fix something, so a one-off failure and a configuration problem can be told apart.
_SIGNED_OUT_WORDS = ("not logged in", "not signed in", "log in", "login", "sign in", "sign-in", "unauthorized", "unauthorised", "401", "authenticat", "api key",
                     "api_key", "credential", "token expired", "expired token")          # (a bare "permission denied" or "forbidden" can be a file or a network rule, so it is not read as a sign-in problem)
_MODEL_WORDS = ("unknown model", "invalid model", "model not found", "model_not_found", "no such model", "unsupported model")
_ABOUT_THE_MODEL = re.compile(r"model[^\n]{0,60}(?:does not exist|not supported|404|not found)|(?:does not exist|not supported|404|not found)[^\n]{0,60}model")
_NETWORK_WORDS = ("network", "connection", "econn", "enotfound", "dns", "unreachable", "timed out", "timeout", "temporar", "502", "503", "504", "service unavailable", "bad gateway")
FAILURE_HINTS = {
    "RATE_LIMITED": "it was rate limited or out of quota; wait and try again, or check the account's usage",
    "REJECTED_FORMAT": "it rejected the answer format; this is a configuration problem, not a passing one",
    "REJECTED_SETTINGS": "it rejected the request settings; check the model name and effort of this connection",
    "SIGNED_OUT": "it looks signed out or refused the account; sign in to it again as the controller's account and ask again",
    "MODEL_UNKNOWN": "it may not know the configured model name; check the model name of this connection",
    "NETWORK": "it looks like a network or service problem that may pass on its own; try again in a few minutes",
    "EXITED": "it gave no reason the controller shows; run it once by hand as the controller's account to see why, and try again",
    "TIMED_OUT": "it ran out of time; try again, or give the connection more time",
    "NOT_STARTED": "the program could not be started; check that it is installed and that the controller's account may run it",
}


def _described(error: StructuredAgentError, category: str, exit_status: int | None) -> StructuredAgentError:
    """Attach the fixed category and the exit status to a typed error (both are bounded, non-secret values the route evidence keeps)."""
    error.failure_category = category
    error.exit_status = exit_status
    return error


def exit_words(exit_status: int | None) -> str:
    if exit_status is None:
        return ""
    if exit_status < 0:
        return f"it was stopped by signal {-exit_status}"
    return f"it exited with status {exit_status}"


def failure_for(spec: ToolSpec, text: str | None, *, operation: str, exit_status: int | None = None, error_output: str | None = None, output_chars: int | None = None,
                request_text: str | None = None) -> StructuredAgentError:
    """The classified error (``_classified``) with the bounded, redacted detail the route evidence keeps: the exit code, the last lines of the error output, the length of the answer.
    The words the person sees stay fixed; the detail is for the evidence and the failure card (never the request text, never a secret)."""
    error = _classified(spec, text, operation=operation, exit_status=exit_status)
    detail = failure_detail(exit_code=exit_status, error_output=error_output, output_chars=output_chars, request_text=request_text)
    error.diagnostic = detail or None
    return error


def _classified(spec: ToolSpec, text: str | None, *, operation: str, exit_status: int | None = None) -> StructuredAgentError:
    """Classify a failed run without keeping or showing what the tool printed: the words name a fixed category, the exit status and what to do next."""
    message = (text or "").lower()
    where = f"The agent command-line tool ({spec.kind})"
    status = exit_words(exit_status)

    def words(category: str, head: str) -> str:
        return f"{head} ({operation}): {status + '; ' if status else ''}{FAILURE_HINTS[category]}."
    if any(word in message for word in _RATE_WORDS):
        return _described(StructuredAgentRateLimited(words("RATE_LIMITED", f"{where} was rate limited or out of quota")), "RATE_LIMITED", exit_status)
    if "invalid_json_schema" in message or ("400" in message and "schema" in message):
        return _described(StructuredAgentConfiguration(words("REJECTED_FORMAT", f"{where} rejected the answer format")), "REJECTED_FORMAT", exit_status)
    if "400" in message and ("invalid" in message or "config" in message):
        return _described(StructuredAgentConfiguration(words("REJECTED_SETTINGS", f"{where} rejected the request settings")), "REJECTED_SETTINGS", exit_status)
    for category, vocabulary in (("SIGNED_OUT", _SIGNED_OUT_WORDS), ("MODEL_UNKNOWN", _MODEL_WORDS), ("NETWORK", _NETWORK_WORDS)):
        if any(word in message for word in vocabulary) or (category == "MODEL_UNKNOWN" and _ABOUT_THE_MODEL.search(message)):
            return _described(StructuredAgentUnavailable(words(category, f"{where} did not answer")), category, exit_status)
    return _described(StructuredAgentUnavailable(words("EXITED", f"{where} did not answer")), "EXITED", exit_status)


def extract_json_object(text: str) -> dict[str, Any]:
    """The first JSON object in a model's text (a fenced block is unwrapped), bounded; anything else is malformed."""
    if len(text.encode("utf-8")) > MAX_RESPONSE_BYTES:
        raise StructuredAgentMalformed("the reply is larger than the controller reads")
    body = text.strip()
    fenced = _FENCE.fullmatch(body)
    if fenced:
        body = fenced.group(1)
    start, end = body.find("{"), body.rfind("}")
    if start < 0 or end <= start:
        raise StructuredAgentMalformed("the reply is not a JSON object")
    try:
        value = json.loads(body[start:end + 1])
    except (ValueError, RecursionError) as exc:
        raise StructuredAgentMalformed("the reply is not valid JSON") from exc
    if not isinstance(value, dict):
        raise StructuredAgentMalformed("the reply must be a JSON object")
    return value


def reply_object(spec: ToolSpec, stdout: str, *, operation: str) -> dict[str, Any]:
    """The JSON object a tool's reply carries."""
    text = reply_text(spec, stdout, operation=operation, structured=True)
    if isinstance(text, dict):
        return text
    return extract_json_object(text)


def reply_text(spec: ToolSpec, stdout: str, *, operation: str, structured: bool = False) -> Any:
    """The model's words (or, for ``structured`` and a tool that returns the object itself, the object).  Tool envelopes are unwrapped here."""
    if len(stdout.encode("utf-8")) > 4 * MAX_RESPONSE_BYTES:
        raise StructuredAgentMalformed("the reply is larger than the controller reads")
    if spec.kind == CODEX_CLI_KIND:
        return stdout
    try:
        envelope = json.loads(stdout)
    except (ValueError, RecursionError) as exc:
        raise StructuredAgentMalformed("the tool's reply is not the JSON it was asked for") from exc
    if not isinstance(envelope, dict):
        raise StructuredAgentMalformed("the tool's reply must be a JSON object")
    if spec.kind == CLAUDE_CODE_CLI_KIND:
        if envelope.get("is_error") is True or str(envelope.get("subtype", "success")).startswith("error"):
            raise failure_for(spec, json.dumps(envelope)[:2000], operation=operation)
        if structured and isinstance(envelope.get("structured_output"), dict):
            return envelope["structured_output"]
        result = envelope.get("result")
    else:
        if envelope.get("error"):
            raise failure_for(spec, json.dumps(envelope.get("error"))[:2000], operation=operation)
        result = envelope.get("response")
    if not isinstance(result, str) or not result.strip():
        raise StructuredAgentMalformed("the tool gave no answer text")
    return result


class ToolRunner:
    """Start the program once for one question.  ``runner`` and ``which`` are the seams for fake executables in tests."""

    def __init__(self, spec: ToolSpec, *, runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run, which: Callable[[str], str | None] = shutil.which,
                 environment: Callable[[], dict[str, str]] = process_environment, image_source: PictureSource | None = None) -> None:
        self.spec, self.runner, self.which, self.environment, self.image_source = spec, runner, which, environment, image_source

    @property
    def accepts_images(self) -> bool:
        return self.image_source is not None and self.spec.kind in IMAGE_KINDS

    def run(self, prompt: str, *, schema: Mapping[str, Any] | None, operation: str, timeout_seconds: int | None = None, pictures: list[dict[str, Any]] | None = None) -> str:
        """The tool's standard output for one bounded question.  Raises the typed ``StructuredAgent*`` errors, naming no output."""
        executable = resolve_executable(self.spec, which=self.which)
        limit = min(self.spec.timeout_seconds, timeout_seconds or self.spec.timeout_seconds)
        with tempfile.TemporaryDirectory(prefix="forgecommand-tool-") as temporary:
            os.chmod(temporary, 0o700)
            schema_path = None
            if schema is not None and self.spec.kind in SCHEMA_FILE_KINDS:
                schema_path = str(Path(temporary) / "response.schema.json")
                Path(schema_path).write_text(json.dumps(schema, sort_keys=True), encoding="utf-8")
                os.chmod(schema_path, 0o600)
            images = tuple(write_picture_files(temporary, pictures or [], self.image_source)) if self.accepts_images else ()
            argv = tool_argv(self.spec, executable, directory=temporary, schema_path=schema_path, schema=schema, images=images)
            try:
                completed = self.runner(argv, input=prompt_with_schema(self.spec, prompt, schema), text=True, capture_output=True, timeout=limit, check=False, cwd=temporary,
                                        env=self.environment(), start_new_session=True)
            except subprocess.TimeoutExpired as exc:
                raise _described(StructuredAgentTimedOut(f"The agent command-line tool ({self.spec.kind}) did not answer within {limit} seconds ({operation}): {FAILURE_HINTS['TIMED_OUT']}."),
                                 "TIMED_OUT", None) from exc
            except OSError as exc:
                raise _described(StructuredAgentUnavailable(f"The agent command-line tool ({self.spec.kind}) could not be started ({operation}): {FAILURE_HINTS['NOT_STARTED']}."),
                                 "NOT_STARTED", None) from exc
        if completed.returncode != 0:
            raise failure_for(self.spec, (completed.stderr or "") + " " + (completed.stdout or ""), operation=operation, exit_status=completed.returncode,
                              error_output=completed.stderr, output_chars=len(completed.stdout or ""), request_text=prompt)
        return completed.stdout or ""

    def ask_object(self, prompt: str, schema: Mapping[str, Any], *, operation: str, timeout_seconds: int | None = None, pictures: list[dict[str, Any]] | None = None,
                   attempts: int = 2) -> dict[str, Any]:
        """One JSON object back.  A reply that is not the JSON object asked for is asked again once (the adapter's own retry); a second one is malformed."""
        last: StructuredAgentError | None = None
        for _ in range(max(1, attempts)):
            stdout = self.run(prompt, schema=schema, operation=operation, timeout_seconds=timeout_seconds, pictures=pictures)
            try:
                return reply_object(self.spec, stdout, operation=operation)
            except StructuredAgentMalformed as exc:
                exc.diagnostic = failure_detail(output_chars=len(stdout), check=plan_check_of(str(exc))) or None
                last = exc
        raise last or StructuredAgentMalformed("the tool did not return the object asked for")

    def ask_text(self, prompt: str, *, operation: str, timeout_seconds: int | None = None) -> str:
        text = reply_text(self.spec, self.run(prompt, schema=None, operation=operation, timeout_seconds=timeout_seconds), operation=operation)
        return text if isinstance(text, str) else json.dumps(text)


# ---------------------------------------------------------------------------------------------------------------- the adapters, one per job
class ToolPlannerAdapter:
    """Planning and steering questions through an agent command-line tool."""

    def __init__(self, spec: ToolSpec, **seams: Any) -> None:
        self.tool = ToolRunner(spec, **seams)
        self.spec = spec

    @property
    def accepts_images(self) -> bool:
        return self.tool.accepts_images

    @property
    def model_identity(self) -> str:
        return self.spec.model

    def complete(self, request: PlannerRequest) -> StructuredResult:
        prompt = json.dumps({
            "instruction": ("Return only JSON matching the supplied schema. Read repository context only. For CLARIFICATION use nonempty questions and empty task_brief_json/plan_spec_json; "
                            "for PLAN use empty questions and JSON-encoded TaskBrief/PlanSpec strings."),
            "request": json.loads(request.canonical_bytes()), "planning_contract": planning_contract(request),
        }, sort_keys=True, separators=(",", ":"))
        pictures = attached_pictures(request.context.get("request_documents"))
        body = self.tool.ask_object(prompt, CODEX_STRUCTURED_RESPONSE_SCHEMA, operation="planning request", pictures=pictures)
        return decode_codex_structured_response(body, request)

    def steer(self, payload: Mapping[str, Any], *, timeout_seconds: int | None = None) -> str:
        """A steering question (Stage 17c): the model's raw reply, which the caller checks (one JSON object with exactly ``apply`` and ``reason``)."""
        return json.dumps(self.tool.ask_object(steer_prompt(payload), STEER_RESPONSE_SCHEMA, operation="steering question", timeout_seconds=timeout_seconds))


class ToolReviewAdapter:
    """Review of a bounded evidence packet through an agent command-line tool.  It has no controller authority."""

    def __init__(self, spec: ToolSpec, **seams: Any) -> None:
        self.tool = ToolRunner(spec, **seams)
        self.spec = spec
        self.model_identity = spec.model

    @property
    def accepts_images(self) -> bool:
        return self.tool.accepts_images

    def review(self, request: ReviewRequest) -> StructuredReview:
        return self.review_mapping(json.loads(request.canonical_bytes()))

    def review_mapping(self, request: Mapping[str, Any]) -> StructuredReview:
        evidence = request.get("evidence")
        context = evidence.get("request_context") if isinstance(evidence, Mapping) else None
        body = self.tool.ask_object(bounded_review_prompt(request), REVIEW_RESPONSE_SCHEMA, operation="review", pictures=attached_pictures(context))
        return validate_review_response(body)


class ToolAdviceAdapter:
    """The approval recommender's question through an agent command-line tool."""

    def __init__(self, spec: ToolSpec, **seams: Any) -> None:
        self.tool = ToolRunner(spec, **seams)
        self.spec = spec
        self.model_identity = spec.model
        self.accepts_images = False

    def advise(self, request: Mapping[str, Any]) -> advice_module.Advice:
        body = self.tool.ask_object(advice_module.advice_prompt(request), advice_module.ADVICE_RESPONSE_SCHEMA, operation="approval advice")
        return advice_module.validate_advice_response(body)


class ToolAnswerAdapter:
    """The answerer's free-text answers, and its sorting and steering questions, through an agent command-line tool."""

    def __init__(self, spec: ToolSpec, **seams: Any) -> None:
        self.tool = ToolRunner(spec, **seams)
        self.spec = spec
        self.model_identity = spec.model
        self.accepts_images = False

    def converse(self, system: str, user: str, *, timeout_seconds: int | None = None) -> str:
        prompt = json.dumps({"instruction": system, "message": user}, sort_keys=True, ensure_ascii=False)
        return self.tool.ask_text(prompt, operation="answer", timeout_seconds=timeout_seconds)


# ---------------------------------------------------------------------------------------------------------------- local models for the jobs the shipped local adapters lack
class LocalAdviceAdapter:
    """The approval recommender's question to a local OpenAI-compatible server (the same bounded generation controls as the local reviewer)."""

    accepts_images = False

    def __init__(self, *, base_url: str, model: str, model_identity: str | None = None, timeout_seconds: int = 240, opener: Callable[..., Any] | None = None) -> None:
        from .inference_policy import api_root, direct_opener
        self.base_url, self.model, self.timeout_seconds = api_root(base_url), model, timeout_seconds
        self.opener = opener or direct_opener().open
        self.model_identity = model_identity or model

    def advise(self, request: Mapping[str, Any]) -> advice_module.Advice:
        from urllib.error import HTTPError, URLError
        from urllib.request import Request
        from .structured_agents import _decode_response, _visible_content
        prompt = json.loads(advice_module.advice_prompt(request))
        prompt["schema"] = advice_module.ADVICE_RESPONSE_SCHEMA
        payload = {"model": self.model, "temperature": 0, "max_tokens": 1_024, "messages": [{"role": "user", "content": json.dumps(prompt, sort_keys=True, separators=(",", ":"), ensure_ascii=False)}],
                   "response_format": {"type": "json_object"}}
        try:
            response = self.opener(Request(self.base_url + "/v1/chat/completions", data=json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"),
                                           headers={"Content-Type": "application/json"}, method="POST"), timeout=self.timeout_seconds)
            with response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
        except HTTPError as exc:
            if exc.code == 429:
                raise StructuredAgentRateLimited("The local model was rate limited (approval advice).") from exc
            raise StructuredAgentUnavailable("The local model's request failed (approval advice).") from exc
        except TimeoutError as exc:
            raise StructuredAgentTimedOut("The local model did not answer in time (approval advice).") from exc
        except URLError as exc:
            if isinstance(exc.reason, TimeoutError):
                raise StructuredAgentTimedOut("The local model did not answer in time (approval advice).") from exc
            raise StructuredAgentUnavailable("The local model is not running (approval advice).") from exc
        except OSError as exc:
            raise StructuredAgentUnavailable("The local model is not running (approval advice).") from exc
        return advice_module.validate_advice_response(_decode_response(_visible_content(_decode_response(raw), operation="approval advice")))


def adapter_for(job: str, spec: ToolSpec, **seams: Any) -> Any:
    """The adapter that does ``job`` through this tool connection."""
    classes = {"planner": ToolPlannerAdapter, "reviewer": ToolReviewAdapter, "approval_recommender": ToolAdviceAdapter, "answerer": ToolAnswerAdapter}
    if job not in classes:
        raise StructuredAgentConfiguration("this job is not one the controller knows")
    return classes[job](spec, **seams)
