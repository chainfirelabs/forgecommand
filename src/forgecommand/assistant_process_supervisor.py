"""One-process Codex planner supervisor.

This is deliberately an adapter boundary, not a controller.  In particular it
does not persist an invocation or decide a terminal ledger outcome.  The
authority object is the only path through which a process becomes bound or is
allowed to receive a signal.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Mapping, Protocol

from .adapter_builtins import (
    TOOL_MODEL_NAME,
    CODEX_CLI_KIND, CODEX_CLI_V1, TOOL_DESCRIPTORS, TOOL_KINDS, TOOL_PLANNER_PROFILE_ID,
)
from .adapter_contracts import ASSISTANT_PROTOCOL, AssistantAdapterProfile
from .assistant_cancellation import CANCELLATION_POLICY_DIGEST, ENVIRONMENT_NAMES_DIGEST
from .assistant_control import (
    AssistantCancelObservation, AssistantCancelRequest,
    AssistantTelemetryObservation, AssistantTelemetryRequest,
)
from .assistant_invocations import REQUEST_MAX_TEXT, AssistantInvocationObservation
from .environment_contracts import MAX_TEXT, canonical_json_bytes, payload_sha256
from .errors import ConfigurationError
from .failure_detail import failure_detail, plan_check_of
from .structured_agents import (
    CODEX_STRUCTURED_RESPONSE_SCHEMA, PlannerRequest,
    StructuredAgentMalformed, StructuredPlan, Clarification,
    REVIEW_RESPONSE_SCHEMA, QUALIFIED_REVIEW_RESPONSE_SCHEMA, _decode_response, decode_codex_structured_response,
    LIFECYCLE_REVIEW_PROMPT_CODEC_DIGEST, QUALIFIED_LIFECYCLE_REVIEW_PROMPT_CODEC_DIGEST, REVIEW_PROMPT_CODEC_ID, QUALIFIED_REVIEW_PROMPT_CODEC_ID,
    planning_contract, review_prompt, validate_review_response, validate_qualified_review_response,
)


INPUT_BYTES = 1_048_576
PLANNER_PROMPT_CHARS = REQUEST_MAX_TEXT   # the longest request text a tool planner is given (the invocation record's own bound); every other text of a planner request keeps the contract bound of 4096 characters
STDOUT_BYTES = STDERR_BYTES = 65_536
DRAIN_CHUNK_BYTES = 8_192
CLEANUP_RESERVE_MS = 7_000
TERM_GRACE_MS = KILL_GRACE_MS = 3_000
DRAIN_REAP_RESERVE_MS = 1_000
MAX_CONCURRENCY = 1
IDENTITY_POLL_MS = 50
TEMPORARY_DIRECTORY_MODE = 0o700
RESPONSE_SCHEMA_FILE_MODE = 0o600
ENVIRONMENT_NAMES = ("CODEX_HOME", "HOME", "HTTPS_PROXY", "HTTP_PROXY", "LANG", "LC_ALL", "NO_PROXY", "PATH", "SSL_CERT_DIR", "SSL_CERT_FILE")
_ID = __import__("re").compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_DIGEST = __import__("re").compile(r"^[0-9a-f]{64}$")
_MODEL_NAME = TOOL_MODEL_NAME   # starts with a letter or a digit: a leading "-" would be read as an option
_BOOT = __import__("re").compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_TICKS = __import__("re").compile(r"^[0-9]{1,32}$")


class AuthorityDenied(ConfigurationError):
    """The controller did not grant this adapter authority."""


def _id(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ConfigurationError(f"{label} is invalid")
    return value


def _digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise ConfigurationError(f"{label} is invalid")
    return value


def _integer(value: Any, label: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ConfigurationError(f"{label} is invalid")
    return value


def _exact_mapping(value: Any, fields: tuple[str, ...], label: str, *, max_text: int = MAX_TEXT) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != set(fields):
        raise ConfigurationError(f"{label} fields are invalid")
    # This both bounds and detaches callback-owned mappings.
    return json.loads(canonical_json_bytes(dict(value), max_text=max_text).decode("utf-8"))


def _check_name(error: BaseException) -> str | None:
    """The fixed words of an answer the controller refused, as the check's name, when they carry no bracketed code (``the reply is not valid JSON``).  Only our own typed errors are named."""
    if not isinstance(error, (StructuredAgentMalformed, ConfigurationError)):
        return None
    words = re.sub(r"[^a-z0-9]+", "_", str(error).lower()).strip("_")
    return words[:60] or None


def _freeze(value: Mapping[str, Any], *, max_text: int = MAX_TEXT) -> Mapping[str, Any]:
    return MappingProxyType(json.loads(canonical_json_bytes(dict(value), max_text=max_text).decode("utf-8")))


@dataclass(frozen=True)
class InspectedExecutableIdentity:
    executable_path: str
    executable_digest: str
    build: str

    def __post_init__(self) -> None:
        if not isinstance(self.executable_path, str) or not self.executable_path.startswith("/") or "\x00" in self.executable_path:
            raise ConfigurationError("inspected executable path is invalid")
        _digest(self.executable_digest, "inspected executable digest")
        if not isinstance(self.build, str) or not self.build or len(self.build) > 4096:
            raise ConfigurationError("inspected executable build is invalid")

    @classmethod
    def from_object(cls, value: Any) -> "InspectedExecutableIdentity":
        body = _exact_mapping(value, ("executable_path", "executable_digest", "build"), "InspectedExecutableIdentity")
        return cls(**body)


_PERMIT_FIELDS = (
    "invocation_id", "invocation_digest", "adapter_id", "adapter_digest",
    "started_event_id", "started_event_digest", "session_id", "instance_id",
    "request_digest", "configuration_digest", "executable_path", "executable_digest",
    "environment_names_digest", "limits_digest", "cancellation_policy_digest",
    "process_binding_id",
)


def _validate_permit_fields(body: Mapping[str, Any], label: str) -> None:
    for name in ("invocation_id", "adapter_id", "started_event_id", "session_id", "instance_id", "process_binding_id"):
        _id(body[name], f"{label}.{name}")
    for name in ("invocation_digest", "adapter_digest", "started_event_digest", "request_digest", "configuration_digest", "executable_digest", "environment_names_digest", "limits_digest", "cancellation_policy_digest"):
        _digest(body[name], f"{label}.{name}")
    if not isinstance(body["executable_path"], str) or not body["executable_path"].startswith("/"):
        raise ConfigurationError(f"{label}.executable_path is invalid")


@dataclass(frozen=True)
class LaunchPermit:
    invocation_id: str; invocation_digest: str; adapter_id: str; adapter_digest: str
    started_event_id: str; started_event_digest: str; session_id: str; instance_id: str
    request_digest: str; configuration_digest: str; executable_path: str; executable_digest: str
    environment_names_digest: str; limits_digest: str; cancellation_policy_digest: str; process_binding_id: str

    def __post_init__(self) -> None: _validate_permit_fields(self.to_object(), "LaunchPermit")
    @classmethod
    def from_object(cls, value: Any) -> "LaunchPermit": return cls(**_exact_mapping(value, _PERMIT_FIELDS, "LaunchPermit"))
    def to_object(self) -> dict[str, Any]: return {name: getattr(self, name) for name in _PERMIT_FIELDS}


_PROCESS_FIELDS = ("pid", "boot_id", "process_start_ticks", "process_group_id")


def _validate_process_fields(body: Mapping[str, Any], label: str) -> None:
    pid = _integer(body["pid"], f"{label}.pid", 1, 2_147_483_647)
    if not isinstance(body["boot_id"], str) or not _BOOT.fullmatch(body["boot_id"]):
        raise ConfigurationError(f"{label}.boot_id is invalid")
    if not isinstance(body["process_start_ticks"], str) or not _TICKS.fullmatch(body["process_start_ticks"]):
        raise ConfigurationError(f"{label}.process_start_ticks is invalid")
    if _integer(body["process_group_id"], f"{label}.process_group_id", 1, 2_147_483_647) != pid:
        raise ConfigurationError(f"{label}.process_group_id is invalid")


_SPAWN_FIELDS = _PERMIT_FIELDS + _PROCESS_FIELDS


@dataclass(frozen=True)
class SpawnEvidence:
    invocation_id: str; invocation_digest: str; adapter_id: str; adapter_digest: str
    started_event_id: str; started_event_digest: str; session_id: str; instance_id: str
    request_digest: str; configuration_digest: str; executable_path: str; executable_digest: str
    environment_names_digest: str; limits_digest: str; cancellation_policy_digest: str; process_binding_id: str
    pid: int; boot_id: str; process_start_ticks: str; process_group_id: int
    def __post_init__(self) -> None:
        _validate_permit_fields(self.to_object(), "SpawnEvidence"); _validate_process_fields(self.to_object(), "SpawnEvidence")
    @classmethod
    def from_object(cls, value: Any) -> "SpawnEvidence": return cls(**_exact_mapping(value, _SPAWN_FIELDS, "SpawnEvidence"))
    def to_object(self) -> dict[str, Any]: return {name: getattr(self, name) for name in _SPAWN_FIELDS}


_BOUND_FIELDS = _PERMIT_FIELDS + ("process_binding_digest",) + _PROCESS_FIELDS


@dataclass(frozen=True)
class BoundProcessProof:
    invocation_id: str; invocation_digest: str; adapter_id: str; adapter_digest: str
    started_event_id: str; started_event_digest: str; session_id: str; instance_id: str
    request_digest: str; configuration_digest: str; executable_path: str; executable_digest: str
    environment_names_digest: str; limits_digest: str; cancellation_policy_digest: str; process_binding_id: str
    process_binding_digest: str; pid: int; boot_id: str; process_start_ticks: str; process_group_id: int
    def __post_init__(self) -> None:
        _validate_permit_fields(self.to_object(), "BoundProcessProof"); _digest(self.process_binding_digest, "BoundProcessProof.process_binding_digest"); _validate_process_fields(self.to_object(), "BoundProcessProof")
    @classmethod
    def from_object(cls, value: Any) -> "BoundProcessProof": return cls(**_exact_mapping(value, _BOUND_FIELDS, "BoundProcessProof"))
    def to_object(self) -> dict[str, Any]: return {name: getattr(self, name) for name in _BOUND_FIELDS}


@dataclass(frozen=True)
class ProcessIdentity:
    pid: int
    boot_id: str
    process_start_ticks: str
    process_group_id: int
    executable_device: int
    executable_inode: int
    executable_path: str
    executable_digest: str

    def __post_init__(self) -> None:
        _validate_process_fields(self.__dict__, "ProcessIdentity")
        _integer(self.executable_device, "ProcessIdentity.executable_device", 0, 2**63 - 1)
        _integer(self.executable_inode, "ProcessIdentity.executable_inode", 0, 2**63 - 1)
        if not isinstance(self.executable_path, str) or not self.executable_path.startswith("/") or self.executable_path.endswith(" (deleted)"):
            raise ConfigurationError("ProcessIdentity.executable_path is invalid")
        _digest(self.executable_digest, "ProcessIdentity.executable_digest")


@dataclass(frozen=True)
class IdentityRead:
    state: str
    identity: ProcessIdentity | None = None
    def __post_init__(self) -> None:
        if self.state not in {"MATCH", "ABSENT", "MISMATCH", "UNREADABLE"} or ((self.state == "MATCH") != isinstance(self.identity, ProcessIdentity)) or (self.state != "MATCH" and self.identity is not None):
            raise ConfigurationError("identity read is invalid")


class LaunchLease(Protocol):
    permit: LaunchPermit
    def __enter__(self) -> "LaunchLease": ...
    def __exit__(self, exception_type: Any, exception: Any, traceback: Any) -> bool: ...
    def commit_binding(self, spawn_evidence: SpawnEvidence) -> BoundProcessProof: ...


class SupervisorAuthority(Protocol):
    def launch_lease(self, request_digest: str, configuration_digest: str, remaining_ms: int) -> LaunchLease: ...
    def authorize_cancel(self, request: AssistantCancelRequest) -> Any: ...
    def request_cancel(self, bound_process_proof: BoundProcessProof, request_kind: str, remaining_ms: int) -> AssistantCancelRequest: ...
    def record_cancel_observation(self, request: AssistantCancelRequest, observation: AssistantCancelObservation) -> None: ...
    def authorize_telemetry(self, request: AssistantTelemetryRequest) -> Any: ...


@dataclass
class _Temporary:
    directory: str
    schema_path: str
    cleanup: Callable[[], None]


@dataclass
class _Workers:
    stdout: bytearray
    stderr: bytearray
    stdout_eof: bool = False
    stderr_eof: bool = False
    stdout_overflow: bool = False
    stderr_overflow: bool = False
    stdin_closed: bool = False
    failed: bool = False
    threads: list[threading.Thread] | None = None


@dataclass
class _Active:
    process: Any
    temporary: _Temporary
    workers: _Workers
    request: PlannerRequest
    deadline: float
    proof: BoundProcessProof | None
    phase: str
    inspection: tuple[int, int]
    final: AssistantInvocationObservation | None = None
    cancel_key: tuple[Any, ...] | None = None
    cancel_final: AssistantCancelObservation | None = None
    cancel_remaining_ms: int | None = None
    cancel_done: threading.Event = field(default_factory=threading.Event)
    identity_ambiguous: bool = False
    signal_stage: str = "NONE"
    cleanup_thread: threading.Thread | None = None
    cleanup_result: dict[str, bool] | None = None
    stopping: bool = False


def _sha_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _inspect_native(path: str) -> tuple[int, int, str]:
    resolved = os.path.realpath(path)
    info = os.stat(resolved, follow_symlinks=False)
    if not os.path.isabs(resolved) or not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= 512 * 1024 * 1024 or info.st_mode & 0o022:
        raise ConfigurationError("Codex executable identity is unsafe")
    with open(resolved, "rb") as source:
        if source.read(4) != b"\x7fELF":
            raise ConfigurationError("Codex executable must be native ELF")
    return info.st_dev, info.st_ino, _sha_file(resolved)


def _default_identity_reader(pid: int, expected: ProcessIdentity) -> IdentityRead:
    """Read every signal-authority projection afresh from Linux procfs."""
    try:
        proc = f"/proc/{pid}"
        # A successful existence observation followed by a failed proc read is
        # a race/partial observation, never authority to treat the PID absent.
        if not os.path.exists(proc):
            return IdentityRead("ABSENT")
        os.stat(proc)
        target = os.path.realpath(f"{proc}/exe")
        if target.endswith(" (deleted)"):
            return IdentityRead("MISMATCH")
        info = os.stat(target)
        boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        _head, fields = Path(f"{proc}/stat").read_text(encoding="ascii").rsplit(") ", 1)
        ticks = fields.split()[19]
        if os.getpgid(pid) != pid:
            return IdentityRead("MISMATCH")
        got = ProcessIdentity(pid, boot, ticks, os.getpgid(pid), info.st_dev, info.st_ino, target, _sha_file(f"{proc}/exe"))
        return IdentityRead("MATCH", got) if got == expected else IdentityRead("MISMATCH")
    except FileNotFoundError:
        return IdentityRead("UNREADABLE")
    except (OSError, ValueError):
        return IdentityRead("UNREADABLE")


def _initial_identity(pid: int, path: str, dev: int, inode: int, digest: str) -> ProcessIdentity:
    try:
        boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        _head, fields = Path(f"/proc/{pid}/stat").read_text(encoding="ascii").rsplit(") ", 1)
        ticks = fields.split()[19]
        target = os.path.realpath(f"/proc/{pid}/exe")
        info = os.stat(target)
        actual = _sha_file(f"/proc/{pid}/exe")
        item = ProcessIdentity(pid, boot, ticks, os.getpgid(pid), info.st_dev, info.st_ino, target, actual)
        if item.process_group_id != pid or target != path or (info.st_dev, info.st_ino) != (dev, inode) or actual != digest:
            raise ConfigurationError("spawned Codex identity mismatched")
        return item
    except (OSError, IndexError, ValueError) as exc:
        raise ConfigurationError("spawned Codex identity unreadable") from exc


class CodexPlannerProcessSupervisor:
    descriptor = CODEX_CLI_V1
    last_failure_detail: dict[str, Any] | None = None   # issue 189: why the last run failed (exit code, redacted error tail, answer length, the plan check); set by a failing run, read by the controller
    # Stage 17c (D-036): this agent command-line tool can be given pictures as files (its --image option).  The controller sets ``image_source`` (digest, size -> bytes) when it
    # can supply them; without it no picture is ever attached.  This is a property of this adapter implementation, not of the stored profile, so no profile digest changes.
    image_source: Callable[[str, int], bytes] | None = None

    @property
    def accepts_images(self) -> bool:
        return self.image_source is not None

    def __init__(self, profile: AssistantAdapterProfile, inspected_identity: InspectedExecutableIdentity | Mapping[str, Any], authority: SupervisorAuthority, *,
                 process_factory: Callable[..., Any] = subprocess.Popen, monotonic: Callable[[], float] = time.monotonic,
                 identity_reader: Callable[[int, ProcessIdentity], IdentityRead] | None = None,
                 signal_sender: Callable[[int, int], None] = os.kill,
                 environment: Mapping[str, str] | None = None,
                 executable_inspector: Callable[[str], tuple[int, int, str]] = _inspect_native,
                 temporary_factory: Callable[[], _Temporary] | None = None,
                 waiter: Callable[[float], None] = time.sleep,
                 thread_factory: Callable[..., threading.Thread] = threading.Thread,
                 error_hook: Callable[[str, str], None] | None = None) -> None:
        self.profile = AssistantAdapterProfile.from_object(profile.to_object())
        self.identity = inspected_identity if isinstance(inspected_identity, InspectedExecutableIdentity) else InspectedExecutableIdentity.from_object(inspected_identity)
        # A lifecycle factory marks its authority only while its builder is
        # running.  The nonce remains fixed even in focused fake tests that
        # replace ``authority`` to model an internal callback.
        self.authority = authority
        self._authority_nonce = getattr(authority, "_construction_nonce", None)
        self._process_factory, self._clock = process_factory, monotonic
        self._identity_reader, self._signal_sender = identity_reader, signal_sender
        # Do not enumerate/copy ambient values: only the frozen names are
        # indexed at Popen construction below.
        self._environment = os.environ if environment is None else environment; self._sleep = waiter
        self._inspect, self._temporary_factory, self._thread_factory, self._error_hook = executable_inspector, temporary_factory, thread_factory, error_hook or (lambda _op, _failure: None)
        self._lock = threading.RLock(); self._active: _Active | None = None; self._launching = False; self._replay: tuple[tuple[Any, ...], int, AssistantCancelObservation] | None = None
        self._configuration_digest, self._limits_digest = self._validate_construction()

    def _validate_construction(self) -> tuple[str, str]:
        p = self.profile.envelope.payload
        exact_caps = {"structured_output": True, "tools_disabled": True, "read_only": True, "cancellation": True, "offline": False, "usage_reporting": False}
        if (self.profile.envelope.object_id != "codex-default-v1" or p["adapter_kind"] != "codex-cli" or p["adapter_protocol"] != ASSISTANT_PROTOCOL
                or p["provider"] != "openai" or not _MODEL_NAME.fullmatch(str(p["model"])) or p["endpoint_binding"] is not None or tuple(p["roles"]) != ("planner",)
                or p["network_policy"] != "PROVIDER_REQUIRED" or p["credential_profile_id"] is not None or p["qualification_binding"] is not None
                or dict(p["capabilities"]) != exact_caps):
            raise ConfigurationError("Codex supervisor profile is not frozen")
        limits = dict(p["limits"])
        if (isinstance(limits["timeout_seconds"], bool) or not isinstance(limits["timeout_seconds"], int) or not 1 <= limits["timeout_seconds"] <= 86400
                or limits["input_bytes"] != INPUT_BYTES or limits["output_bytes"] != STDOUT_BYTES or limits["stderr_bytes"] != STDERR_BYTES or limits["max_concurrency"] != 1):
            raise ConfigurationError("Codex supervisor limits are not frozen")
        path = os.path.realpath(str(p["executable"]))
        if path != p["executable"] or path != self.identity.executable_path or p["build"] != self.identity.build or p["harness_digest"] != self.identity.executable_digest:
            raise ConfigurationError("Codex supervisor inspected identity mismatches profile")
        dev, inode, digest = self._inspect(path)
        del dev, inode
        if digest != self.identity.executable_digest: raise ConfigurationError("Codex executable digest mismatches profile")
        limits_digest = payload_sha256({"limits": limits})
        configuration = self.configuration_object(path, digest, p["build"], p["model"], limits["timeout_seconds"])
        configuration_digest = payload_sha256(configuration)
        if p["configuration_digest"] != configuration_digest:
            raise ConfigurationError("Codex configuration digest mismatches profile")
        return configuration_digest, limits_digest

    @staticmethod
    def configuration_object(executable_path: str, executable_digest: str, build: str, model: str, timeout_seconds: int) -> dict[str, Any]:
        return {"argv_template": ["{executable_path}", "exec", "--ephemeral", "--ignore-user-config", "--ignore-rules", "--strict-config", "--sandbox", "read-only", "--skip-git-repo-check", "--disable", "shell_tool", "--disable", "browser_use", "--disable", "computer_use", "--disable", "apps", "--disable", "multi_agent", "--disable", "skill_search", "--model", "{model}", "--config", "model_reasoning_effort=\"{reasoning_effort}\"", "--output-schema", "{response_schema_path}", "--color", "never", "--cd", "{working_directory}", "-"], "build": build, "cancellation_policy_digest": CANCELLATION_POLICY_DIGEST, "environment_names_digest": ENVIRONMENT_NAMES_DIGEST, "executable_digest": executable_digest, "executable_path": executable_path, "implementation_id": "codex-cli-v1", "limits": {"cleanup_reserve_ms": CLEANUP_RESERVE_MS, "drain_chunk_bytes": DRAIN_CHUNK_BYTES, "drain_reap_reserve_ms": DRAIN_REAP_RESERVE_MS, "identity_poll_ms": IDENTITY_POLL_MS, "input_bytes": INPUT_BYTES, "kill_grace_ms": KILL_GRACE_MS, "max_concurrency": 1, "stderr_bytes": STDERR_BYTES, "stdout_bytes": STDOUT_BYTES, "term_grace_ms": TERM_GRACE_MS, "timeout_seconds": timeout_seconds}, "model": model, "popen": {"binary": True, "bufsize": 0, "close_fds": True, "shell": False, "start_new_session": True, "stderr": "PIPE", "stdin": "PIPE", "stdout": "PIPE"}, "reasoning_effort": "high", "response_schema": CODEX_STRUCTURED_RESPONSE_SCHEMA, "response_schema_digest": payload_sha256(CODEX_STRUCTURED_RESPONSE_SCHEMA), "response_schema_file_mode": "0600", "schema_version": "1.0", "temporary_directory_mode": "0700"}

    def _remaining(self, deadline: float) -> int: return max(0, int((deadline - self._clock()) * 1000))

    def _temporary(self) -> _Temporary:
        if self._temporary_factory is not None: return self._temporary_factory()
        directory = tempfile.mkdtemp(prefix="forgecommand-codex-planner-"); os.chmod(directory, TEMPORARY_DIRECTORY_MODE)
        if stat.S_IMODE(os.stat(directory).st_mode) != TEMPORARY_DIRECTORY_MODE: raise ConfigurationError("temporary directory mode is invalid")
        schema = os.path.join(directory, "response.schema.json")
        fd = os.open(schema, os.O_WRONLY | os.O_CREAT | os.O_EXCL, RESPONSE_SCHEMA_FILE_MODE)
        data = canonical_json_bytes(CODEX_STRUCTURED_RESPONSE_SCHEMA)
        try:
            offset = 0
            while offset < len(data):
                count = os.write(fd, data[offset:])
                if not isinstance(count, int) or not 1 <= count <= len(data) - offset:
                    raise ConfigurationError("schema file write failed")
                offset += count
        finally: os.close(fd)
        if not stat.S_ISREG(os.stat(schema).st_mode) or stat.S_IMODE(os.stat(schema).st_mode) != RESPONSE_SCHEMA_FILE_MODE: raise ConfigurationError("schema file mode is invalid")
        return _Temporary(directory, schema, lambda: shutil.rmtree(directory))

    def _request(self, request: Mapping[str, Any]) -> tuple[PlannerRequest, Mapping[str, Any], bytes, str]:
        fields = ("repository_id", "base_sha", "prompt", "context", "created_at")
        text = request.get("prompt") if isinstance(request, Mapping) else None
        # The request text may be as long as a person may write (a 16 KB request was refused here before any tool started); every other field keeps the contract bound.
        wide = max(MAX_TEXT, len(text)) if isinstance(text, str) and len(text) <= PLANNER_PROMPT_CHARS else MAX_TEXT
        if isinstance(text, str) and wide > MAX_TEXT:
            _exact_mapping({**request, "prompt": ""}, fields, "PlannerRequest")
        body = _exact_mapping(request, fields, "PlannerRequest", max_text=wide)
        if (not isinstance(body["repository_id"], str) or not body["repository_id"].strip()
                or not isinstance(body["base_sha"], str) or not body["base_sha"].strip()
                or not isinstance(body["prompt"], str) or not body["prompt"].strip()
                or not isinstance(body["created_at"], str) or not body["created_at"].strip()
                or not isinstance(body["context"], dict)):
            raise ConfigurationError("PlannerRequest typed fields are invalid")
        parsed = PlannerRequest(**body)
        # Keep the pre-existing canonical bounded-object gate authoritative.
        detached = json.loads(canonical_json_bytes(body, max_text=wide).decode("utf-8"))
        prompt = canonical_json_bytes({"instruction": "Return only JSON matching the supplied schema. Read repository context only. For CLARIFICATION use nonempty questions and empty task_brief_json/plan_spec_json; for PLAN use empty questions and JSON-encoded TaskBrief/PlanSpec strings.", "planning_contract": planning_contract(parsed), "request": detached}, max_text=wide)
        if len(prompt) > INPUT_BYTES: raise ConfigurationError("planner input exceeds supervisor bound")
        return parsed, _freeze(detached, max_text=wide), prompt, hashlib.sha256(canonical_json_bytes(detached, max_text=wide)).hexdigest()

    def _decode_stdout(self, raw: bytes) -> dict[str, Any]:
        """The JSON object a tool's standard output carries (a tool kind whose output is wrapped overrides this)."""
        return _decode_response(raw)

    def _unknown(self) -> AssistantInvocationObservation: return AssistantInvocationObservation("UNKNOWN", None, "UNKNOWN_FAILURE")
    def _failed(self, failure: str) -> AssistantInvocationObservation: return AssistantInvocationObservation("FAILED", None, failure)

    def complete(self, request: Mapping[str, Any]) -> AssistantInvocationObservation:
        deadline = self._clock() + int(self.profile.envelope.payload["limits"]["timeout_seconds"])
        self.last_failure_detail = None
        try: parsed, _snapshot, prompt, request_digest = self._request(request)
        except Exception as exc:
            self.last_failure_detail = failure_detail(check=_check_name(exc) or "request_refused")
            return self._failed("VALIDATION_FAILURE")
        with self._lock:
            self._passive_finalize_locked(deadline)
            if self._active is not None or self._launching: return self._failed("CAPACITY_EXHAUSTION")
            self._launching = True
        if self._remaining(deadline) <= CLEANUP_RESERVE_MS:
            with self._lock: self._launching = False
            return self._unknown()
        try:
            lease = self.authority.launch_lease(request_digest, self._configuration_digest, self._remaining(deadline))
            if lease is None: raise AuthorityDenied("launch lease absent")
        except Exception:
            with self._lock: self._launching = False
            return self._failed("VALIDATION_FAILURE")
        unbound: _Active | None = None
        temporary: _Temporary | None = None
        child_created = False
        try:
            with lease:
                permit = lease.permit if isinstance(lease.permit, LaunchPermit) else LaunchPermit.from_object(lease.permit)
                self._validate_permit(permit, request_digest)
                temporary = self._temporary()
                dev, inode, digest = self._inspect(self.identity.executable_path)
                if digest != self.identity.executable_digest: raise ConfigurationError("executable changed before spawn")
                if self._remaining(deadline) <= CLEANUP_RESERVE_MS: raise AuthorityDenied("launch deadline exhausted")
                argv = self._argv(temporary, self._write_pictures(temporary, parsed))
                env = {name: self._environment[name] for name in sorted(ENVIRONMENT_NAMES) if name in self._environment}
                process = self._process_factory(argv, cwd=temporary.directory, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False, close_fds=True, start_new_session=True, bufsize=0)
                child_created = True
                # Capacity ownership exists from this point even if an
                # identity, worker, or binding operation subsequently fails.
                placeholder = _Active(process, temporary, _Workers(bytearray(), bytearray(), threads=[]), parsed, deadline, None, "LAUNCHING", (dev, inode))
                with self._lock: self._active = placeholder; self._launching = False
                try:
                    identity = self._initial_identity(process.pid, dev, inode, digest)
                except Exception:
                    workers = self._start_drainers(process)
                    self._close_stdin(process, workers)
                    unbound = _Active(process, temporary, workers, parsed, deadline, None, "UNBOUND_UNKNOWN", (dev, inode))
                else:
                    evidence = SpawnEvidence(**permit.to_object(), pid=identity.pid, boot_id=identity.boot_id, process_start_ticks=identity.process_start_ticks, process_group_id=identity.process_group_id)
                    workers = self._start_drainers(process)
                    try:
                        proof = lease.commit_binding(evidence)
                        proof = proof if isinstance(proof, BoundProcessProof) else BoundProcessProof.from_object(proof)
                        self._validate_proof(proof, evidence)
                    except Exception:
                        self._close_stdin(process, workers)
                        unbound = _Active(process, temporary, workers, parsed, deadline, None, "UNBOUND_UNKNOWN", (dev, inode))
                    else:
                        active = _Active(process, temporary, workers, parsed, deadline, proof, "BOUND_RUNNING", (dev, inode))
                        with self._lock: self._active = active; self._launching = False
                        if self._remaining(deadline) <= CLEANUP_RESERVE_MS:
                            self._close_stdin(process, workers)
                            active.phase = "BOUND_UNKNOWN"
                            unbound = active
                        else:
                            self._start_writer(process, workers, prompt)
        except AuthorityDenied:
            with self._lock: self._launching = False
            if temporary is not None and not child_created: temporary.cleanup()
            return self._failed("VALIDATION_FAILURE")
        except ConfigurationError:
            with self._lock: self._launching = False
            if temporary is not None and not child_created: temporary.cleanup()
            return self._failed("VALIDATION_FAILURE")
        except Exception:
            with self._lock: self._launching = False
            if temporary is not None and not child_created: temporary.cleanup()
            if child_created:
                with self._lock:
                    protected = self._active
                    if protected is not None:
                        self._close_stdin(protected.process, protected.workers)
                        protected.phase = "BOUND_UNKNOWN" if protected.proof is not None else "UNBOUND_UNKNOWN"
                return self._unknown()
            self._error_hook("SPAWN", "UNAVAILABLE_RUNTIME"); return self._failed("UNAVAILABLE_RUNTIME")
        if unbound is not None:
            # The lease is now exited: passive wait/reap cannot hold the
            # controller's invocation lock or become a provider wait in it.
            with self._lock:
                self._active = unbound; self._launching = False
                self._passive_finalize_locked(deadline)
            return self._unknown()
        return self._observe_complete(parsed, deadline)

    def _validate_permit(self, permit: LaunchPermit, request_digest: str) -> None:
        if (permit.request_digest != request_digest or permit.configuration_digest != self._configuration_digest or permit.adapter_id != self.profile.envelope.object_id or permit.adapter_digest != self.profile.digest or permit.executable_path != self.identity.executable_path or permit.executable_digest != self.identity.executable_digest or permit.environment_names_digest != ENVIRONMENT_NAMES_DIGEST or permit.limits_digest != self._limits_digest or permit.cancellation_policy_digest != CANCELLATION_POLICY_DIGEST):
            raise AuthorityDenied("launch permit mismatches")

    def _validate_proof(self, proof: BoundProcessProof, evidence: SpawnEvidence) -> None:
        for name in _SPAWN_FIELDS:
            if getattr(proof, name) != getattr(evidence, name): raise AuthorityDenied("bound proof mismatches")

    def _write_pictures(self, temporary: _Temporary, parsed: Any) -> list[str]:
        """Put the pictures a planner request asks to have attached into the private temporary folder (mode 0600, checked against their digests) and return their paths."""
        if not isinstance(parsed, PlannerRequest) or self.image_source is None:
            return []
        block = parsed.context.get("request_documents") if isinstance(parsed.context, dict) else None
        entries = [entry for entry in (block or {}).get("documents", []) if isinstance(entry, dict) and entry.get("attached_as_picture")] if isinstance(block, dict) else []
        paths: list[str] = []
        for number, entry in enumerate(entries[:4], 1):
            digest, size = entry.get("digest"), entry.get("size_bytes")
            if not isinstance(digest, str) or not isinstance(size, int) or not 0 < size <= 4 * 1024 * 1024:
                raise ConfigurationError("a picture the request asked to attach is not valid")
            data = self.image_source(digest, size)
            if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
                raise ConfigurationError("a picture the request asked to attach does not match its digest")
            kind = {b"\x89PNG": "png", b"\xff\xd8\xff": "jpg", b"GIF8": "gif", b"RIFF": "webp"}
            suffix = next((value for key, value in kind.items() if data.startswith(key)), "png")
            path = os.path.join(temporary.directory, f"picture-{number}.{suffix}")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                os.write(fd, data)
            finally:
                os.close(fd)
            paths.append(path)
        return paths

    def _argv(self, temporary: _Temporary, pictures: list[str] | None = None) -> list[str]:
        p = self.profile.envelope.payload
        images = [item for path in (pictures or []) for item in ("--image", path)]
        return [self.identity.executable_path, "exec", *images, "--ephemeral", "--ignore-user-config", "--ignore-rules", "--strict-config", "--sandbox", "read-only", "--skip-git-repo-check", "--disable", "shell_tool", "--disable", "browser_use", "--disable", "computer_use", "--disable", "apps", "--disable", "multi_agent", "--disable", "skill_search", "--model", p["model"], "--config", 'model_reasoning_effort="high"', "--output-schema", temporary.schema_path, "--color", "never", "--cd", temporary.directory, "-"]

    def _initial_identity(self, pid: int, dev: int, inode: int, digest: str) -> ProcessIdentity:
        if self._identity_reader is None: return _initial_identity(pid, self.identity.executable_path, dev, inode, digest)
        # Test readers receive an expected projection and must explicitly say MATCH.
        expected = ProcessIdentity(pid, "00000000-0000-0000-0000-000000000000", "1", pid, dev, inode, self.identity.executable_path, digest)
        read = self._identity_reader(pid, expected)
        if not isinstance(read, IdentityRead) or read.state != "MATCH" or read.identity is None: raise ConfigurationError("spawned process identity is unavailable")
        got = read.identity
        if got.pid != pid or got.process_group_id != pid or got.executable_path != self.identity.executable_path or got.executable_digest != digest or (got.executable_device, got.executable_inode) != (dev, inode): raise ConfigurationError("spawned process identity mismatches")
        return got

    def _start_drainers(self, process: Any) -> _Workers:
        workers = _Workers(bytearray(), bytearray(), threads=[])
        def drain(stream: Any, target: bytearray, stdout: bool) -> None:
            try:
                while True:
                    chunk = stream.read(DRAIN_CHUNK_BYTES)
                    if not isinstance(chunk, bytes): raise OSError("nonbinary pipe")
                    if not chunk:
                        if stdout: workers.stdout_eof = True
                        else: workers.stderr_eof = True
                        return
                    if len(target) < STDOUT_BYTES + 1: target.extend(chunk[:STDOUT_BYTES + 1 - len(target)])
                    if len(target) > STDOUT_BYTES:
                        if stdout: workers.stdout_overflow = True
                        else: workers.stderr_overflow = True
            except Exception:
                workers.failed = True
        for target, stream, stdout in ((workers.stdout, process.stdout, True), (workers.stderr, process.stderr, False)):
            thread = self._thread_factory(target=drain, args=(stream, target, stdout), daemon=True); workers.threads.append(thread); thread.start()
        return workers

    def _start_writer(self, process: Any, workers: _Workers, prompt: bytes) -> None:
        if len(prompt) > INPUT_BYTES:
            workers.failed = True
            self._close_stdin(process, workers)
            return
        def write() -> None:
            try:
                offset = 0
                while offset < len(prompt):
                    count = process.stdin.write(prompt[offset:offset + DRAIN_CHUNK_BYTES])
                    if not isinstance(count, int) or not 1 <= count <= min(DRAIN_CHUNK_BYTES, len(prompt) - offset): raise OSError("short write")
                    offset += count
            except Exception: workers.failed = True
            finally: self._close_stdin(process, workers)
        writer = self._thread_factory(target=write, daemon=True); workers.threads.append(writer); writer.start()

    def _close_stdin(self, process: Any, workers: _Workers) -> None:
        if not workers.stdin_closed:
            try:
                process.stdin.close()
                workers.stdin_closed = True
            except Exception:
                workers.failed = True

    def _read_identity(self, active: _Active) -> IdentityRead:
        if active.proof is None: return IdentityRead("UNREADABLE")
        expected = ProcessIdentity(active.proof.pid, active.proof.boot_id, active.proof.process_start_ticks, active.proof.process_group_id, active.inspection[0], active.inspection[1], active.proof.executable_path, active.proof.executable_digest)
        if self._identity_reader is None: return _default_identity_reader(expected.pid, expected)
        try:
            read = self._identity_reader(expected.pid, expected)
            if not isinstance(read, IdentityRead): return IdentityRead("UNREADABLE")
            if read.state == "MATCH" and read.identity != expected: return IdentityRead("MISMATCH")
            return read
        except Exception: return IdentityRead("UNREADABLE")

    def _observe_complete(self, request: PlannerRequest, deadline: float) -> AssistantInvocationObservation:
        while self._remaining(deadline) > CLEANUP_RESERVE_MS:
            stop_kind: str | None = None
            with self._lock:
                active = self._active
                if active is None: return self._unknown()
                if active.workers.stdout_overflow: stop_kind = "STDOUT_LIMIT"
                elif active.workers.stderr_overflow: stop_kind = "STDERR_LIMIT"
                if active.workers.failed: return self._unknown()
                try: status = active.process.poll()
                except Exception:
                    active.phase = "BOUND_UNKNOWN"
                    return self._unknown()
            if stop_kind is not None: return self._internal_cancel(active, stop_kind, deadline)
            if status is not None: break
            # Injected monotonic clocks used by tests may advance without sleep.
            self._sleep(min(IDENTITY_POLL_MS / 1000, max(0.001, self._remaining(deadline) / 1000)))
        with self._lock:
            active = self._active
        if active is None: return self._unknown()
        try: live = active.process.poll() is None
        except Exception:
            active.phase = "BOUND_UNKNOWN"
            return self._unknown()
        if live: return self._internal_cancel(active, "TIMEOUT", deadline)
        if not self._finalize_passive(active, deadline): return self._unknown()
        if active.workers.stdout_overflow: return self._internal_cancel(active, "STDOUT_LIMIT", deadline)
        if active.workers.stderr_overflow: return self._internal_cancel(active, "STDERR_LIMIT", deadline)
        if active.workers.failed or active.process.returncode != 0:
            self._note_failure(active, request, check=None)
            return self._unknown() if active.process.returncode != 0 else self._failed("MALFORMED_RESULT")
        return self._publish_result(active, request)

    def _note_failure(self, active: _Active, request: Any, *, check: str | None) -> None:
        """Keep a bounded, redacted account of why this planner run failed (issue 189) for the controller to put in the route evidence.  Never the request text, never a secret."""
        try:
            text = request.prompt if isinstance(getattr(request, "prompt", None), str) else None
            self.last_failure_detail = failure_detail(exit_code=active.process.returncode, error_output=bytes(active.workers.stderr), output_chars=len(active.workers.stdout),
                                                      check=check, request_text=text)
        except (AttributeError, TypeError, ValueError):    # visibility only: a failure to describe a failure changes nothing
            self.last_failure_detail = None

    def _publish_result(self, active: _Active, request: PlannerRequest) -> AssistantInvocationObservation:
        """Publish only a fully reaped/EOF-complete, controller-untrusted result."""
        try:
            if active.process.returncode != 0 or active.workers.stdout_overflow or active.workers.stderr_overflow or active.workers.failed:
                raise StructuredAgentMalformed("provider result is not a valid completed result")
            raw = bytes(active.workers.stdout)
            if len(raw) > STDOUT_BYTES: raise StructuredAgentMalformed("output exceeds limit")
            parsed = decode_codex_structured_response(self._decode_stdout(raw), request)
            if isinstance(parsed, Clarification): observation = AssistantInvocationObservation("CLARIFICATION", _freeze({"questions": list(parsed.questions)}), None)
            elif isinstance(parsed, StructuredPlan): observation = AssistantInvocationObservation("SUCCEEDED", _freeze({"task_brief": parsed.brief.to_object(), "plan_spec": parsed.plan_spec.to_object()}), None)
            elif hasattr(parsed, "members") and hasattr(parsed, "to_object"): observation = AssistantInvocationObservation("SUCCEEDED", _freeze(parsed.to_object()), None)   # a plan for each member of a group (Stage 17b.3b)
            else: raise StructuredAgentMalformed("unknown structured result")
            if len(canonical_json_bytes(dict(observation.output or {}))) > STDOUT_BYTES: raise StructuredAgentMalformed("output snapshot exceeds limit")
            active.final = observation
            if self._release_locked(active): return observation
            # A cleanup failure/overrun is not a published local result and
            # must never be reused by a later cancellation as RESULT_WON.
            active.final = None
            return self._unknown()
        except Exception as exc:
            self._note_failure(active, request, check=plan_check_of(str(exc)) or _check_name(exc))
            self._release_locked(active)
            return self._failed("MALFORMED_RESULT")

    def _join_workers(self, active: _Active, deadline: float) -> bool:
        for worker in active.workers.threads or []:
            remaining = self._remaining(deadline) / 1000
            if remaining <= 0: return False
            worker.join(remaining)
            if worker.is_alive(): return False
        return active.workers.stdin_closed and active.workers.stdout_eof and active.workers.stderr_eof and not active.workers.failed

    def _finalize_passive(self, active: _Active, deadline: float) -> bool:
        self._close_stdin(active.process, active.workers)
        try:
            remaining = self._remaining(deadline) / 1000
            if remaining <= 0: return False
            status = active.process.wait(timeout=remaining)
            try: still_live = active.process.poll() is None
            except Exception: return False
            if (isinstance(status, bool) or not isinstance(status, int) or still_live):
                return False
        except Exception: return False
        return self._join_workers(active, deadline)

    def _release_locked(self, active: _Active) -> bool:
        if self._active is active:
            if self._remaining(active.deadline) <= 0:
                active.phase = "BOUND_UNKNOWN"
                return False
            if active.cleanup_thread is None:
                result = {"ok": False}
                def cleanup() -> None:
                    try:
                        active.temporary.cleanup()
                        result["ok"] = True
                    except Exception:
                        self._error_hook("CLEANUP", "UNKNOWN_FAILURE")
                try:
                    active.cleanup_result = result
                    active.cleanup_thread = self._thread_factory(target=cleanup, daemon=True)
                    active.cleanup_thread.start()
                except Exception:
                    self._error_hook("CLEANUP", "UNKNOWN_FAILURE")
                    active.phase = "BOUND_UNKNOWN"
                    return False
            active.cleanup_thread.join(self._remaining(active.deadline) / 1000)
            if active.cleanup_thread.is_alive() or active.cleanup_result is None or not active.cleanup_result["ok"]:
                active.phase = "BOUND_UNKNOWN"
                return False
            if self._clock() > active.deadline:
                active.phase = "BOUND_UNKNOWN"
                return False
            self._active = None
        return True

    def _passive_finalize_locked(self, deadline: float) -> None:
        active = self._active
        try: exited = active is not None and active.process.poll() is not None
        except Exception:
            if active is not None: active.phase = "BOUND_UNKNOWN"
            return
        if exited and self._finalize_passive(active, deadline): self._release_locked(active)

    def _internal_cancel(self, active: _Active, kind: str, deadline: float) -> AssistantInvocationObservation:
        if active.proof is None: return self._unknown()
        try:
            remaining = min(7000, self._remaining(deadline))
            request = self.authority.request_cancel(active.proof, kind, remaining)
            request = request if isinstance(request, AssistantCancelRequest) else AssistantCancelRequest.from_object(request)
            if request.request_kind != kind or request.remaining_ms > remaining: return self._unknown()
            result = self.cancel(request)
            if result.outcome == "RESULT_WON" and active.final is not None:
                return active.final
            return self._map_cancel(result, kind)
        except Exception: return self._unknown()

    def _map_cancel(self, result: AssistantCancelObservation, kind: str) -> AssistantInvocationObservation:
        if result.outcome != "STOP_PROVEN": return self._unknown()
        return AssistantInvocationObservation("CANCELED" if kind == "OPERATOR" else "FAILED", None, {"OPERATOR": "CANCELLATION", "TIMEOUT": "TIMEOUT", "STDOUT_LIMIT": "MALFORMED_RESULT", "STDERR_LIMIT": "MALFORMED_RESULT", "CONTROLLER_ABORT": "INTERNAL_CONTROLLER_FAILURE"}[kind])

    def cancel(self, request: AssistantCancelRequest) -> AssistantCancelObservation:
        # This deadline starts before authority arbitration.  Authorization is
        # part of the caller's one cancellation window, not a fresh stop
        # budget that can be minted after a slow SQLite read.
        received_at = self._clock()
        try:
            if not isinstance(request, AssistantCancelRequest): request = AssistantCancelRequest.from_object(request)  # type: ignore[arg-type]
            proof = self.authority.authorize_cancel(request)
            if not self._proof_projects(proof, request.to_object()): return self._cancel_unknown()
        except Exception: return self._cancel_unknown()
        key = tuple(request.to_object()[field] for field in ("cancellation_id", "cancel_requested_event_id", "cancel_requested_event_digest", "request_kind", "process_binding_id", "process_binding_digest", "pid", "boot_id", "process_start_ticks", "process_group_id"))
        wait_for: threading.Event | None = None
        finalize_result = False
        with self._lock:
            if self._replay is not None and self._replay[0] == key:
                return self._replay[2] if request.remaining_ms <= self._replay[1] else self._cancel_unknown()
            active = self._active
            if active is None or active.proof is None or active.phase not in {"BOUND_RUNNING", "FINALIZING", "STOPPING", "BOUND_UNKNOWN"} or not self._matches_request(active.proof, request): return self._cancel_unknown()
            if active.cancel_key is not None:
                if active.cancel_key != key or active.cancel_remaining_ms is None or request.remaining_ms > active.cancel_remaining_ms:
                    return self._cancel_unknown()
                if active.cancel_final is not None: return active.cancel_final
                wait_for = active.cancel_done
            else:
                active.cancel_key = key; active.cancel_remaining_ms = request.remaining_ms
                try: exited = active.process.poll() is not None
                except Exception:
                    active.phase = "BOUND_UNKNOWN"; active.cancel_final = self._cancel_unknown(); active.cancel_done.set()
                    return active.cancel_final
                if active.phase != "STOPPING" and exited:
                    active.phase = "FINALIZING"; finalize_result = True
                else:
                    active.stopping = True; active.phase = "STOPPING"
        if wait_for is not None:
            # An exact replay shares the one local stop.  Its smaller budget
            # bounds only this caller's observation; it never extends stop.
            wait_for.wait(max(0, min(request.remaining_ms, self._remaining(active.deadline))) / 1000)
            with self._lock:
                return active.cancel_final if active.cancel_final is not None else self._cancel_unknown()
        if finalize_result:
            deadline = min(active.deadline, received_at + min(request.remaining_ms, 7000) / 1000)
            if self._finalize_passive(active, deadline):
                observation = self._publish_result(active, active.request)
                if observation.outcome in {"SUCCEEDED", "CLARIFICATION"}:
                    result = AssistantCancelObservation("RESULT_WON", "NONE", True, self._exit_code(active), None)
                elif self._active is active:
                    result = self._cancel_unknown()
                else:
                    result = AssistantCancelObservation("STOP_PROVEN", "NONE", True, self._exit_code(active), {"OPERATOR": "CANCELLATION", "TIMEOUT": "TIMEOUT", "STDOUT_LIMIT": "MALFORMED_RESULT", "STDERR_LIMIT": "MALFORMED_RESULT", "CONTROLLER_ABORT": "INTERNAL_CONTROLLER_FAILURE"}[request.request_kind])
            else:
                result = self._cancel_unknown()
            try:
                self.authority.record_cancel_observation(request, result)
            except Exception:
                result = self._cancel_unknown(result.signal_stage)
            with self._lock:
                active.cancel_final = result; active.cancel_done.set()
                if result.outcome in {"STOP_PROVEN", "RESULT_WON"}: self._replay = (key, request.remaining_ms, result)
                return result
        result = self._stop(active, request, deadline=min(active.deadline, received_at + min(request.remaining_ms, 7000) / 1000))
        try:
            self.authority.record_cancel_observation(request, result)
        except Exception:
            result = self._cancel_unknown(result.signal_stage)
        with self._lock:
            active.cancel_final = result
            active.cancel_done.set()
            if result.outcome == "STOP_PROVEN": self._replay = (key, request.remaining_ms, result)
            return result

    @staticmethod
    def _proof_projects(proof: Any, request: Mapping[str, Any]) -> bool:
        try:
            body = proof.to_object() if hasattr(proof, "to_object") else dict(proof)
            return set(body) == set(request) and all(body[key] == value for key, value in request.items())
        except Exception: return False

    @staticmethod
    def _cancel_unknown(stage: str = "NONE") -> AssistantCancelObservation: return AssistantCancelObservation("UNKNOWN", stage, False, None, "UNKNOWN_FAILURE")

    @staticmethod
    def _matches_request(proof: BoundProcessProof, request: AssistantCancelRequest) -> bool:
        return all(getattr(proof, name) == getattr(request, name) for name in ("invocation_id", "invocation_digest", "session_id", "instance_id", "process_binding_id", "process_binding_digest", "pid", "boot_id", "process_start_ticks", "process_group_id"))

    def _stop(self, active: _Active, request: AssistantCancelRequest, *, deadline: float | None = None) -> AssistantCancelObservation:
        deadline = deadline if deadline is not None else min(active.deadline, self._clock() + min(request.remaining_ms, 7000) / 1000)
        self._close_stdin(active.process, active.workers)
        if active.final is not None: return AssistantCancelObservation("RESULT_WON", "NONE", True, self._exit_code(active), None)
        stage = active.signal_stage
        signal_deadline = deadline - DRAIN_REAP_RESERVE_MS / 1000
        if self._clock() >= signal_deadline:
            active.phase = "BOUND_UNKNOWN"
            return self._cancel_unknown(stage)
        read = self._read_identity(active)
        if read.state in {"MISMATCH", "UNREADABLE"}:
            active.identity_ambiguous = True; active.phase = "BOUND_UNKNOWN"; return self._cancel_unknown(stage)
        if read.state == "MATCH":
            try: self._signal_sender(-active.proof.pid, signal.SIGTERM); stage = active.signal_stage = "TERM"
            except ProcessLookupError: read = self._read_identity(active)
            except Exception: active.phase = "BOUND_UNKNOWN"; return self._cancel_unknown(stage)
        term_end = min(signal_deadline, self._clock() + TERM_GRACE_MS / 1000)
        if not self._wait_authenticated(active, term_end):
            if self._clock() >= signal_deadline:
                active.phase = "BOUND_UNKNOWN"
                return self._cancel_unknown(stage)
            read = self._read_identity(active)
            if read.state != "MATCH" or active.identity_ambiguous:
                if read.state in {"MISMATCH", "UNREADABLE"}: active.identity_ambiguous = True
                active.phase = "BOUND_UNKNOWN"; return self._cancel_unknown(stage)
            try: self._signal_sender(-active.proof.pid, signal.SIGKILL); stage = active.signal_stage = "KILL"
            except ProcessLookupError: pass
            except Exception: active.phase = "BOUND_UNKNOWN"; return self._cancel_unknown(stage)
            if not self._wait_authenticated(active, min(signal_deadline, self._clock() + KILL_GRACE_MS / 1000)):
                active.phase = "BOUND_UNKNOWN"
                return self._cancel_unknown(stage)
        if not self._finalize_passive(active, deadline): active.phase = "BOUND_UNKNOWN"; return self._cancel_unknown(stage)
        result = AssistantCancelObservation("STOP_PROVEN", stage, True, self._exit_code(active), {"OPERATOR": "CANCELLATION", "TIMEOUT": "TIMEOUT", "STDOUT_LIMIT": "MALFORMED_RESULT", "STDERR_LIMIT": "MALFORMED_RESULT", "CONTROLLER_ABORT": "INTERNAL_CONTROLLER_FAILURE"}[request.request_kind])
        result.validate_for(request)
        with self._lock:
            return result if self._release_locked(active) else self._cancel_unknown(stage)

    def _wait_authenticated(self, active: _Active, until: float) -> bool:
        def absent_after_unreadable() -> bool | None:
            """Accept only a fresh post-exit ABSENT observation.

            A transient procfs read failure just after a signal is not a PID
            reuse proof. While the owned child still polls as running, wait
            within the existing grace deadline without sending another signal.
            It can be reconciled only when a later poll proves the child exited
            and a new identity read proves that exact PID is absent. MISMATCH is
            always ambiguity.
            """
            try:
                if active.process.poll() is None:
                    return None
            except Exception:
                active.identity_ambiguous = True
                return False
            post_exit = self._read_identity(active)
            if post_exit.state != "ABSENT":
                active.identity_ambiguous = True
                return False
            return True

        while self._clock() < until:
            try: exited = active.process.poll() is not None
            except Exception:
                active.identity_ambiguous = True; return False
            if exited:
                read = self._read_identity(active)
                if read.state == "ABSENT": return True
                if read.state == "UNREADABLE": return absent_after_unreadable() is True
                active.identity_ambiguous = True
                return False
            read = self._read_identity(active)
            if read.state == "UNREADABLE":
                resolved = absent_after_unreadable()
                if resolved is not None:
                    return resolved
                self._sleep(min(IDENTITY_POLL_MS / 1000, max(0.001, until - self._clock())))
                continue
            if read.state == "MISMATCH": active.identity_ambiguous = True; return False
            if read.state != "MATCH": active.identity_ambiguous = True; return False
            self._sleep(min(IDENTITY_POLL_MS / 1000, max(0.001, until - self._clock())))
        try: exited = active.process.poll() is not None
        except Exception: active.identity_ambiguous = True; return False
        if not exited: return False
        read = self._read_identity(active)
        if read.state == "ABSENT": return True
        if read.state == "UNREADABLE": return absent_after_unreadable() is True
        active.identity_ambiguous = True
        return False

    @staticmethod
    def _exit_code(active: _Active) -> int | None:
        value = getattr(active.process, "returncode", None)
        return value if isinstance(value, int) and not isinstance(value, bool) and -2_147_483_648 <= value <= 2_147_483_647 else None

    def telemetry(self, request: AssistantTelemetryRequest) -> AssistantTelemetryObservation:
        if not isinstance(request, AssistantTelemetryRequest): request = AssistantTelemetryRequest.from_object(request)  # type: ignore[arg-type]
        proof = self.authority.authorize_telemetry(request)
        if not self._proof_projects(proof, request.to_object()): raise AuthorityDenied("telemetry authority mismatches")
        return AssistantTelemetryObservation("NOT_REPORTED", None, None, None, None, None, None, None, None, "NOT_REPORTED_BY_ADAPTER")


class ToolPlannerProcessSupervisor(CodexPlannerProcessSupervisor):
    """The one-process planner supervisor for every kind of agent command-line tool a connection can name (Stage 17b.1, D-038).

    It is the planner supervisor above with the per-kind parts made data: the profile id is named for the exact configuration (``tool-<digest>-planner-v1``), the provider comes from the
    kind, and the model, the effort and the program's build are bound into the configuration digest, so a connection whose model, effort or tool build changed has a different profile and
    cannot reuse an old one.  The sandbox, the environment allow-list, the limits, the launch lease, the binding and the cancellation machinery are the same code for every kind."""

    def __init__(self, profile: AssistantAdapterProfile, inspected_identity: InspectedExecutableIdentity | Mapping[str, Any], authority: SupervisorAuthority, *,
                 reasoning_effort: str | None = None, **kwargs: Any) -> None:
        kind = profile.envelope.payload["adapter_kind"]
        if kind not in TOOL_KINDS:
            raise ConfigurationError("agent tool supervisor kind is not known")
        self.kind = kind
        self.descriptor = TOOL_DESCRIPTORS[kind]
        self.reasoning_effort = reasoning_effort
        super().__init__(profile, inspected_identity, authority, **kwargs)

    def _spec(self, model: str):
        from .agent_tools import ToolSpec
        return ToolSpec(self.kind, model, self.reasoning_effort, self.identity.executable_path)

    def _validate_construction(self) -> tuple[str, str]:
        p = self.profile.envelope.payload
        exact_caps = {"structured_output": True, "tools_disabled": True, "read_only": True, "cancellation": True, "offline": False, "usage_reporting": False}
        if (not TOOL_PLANNER_PROFILE_ID.fullmatch(self.profile.envelope.object_id) or p["adapter_kind"] != self.kind or p["adapter_protocol"] != ASSISTANT_PROTOCOL
                or p["provider"] != TOOL_KINDS[self.kind].provider or not _MODEL_NAME.fullmatch(str(p["model"])) or p["endpoint_binding"] is not None
                or tuple(p["roles"]) != ("planner",) or p["network_policy"] != "PROVIDER_REQUIRED" or p["credential_profile_id"] is not None or p["qualification_binding"] is not None
                or dict(p["capabilities"]) != exact_caps):
            raise ConfigurationError("agent tool supervisor profile is not frozen")
        if self.reasoning_effort is not None and self.reasoning_effort not in TOOL_KINDS[self.kind].efforts:
            raise ConfigurationError("agent tool supervisor effort is not one the tool offers")
        limits = dict(p["limits"])
        if (isinstance(limits["timeout_seconds"], bool) or not isinstance(limits["timeout_seconds"], int) or not 1 <= limits["timeout_seconds"] <= 86400
                or limits["input_bytes"] != INPUT_BYTES or limits["output_bytes"] != STDOUT_BYTES or limits["stderr_bytes"] != STDERR_BYTES or limits["max_concurrency"] != 1):
            raise ConfigurationError("agent tool supervisor limits are not frozen")
        path = os.path.realpath(str(p["executable"]))
        if path != p["executable"] or path != self.identity.executable_path or p["build"] != self.identity.build or p["harness_digest"] != self.identity.executable_digest:
            raise ConfigurationError("agent tool supervisor inspected identity mismatches profile")
        dev, inode, digest = self._inspect(path)
        del dev, inode
        if digest != self.identity.executable_digest:
            raise ConfigurationError("agent tool executable digest mismatches profile")
        limits_digest = payload_sha256({"limits": limits})
        configuration = self.tool_configuration_object(self.kind, path, digest, p["build"], p["model"], self.reasoning_effort, limits["timeout_seconds"])
        configuration_digest = payload_sha256(configuration)
        if p["configuration_digest"] != configuration_digest:
            raise ConfigurationError("agent tool configuration digest mismatches profile")
        return configuration_digest, limits_digest

    @staticmethod
    def tool_configuration_object(kind: str, executable_path: str, executable_digest: str, build: str, model: str, effort: str | None, timeout_seconds: int) -> dict[str, Any]:
        """What the configuration digest covers: the kind, the exact program and build, the model and the effort, the response schema, the limits and the fixed process shape."""
        from .agent_tools import ToolSpec, tool_argv
        spec = ToolSpec(kind, "{model}", "{reasoning_effort}" if effort else None, "{executable_path}")
        argv_template = tool_argv(spec, "{executable_path}", directory="{working_directory}", schema_path="{response_schema_path}", schema=CODEX_STRUCTURED_RESPONSE_SCHEMA)
        body = CodexPlannerProcessSupervisor.configuration_object(executable_path, executable_digest, build, model, timeout_seconds)
        body["implementation_id"] = TOOL_DESCRIPTORS[kind].implementation_id
        body["argv_template"] = argv_template
        body["adapter_kind"] = kind
        body["reasoning_effort"] = effort
        return body

    def _argv(self, temporary: _Temporary, pictures: list[str] | None = None) -> list[str]:
        from .agent_tools import tool_argv
        return tool_argv(self._spec(self.profile.envelope.payload["model"]), self.identity.executable_path, directory=temporary.directory, schema_path=temporary.schema_path,
                         schema=CODEX_STRUCTURED_RESPONSE_SCHEMA, images=tuple(pictures or ()))

    def _request(self, request: Mapping[str, Any]) -> tuple[PlannerRequest, Mapping[str, Any], bytes, str]:
        parsed, snapshot, prompt, digest = super()._request(request)
        from .agent_tools import prompt_with_schema
        text = prompt_with_schema(self._spec(self.profile.envelope.payload["model"]), prompt.decode("utf-8"), CODEX_STRUCTURED_RESPONSE_SCHEMA).encode("utf-8")
        if len(text) > INPUT_BYTES:
            raise ConfigurationError("planner input exceeds supervisor bound")
        return parsed, snapshot, text, digest

    def _write_pictures(self, temporary: _Temporary, parsed: Any) -> list[str]:
        return super()._write_pictures(temporary, parsed) if self.kind == CODEX_CLI_KIND else []

    def _decode_stdout(self, raw: bytes) -> dict[str, Any]:
        from .agent_tools import reply_object
        try:
            return reply_object(self._spec(self.profile.envelope.payload["model"]), raw.decode("utf-8"), operation="planning request")
        except UnicodeDecodeError as exc:
            raise StructuredAgentMalformed("tool output is not text") from exc


class CodexEnvironmentReviewProcessSupervisor(CodexPlannerProcessSupervisor):
    """The one qualified-Codex reviewer facade.

    This intentionally reuses the planner's process, binding, cancellation and
    telemetry machinery.  Only the closed request/response codec and profile
    projection differ; it is not a configurable provider abstraction.
    """

    descriptor = CODEX_CLI_V1
    adapter_id = "codex-environment-review-v1"
    response_schema = REVIEW_RESPONSE_SCHEMA
    prompt_codec_id = REVIEW_PROMPT_CODEC_ID
    lifecycle_prompt_codec_digest = LIFECYCLE_REVIEW_PROMPT_CODEC_DIGEST

    def __init__(self, *args: Any, reviewer_identity: Mapping[str, Any], **kwargs: Any) -> None:
        self._reviewer_identity = json.loads(canonical_json_bytes(dict(reviewer_identity)).decode("utf-8"))
        super().__init__(*args, **kwargs)

    def _validate_construction(self) -> tuple[str, str]:
        p = self.profile.envelope.payload
        capabilities = {"structured_output": True, "tools_disabled": True,
                        "read_only": True, "cancellation": True,
                        "offline": False, "usage_reporting": False}
        if (self.profile.envelope.object_id != self.adapter_id
                or p["adapter_kind"] != "codex-cli"
                or p["adapter_protocol"] != ASSISTANT_PROTOCOL
                or p["provider"] != "openai" or p["endpoint_binding"] is not None
                or tuple(p["roles"]) != ("reviewer",)
                or p["network_policy"] != "PROVIDER_REQUIRED"
                or p["credential_profile_id"] is not None
                or dict(p["capabilities"]) != capabilities):
            raise ConfigurationError("Codex environment reviewer profile is not frozen")
        limits = dict(p["limits"])
        if (isinstance(limits["timeout_seconds"], bool)
                or not isinstance(limits["timeout_seconds"], int)
                or not 30 <= limits["timeout_seconds"] <= 300
                or limits["input_bytes"] != 32_768
                or limits["output_bytes"] != STDOUT_BYTES
                or limits["stderr_bytes"] != STDERR_BYTES
                or limits["max_concurrency"] != 1):
            raise ConfigurationError("Codex environment reviewer limits are not frozen")
        binding = p["qualification_binding"]
        binding_names = {"fleet_id", "manifest_digest", "capability_id", "activation_event_id",
                         "activation_event_digest", "activation_epoch", "qualification_id",
                         "qualification_digest", "expires_at", "qualification_config_digest"}
        if not isinstance(binding, Mapping) or set(binding) != binding_names:
            raise ConfigurationError("Codex environment reviewer qualification is invalid")
        if (not all(isinstance(binding[name], str) and binding[name] for name in binding_names - {"activation_epoch"})
                or isinstance(binding["activation_epoch"], bool)
                or not isinstance(binding["activation_epoch"], int)
                or binding["activation_epoch"] < 1):
            raise ConfigurationError("Codex environment reviewer qualification is invalid")
        if (not isinstance(self._reviewer_identity, dict)
                or set(self._reviewer_identity) != {"capability_id", "endpoint_id", "runtime_identity"}
                or self._reviewer_identity.get("capability_id") != binding["capability_id"]
                or not isinstance(self._reviewer_identity.get("endpoint_id"), str)
                or not isinstance(self._reviewer_identity.get("runtime_identity"), dict)):
            raise ConfigurationError("Codex environment reviewer identity is invalid")
        path = os.path.realpath(str(p["executable"]))
        if (path != p["executable"] or path != self.identity.executable_path
                or p["build"] != self.identity.build
                or p["harness_digest"] != self.identity.executable_digest):
            raise ConfigurationError("Codex environment reviewer identity mismatches profile")
        _dev, _inode, digest = self._inspect(path)
        if digest != self.identity.executable_digest:
            raise ConfigurationError("Codex environment reviewer executable changed")
        configuration = self.configuration_object(
            path, digest, p["build"], p["model"], limits["timeout_seconds"],
            dict(binding), self._reviewer_identity,
        )
        configuration_digest = payload_sha256(configuration)
        if p["configuration_digest"] != configuration_digest:
            raise ConfigurationError("Codex environment reviewer configuration mismatches profile")
        return configuration_digest, payload_sha256({"limits": limits})

    @classmethod
    def configuration_object(cls, executable_path: str, executable_digest: str,
                             build: str, model: str, timeout_seconds: int,
                             qualification_binding: Mapping[str, Any],
                             reviewer_identity: Mapping[str, Any]) -> dict[str, Any]:
        body = CodexPlannerProcessSupervisor.configuration_object(
            executable_path, executable_digest, build, model, timeout_seconds)
        body["implementation_id"] = cls.adapter_id
        body["prompt_codec_id"] = cls.prompt_codec_id
        body["prompt_codec_digest"] = cls.lifecycle_prompt_codec_digest
        body["response_schema"] = cls.response_schema
        body["response_schema_digest"] = payload_sha256(cls.response_schema)
        body["limits"] = {**body["limits"], "input_bytes": 32_768,
                          "timeout_seconds": timeout_seconds}
        body["qualification_binding"] = json.loads(canonical_json_bytes(dict(qualification_binding)).decode("utf-8"))
        body["reviewer_identity"] = json.loads(canonical_json_bytes(dict(reviewer_identity)).decode("utf-8"))
        return body

    def _temporary(self) -> _Temporary:
        if self._temporary_factory is not None:
            return self._temporary_factory()
        directory = tempfile.mkdtemp(prefix="forgecommand-codex-environment-review-")
        os.chmod(directory, TEMPORARY_DIRECTORY_MODE)
        if stat.S_IMODE(os.stat(directory).st_mode) != TEMPORARY_DIRECTORY_MODE:
            raise ConfigurationError("temporary directory mode is invalid")
        schema = os.path.join(directory, "review-response.schema.json")
        fd = os.open(schema, os.O_WRONLY | os.O_CREAT | os.O_EXCL, RESPONSE_SCHEMA_FILE_MODE)
        try:
            data = canonical_json_bytes(self.response_schema)
            offset = 0
            while offset < len(data):
                wrote = os.write(fd, data[offset:])
                if not isinstance(wrote, int) or not 1 <= wrote <= len(data) - offset:
                    raise ConfigurationError("schema file write failed")
                offset += wrote
        finally:
            os.close(fd)
        return _Temporary(directory, schema, lambda: shutil.rmtree(directory))

    def _request(self, request: Mapping[str, Any]) -> tuple[Mapping[str, Any], Mapping[str, Any], bytes, str]:
        names = ("schema_version", "execution_id", "node_id", "task_id", "attempt_id", "reviewer", "evidence")
        body = _exact_mapping(request, names, "EnvironmentReviewRequest")
        if (body["schema_version"] != "1.0" or not all(isinstance(body[name], str) and body[name]
                for name in ("execution_id", "node_id", "task_id", "attempt_id"))
                or not isinstance(body["reviewer"], dict) or not isinstance(body["evidence"], dict)):
            raise ConfigurationError("environment review request is invalid")
        bound = self.profile.envelope.payload["qualification_binding"]
        reviewer = body["reviewer"]
        # The profile binds the selected capability/activation/qualification;
        # request identity must be the exact detached selected identity.
        if (reviewer != self._reviewer_identity
                or reviewer.get("capability_id") != bound["capability_id"]):
            raise ConfigurationError("environment review request identity is invalid")
        detached = json.loads(canonical_json_bytes(body).decode("utf-8"))
        prompt = self._review_prompt(detached).encode("utf-8")
        if len(prompt) > 32_768:
            raise ConfigurationError("environment review input exceeds supervisor bound")
        return detached, _freeze(detached), prompt, hashlib.sha256(canonical_json_bytes(detached)).hexdigest()

    def _publish_result(self, active: _Active, request: Mapping[str, Any]) -> AssistantInvocationObservation:
        try:
            if active.process.returncode != 0 or active.workers.stdout_overflow or active.workers.stderr_overflow or active.workers.failed:
                raise StructuredAgentMalformed("review result is not complete")
            raw = bytes(active.workers.stdout)
            if len(raw) > STDOUT_BYTES:
                raise StructuredAgentMalformed("review result exceeds bound")
            parsed = self._parse_review(_decode_response(raw), request)
            output = _freeze(self._output_object(parsed))
            observation = AssistantInvocationObservation("SUCCEEDED", output, None)
            active.final = observation
            if self._release_locked(active):
                return observation
            active.final = None
            return self._unknown()
        except Exception:
            self._release_locked(active)
            return self._failed("MALFORMED_RESULT")

    def _review_prompt(self, request: Mapping[str, Any]) -> str:
        return review_prompt(request)

    def _parse_review(self, body: dict[str, Any], request: Mapping[str, Any]) -> Any:
        return validate_review_response(body)

    @staticmethod
    def _output_object(parsed: Any) -> dict[str, Any]:
        return {"decision": parsed.decision, "summary": parsed.summary,
                "findings": list(parsed.findings), "rework_instructions": list(parsed.rework_instructions)}


class CodexEnvironmentReviewV2ProcessSupervisor(CodexEnvironmentReviewProcessSupervisor):
    """Immutable structured-response-v2 reviewer profile; v1 remains readable."""
    adapter_id = "codex-environment-review-v2"
    response_schema = QUALIFIED_REVIEW_RESPONSE_SCHEMA
    prompt_codec_id = QUALIFIED_REVIEW_PROMPT_CODEC_ID
    lifecycle_prompt_codec_digest = QUALIFIED_LIFECYCLE_REVIEW_PROMPT_CODEC_DIGEST

    def _review_prompt(self, request: Mapping[str, Any]) -> str:
        from .structured_agents import qualified_review_prompt
        return qualified_review_prompt(request)

    def _parse_review(self, body: dict[str, Any], request: Mapping[str, Any]) -> Any:
        return validate_qualified_review_response(body, request["evidence"])

    @staticmethod
    def _output_object(parsed: Any) -> dict[str, Any]:
        return {"response_version": parsed.response_version, "decision": parsed.decision,
                "summary": parsed.summary, "findings": list(parsed.findings),
                "rework_instructions": list(parsed.rework_instructions),
                "semantic_findings": list(parsed.semantic_findings),
                "semantic_actions": list(parsed.semantic_actions)}
