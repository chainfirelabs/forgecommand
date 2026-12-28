"""Safe, deterministic primitives for the controller-owned OMP ACP runner.

This is intentionally not a shell adapter.  It parses only direct command
vectors, contains filesystem access below one immutable worktree, and validates
the one ResultPacket publication endpoint.  Process execution is delegated to
the runner's bubblewrap-specific mediator, never to this module.
"""
from __future__ import annotations

import errno
import hashlib
import hmac
import json
import os
import re
import select
import secrets
import shlex
import signal
import socket
import sqlite3
import stat
import subprocess
import threading
import time
import uuid
import dataclasses
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any, Callable, Iterable, Mapping, Sequence
from urllib.parse import urlparse

from ..approval_gate import ApprovalContext, ApprovalDecision, OperationApprovalGate
from ..database import Database, utc_now
from .. import directory_grants as grants_module      # (FC-32.2: read-only directories; pure path and descriptor code, no ledger access from here except the supervisor's agent request)
from ..errors import PacketValidationError, PolicyBlocked, ValidationFailure, WriteScopeViolation
from ..inference_policy import InferenceNetworkPolicy, static_host_refusal
from ..scope import scope_matches
from .. import skill_command_rules as skill_commands_module      # (the store-free half: this runtime never imports the skill store, even through another module)
from ..skill_command_rules import SKILLS_FOLDER, discard as discard_temporary_files
if TYPE_CHECKING:     # (the supervisor builds and injects the source; this module only calls it)
    from ..skill_assets import SkillAssetSource
from .workspace_view import WorkspaceView
from ..packets import atomic_write_json, load_json, validate_result_packet
from ..runtime_questions import RuntimeQuestions, QUESTION_PATH, REPLY_PATH, MAX_QUESTION_BYTES
from ..errors import ConductorError


ACP_PROTOCOL_VERSION = 1
STDERR_TAIL_BYTES = 8192        # HO-RUN-11: the last bytes of the agent's (and its sandbox's) error output kept for the run evidence
_STDERR_POLL_SECONDS = 0.2      # how often the stderr reader looks whether the agent process has ended
AGENT_VERSION_KEY = "omp_version"   # the name the agent program's version has in a run record and in a run's configuration digest
ACP_TRANSPORT = "acp"   # the ``omp_execution_transport`` value that selects this runtime (FC-23.1: the one whose command policy enforces approved skill commands); other modules import it instead of spelling it
RUNTIME_ADAPTER_ID = "omp-acp"   # the id machines and capabilities use for this runtime (Stage 18a); other modules import it instead of spelling it
ACP_AGENT_TOOLS = ("read", "grep", "glob", "edit", "write", "bash")   # the tools the sandboxed agent is launched with (FC-20.5a: named once; the skill lint checks a skill's declared tools against them)
MAX_MESSAGE_BYTES = 1024 * 1024
MAX_FILE_BYTES = 1024 * 1024
MAX_ATTEMPT_WRITE_BYTES = 16 * 1024 * 1024
MAX_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_OUTPUT_PREVIEW_BYTES = 64 * 1024
MAX_CONTROL_MESSAGE_BYTES = 8192
MAX_OMP_CONTEXT_TOKENS = 262144
MAX_OMP_OUTPUT_TOKENS = 16384
ACP_WORKSPACE_ROOT = "/workspace"
ACP_RESULT_PATH = "/workspace/.herdr-result.json"
_DISALLOWED_ARGUMENT_TEXT = frozenset(";&|<>`$\\\n\r\x00")
_UNITTEST_TARGET_PATH = re.compile(r"^(?:tests|test)/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\.py$")
_COMPILE_TARGET = re.compile(r"^(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_][A-Za-z0-9_.-]*\.py$")
MAX_COMPILE_TARGETS = 16
_UNITTEST_TARGET_MODULE = re.compile(
    r"^(?:(?:tests|test)(?:\.[A-Za-z_][A-Za-z0-9_]*)*\.(?:test_[A-Za-z0-9_]*|[A-Za-z0-9_]*_test)|(?:test_[A-Za-z0-9_]*|[A-Za-z0-9_]*_test))$"
)


def canonical_json(value: Mapping[str, Any]) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def normalize_acp_terminal_cwd(raw: Mapping[str, Any]) -> str:
    """Map only an omitted OMP terminal cwd to the fixed ACP workspace root."""
    if "cwd" not in raw:
        return ACP_WORKSPACE_ROOT
    cwd = raw.get("cwd")
    if not isinstance(cwd, str) or not cwd:
        raise ACPProtocolError("ACP terminal permission lacks a working directory")
    return cwd


def normalize_acp_output_limit(value: Any, *, context: str) -> int:
    """Accept only a bounded ACP terminal output request.

    ACP clients may request a smaller output window than the controller's
    evidence ceiling.  That can only further constrain the mediated command,
    so retain it; a missing value keeps the controller maximum.  Values that
    could disable or enlarge the evidence bound fail closed.
    """
    if value is None:
        return MAX_OUTPUT_BYTES
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= MAX_OUTPUT_BYTES:
        raise ACPProtocolError(f"{context} output limit is invalid or exceeds the controller bound")
    return value


# R17-ACP-TERMINAL-ENV: the environment a terminal request may set.  Only these harmless display and locale names reach the sandboxed
# command; every other name (anything that changes how programs are found or loaded, the home folder, the shell, Git's own settings,
# the agent program's session names, anything that looks like a credential) is dropped, so the command keeps the controller's own value.
# The controller's fixed names (HOME, PATH, LANG, LC_ALL and the rest) always win, so they are never on this list.
TERMINAL_ENVIRONMENT_ALLOWED = frozenset({"TERM", "NO_COLOR", "CI", "COLUMNS", "LINES", "PAGER", "GIT_PAGER"})
TERMINAL_ENVIRONMENT_PAGER_VALUES = frozenset({"", "cat"})       # a pager names a program to run, so only these two values are kept
TERMINAL_ENVIRONMENT_MAX_NAMES = 64
TERMINAL_ENVIRONMENT_MAX_NAME = 64
TERMINAL_ENVIRONMENT_MAX_VALUE = 1024
_TERMINAL_ENVIRONMENT_NAME = re.compile(r"[A-Z_][A-Z0-9_]*")
_TERMINAL_ENVIRONMENT_REFUSED = re.compile(r"TOKEN|KEY|SECRET|PASSWORD|CREDENTIAL|AUTH")
_TERMINAL_ENVIRONMENT_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _terminal_environment_applies(name: str, value: str) -> bool:
    if _TERMINAL_ENVIRONMENT_REFUSED.search(name) or len(value) > TERMINAL_ENVIRONMENT_MAX_VALUE or _TERMINAL_ENVIRONMENT_CONTROL.search(value):
        return False
    if name in {"PAGER", "GIT_PAGER"}:
        return value in TERMINAL_ENVIRONMENT_PAGER_VALUES
    return name in TERMINAL_ENVIRONMENT_ALLOWED or (name.startswith("LC_") and name != "LC_ALL")


def normalize_acp_terminal_environment(value: Any) -> tuple[tuple[tuple[str, str], ...], tuple[str, ...]]:
    """Split an ACP ``terminal/create`` ``env`` into the pairs the sandboxed command gets and the names that are dropped.

    ``env`` is a list of ``{"name": ..., "value": ...}`` objects.  Anything else (another shape, a name that is not plain capital letters,
    digits and underscores, a repeated name, more names than the bound) is a protocol error.  A dropped name is never applied; only its
    name is kept, for the terminal's audit row, never its value.
    """
    if value is None:
        return (), ()
    if not isinstance(value, list) or len(value) > TERMINAL_ENVIRONMENT_MAX_NAMES:
        raise ACPProtocolError("ACP terminal environment must be a bounded list of name and value pairs")
    applied: list[tuple[str, str]] = []
    dropped: list[str] = []
    seen: set[str] = set()
    for item in value:
        if (not isinstance(item, dict) or not {"name", "value"} <= set(item) or not set(item) <= {"name", "value", "_meta"}
                or not isinstance(item["name"], str) or not isinstance(item["value"], str)):
            raise ACPProtocolError("ACP terminal environment must be a bounded list of name and value pairs")
        name = item["name"]
        if len(name) > TERMINAL_ENVIRONMENT_MAX_NAME or not _TERMINAL_ENVIRONMENT_NAME.fullmatch(name):
            raise ACPProtocolError("ACP terminal environment names must be plain capital letters, digits and underscores")
        if name in seen:
            raise ACPProtocolError("ACP terminal environment names a variable twice")
        seen.add(name)
        if _terminal_environment_applies(name, item["value"]):
            applied.append((name, item["value"]))
        else:
            dropped.append(name)
    return tuple(applied), tuple(dropped)


def sha256(value: bytes | str | Mapping[str, Any]) -> str:
    if isinstance(value, Mapping):
        value = canonical_json(value)
    if isinstance(value, str):
        value = value.encode("utf-8")
    return hashlib.sha256(value).hexdigest()


class ACPProtocolError(ValidationFailure):
    """An invalid, oversized, or unsupported ACP callback."""


# FUN-01: the agent program answered with a session id this machine already recorded for another run.  The unique index on
# runtime_runs(machine_id, session_id) refuses it; the run is failed with this named cause instead of the database's own words.
RUNTIME_SESSION_REUSED = "RUNTIME_SESSION_REUSED"
SESSION_REUSED_WORDS = "The agent program gave a session id that was already used on this machine, so the controller did not trust the run."
SESSION_REUSED_NEXT_STEP = ("Check the agent tool with `forgecommand agent-tool status`: each new session must get its own id. "
                            "A retry starts a new session, so it works once the agent program gives that session a new id.")
_SESSION_INDEX_WORDS = "UNIQUE constraint failed: runtime_runs.machine_id, runtime_runs.session_id"


def is_session_reuse(error: sqlite3.IntegrityError) -> bool:
    """True only for the unique index on runtime_runs(machine_id, session_id); any other integrity error is not this cause."""
    return str(error).startswith(_SESSION_INDEX_WORDS)


class RuntimeSessionReused(ACPProtocolError):
    """FUN-01: a run's session id was already recorded for another run on the same machine."""

    failure_kind = RUNTIME_SESSION_REUSED

    def __init__(self) -> None:
        super().__init__(SESSION_REUSED_WORDS)


# FUN-10: the agent program asked to write a file outside the file scope the task was given.  The runtime refused the write and ended the run; the
# exception carries the named cause as a structured value (``failure_kind``) so no later code reads the message text.
RUNTIME_WRITE_OUTSIDE_SCOPE = "RUNTIME_WRITE_OUTSIDE_SCOPE"
WRITE_OUTSIDE_SCOPE_WORDS = ("The worker was given a file scope, and the runtime refused a write outside it and ended the run. Nothing outside the scope was accepted, "
                             "and nothing from that run was judged.")
WRITE_OUTSIDE_SCOPE_NEXT_STEP = ("Narrow the request so the work stays inside its file scope, or widen the scope with a corrected plan that you confirm. "
                                 "A plain retry would ask for the same write and stop the same way.")


class RuntimeWriteOutsideScope(ACPProtocolError):
    """FUN-10: a direct file write outside the task's write scope, refused by the runtime."""

    failure_kind = RUNTIME_WRITE_OUTSIDE_SCOPE


class WriteOutsideScope(WriteScopeViolation):
    """FUN-10: the file store's own refusal of a write path outside the task's write scope (reads keep the plain ``WriteScopeViolation``)."""

    failure_kind = RUNTIME_WRITE_OUTSIDE_SCOPE


class ACPCallbackRefused(ACPProtocolError):
    """R18: a file or terminal callback with no exact pending one-time approval.

    ``evidence`` is bounded and content-free: the callback method, the fields compared, the callback's values for them (paths,
    executable and cwd as text; arguments and file content only as a count and a digest), how many permission requests the session
    saw, and which fields differ from the nearest pending approval of the same kind.  The supervisor keeps it on the failed run."""

    def __init__(self, message: str, evidence: Mapping[str, Any]):
        super().__init__(message)
        self.evidence = dict(evidence)


# F-048: a small model may slip on the ResultPacket's format.  Such slips are
# returned to the agent as a plain JSON-RPC error so it can write the whole
# result again, at most this many times per attempt; the next one is fatal.
MAX_RESULT_CORRECTIONS = 2
COMPLETED_AT_IGNORED_NOTE = "model-supplied completed_at was ignored"


class RecoverableResultError(ValidationFailure, PacketValidationError):
    """A ResultPacket format slip the agent may correct (invalid JSON, not an object, or schema)."""


class ACPCallbackRejected(Exception):
    """A callback refused with a plain JSON-RPC error that the agent can act on; the runner continues."""

    def __init__(self, message: str, code: int = -32602):
        super().__init__(message)
        self.message, self.code = message, code


@dataclass(frozen=True)
class ProcessIdentity:
    pid: int
    boot_id: str
    start_ticks: str


def _proc_stat_fields(pid: int) -> list[str] | None:
    """The fields of ``/proc/<pid>/stat`` after the command name (which may itself contain spaces and parentheses): ``[state, ppid, ...]``."""
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return None
    end = text.rfind(")")
    return text[end + 1:].split() if end >= 0 else None


def process_identity(pid: int) -> ProcessIdentity | None:
    """Return Linux PID identity evidence for a process that is still running; PID existence alone is insufficient.

    A zombie (state ``Z``) has exited: it runs nothing, holds no files, and its PID cannot be reused until its parent collects it, so it has no
    identity here (F-078).  Treating it as running made every finished worker look alive whenever nothing else in the controller had started a
    child process (Python collects finished children only when it starts a new one)."""
    if not isinstance(pid, int) or pid < 1:
        return None
    try:
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
    except OSError:
        return None
    fields = _proc_stat_fields(pid)
    if fields is None or len(fields) < 20 or fields[0] == "Z":
        return None
    return ProcessIdentity(pid=pid, boot_id=boot_id, start_ticks=fields[19])


def process_absent(pid: int) -> bool:
    """Return true only when Linux proves that the exact PID is no longer running: it does not exist, or it is a zombie (it has exited and
    only waits for its parent to collect it; see ``process_identity``)."""
    if not isinstance(pid, int) or pid < 1:
        return False
    try:
        os.stat(f"/proc/{pid}")
    except FileNotFoundError:
        return True
    except OSError:
        return False
    fields = _proc_stat_fields(pid)
    return bool(fields) and fields[0] == "Z"


def process_matches(pid: int | None, boot_id: str | None, start_ticks: str | None) -> bool:
    observed = process_identity(pid or 0)
    return bool(observed and observed.boot_id == boot_id and observed.start_ticks == start_ticks)




def installed_omp_version(executable: Path) -> str:
    """Return the exact installed OMP identity without contacting a runtime."""
    if not executable.is_absolute() or not executable.is_file():
        raise PolicyBlocked("ACP requires an absolute installed OMP executable")
    try:
        completed = subprocess.run(
            [str(executable), "--version"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, timeout=10, check=False,
            env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LANG": "C.UTF-8"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PolicyBlocked("ACP could not attest the installed OMP version") from exc
    version = completed.stdout.strip()
    if completed.returncode != 0 or not version or len(version) > 256:
        raise PolicyBlocked("ACP could not attest the installed OMP version")
    return version


def agent_tool_identity(executable: Path) -> tuple[str, str]:
    """FC-48b: (version, sha256 of the program file's bytes) for an agent program path; the path is resolved once and read in chunks."""
    version = installed_omp_version(executable)
    digest = hashlib.sha256()
    with Path(os.path.realpath(executable)).open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return version, digest.hexdigest()


def program_sha256(path: Path) -> str:
    """SHA-256 of an agent program file: opened without following a final link, regular files only (FC-48c).  Raises OSError for anything else."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        digest = hashlib.sha256()
        while chunk := os.read(fd, 1024 * 1024):
            digest.update(chunk)
        return digest.hexdigest()
    finally:
        os.close(fd)


def validate_omp_acp_catalog_metadata(
    *, model_identity: str, supports_developer_role: bool | None,
    supports_multiple_system_messages: bool | None, context_capacity: int | None,
    max_output_tokens: int | None,
) -> tuple[str, str]:
    """Validate the complete configured OMP catalog contract before ownership.

    A legacy pool can be read for compatibility, but it cannot silently acquire
    a worktree or capacity claim for ACP because its catalog semantics are
    unknown.  The writer calls this again immediately before emitting YAML.
    """
    provider, separator, served_model = model_identity.partition("/")
    identifier = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
    if separator != "/" or not identifier.fullmatch(provider) or not identifier.fullmatch(served_model):
        raise PolicyBlocked("ACP model identity is malformed")
    if type(supports_developer_role) is not bool or type(supports_multiple_system_messages) is not bool:
        raise PolicyBlocked("ACP endpoint OMP compatibility metadata is unknown or invalid")
    if (
        isinstance(context_capacity, bool) or not isinstance(context_capacity, int)
        or not 1 <= context_capacity <= MAX_OMP_CONTEXT_TOKENS
        or isinstance(max_output_tokens, bool) or not isinstance(max_output_tokens, int)
        or not 1 <= max_output_tokens <= min(context_capacity, MAX_OMP_OUTPUT_TOKENS)
    ):
        raise PolicyBlocked("ACP endpoint OMP token metadata is outside the controller bound")
    return provider, served_model


# R18-ACP-APPROVAL-MATCH: the first agent program release that honours an `approval: allow` bash pattern before asking the client.
OMP_PATTERN_SKIPS_PERMISSION_FROM = (18, 11, 0)
_STRICT_AGENT_VERSION = re.compile(r"(?:omp/)?(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})")


def _agent_release_needs_check_patterns(agent_version: object) -> bool:
    """True only when ``agent_version`` is in the strict form ``omp/X.Y.Z`` (or ``X.Y.Z``) and is numerically older than 18.11.0.

    Anything else (newer, missing, not a string, extra text, a pre-release tag, leading zeros) is False: no command is pre-allowed
    unless the release is proven older."""
    if not isinstance(agent_version, str):
        return False
    matched = _STRICT_AGENT_VERSION.fullmatch(agent_version)
    if matched is None:
        return False
    return tuple(int(part) for part in matched.groups()) < OMP_PATTERN_SKIPS_PERMISSION_FROM


def write_omp_acp_configuration(
    *, root: Path, model_identity: str, inference_url: str,
    supports_developer_role: bool | None,
    supports_multiple_system_messages: bool | None,
    context_capacity: int | None,
    max_output_tokens: int | None,
    required_checks: Iterable[str] = (),
    policy: InferenceNetworkPolicy | None = None,
    direct: bool = False,
    agent_version: object = None,
) -> Path:
    """Create the immutable, per-run OMP configuration used by ACP workers.

    The existing operator configuration may contain rollback providers and other
    interactive conveniences.  It is deliberately never mounted into an ACP
    worker.  This small generated overlay contains the one loopback provider
    and no credentials, extensions, or delegated tools.

    ``agent_version`` is the attested version of the very agent program the run
    launches (as ``installed_omp_version`` reports it).  It decides only whether
    the required checks are written as bash patterns; see below.
    """
    parsed = urlparse(inference_url)
    try:
        url_port = parsed.port
    except ValueError:
        url_port = None
    declared_private = parsed.hostname != "127.0.0.1" and policy is not None and static_host_refusal(policy, parsed.hostname, parsed.scheme, url_port) is None
    if (
        parsed.scheme not in ("http", "https") or (parsed.hostname != "127.0.0.1" and not declared_private)
        or (parsed.scheme == "https" and not declared_private)
        or parsed.username or parsed.password or parsed.query or parsed.fragment
        or parsed.path not in ("", "/", "/v1")
    ):
        raise PolicyBlocked("ACP inference endpoint must be a literal loopback HTTP URL, or a private target declared in inference_network_policy (an https:// URL only with a matching tls entry)")
    # OMP's OpenAI-compatible provider resolves its catalog relative to this
    # base URL.  The controller setting historically permits the loopback
    # origin, while many model servers publish their OpenAI API below `/v1`; persist one
    # canonical provider URL so model discovery always reaches `/v1/models`.
    # A declared private target (D-021) is reached through the same relay: the
    # worker's isolated namespace only ever sees the loopback alias of its port.
    if declared_private and (parsed.port is None or parsed.port < 1024):
        raise PolicyBlocked("A declared private inference target needs an explicit port from 1024 up, because the worker's relay inside its sandbox cannot listen below 1024")
    # ``direct`` (the pod-only runtime, which has no relay in a sandbox) keeps the declared private target's own address.
    # An isolated https target is still plain HTTP inside the sandbox: the host-side relay speaks the verified TLS to the model server.
    provider_base_url = f"{parsed.scheme}://{parsed.netloc}/v1" if (not declared_private or direct) else f"http://127.0.0.1:{parsed.port}/v1"
    provider, served_model = validate_omp_acp_catalog_metadata(
        model_identity=model_identity, supports_developer_role=supports_developer_role,
        supports_multiple_system_messages=supports_multiple_system_messages,
        context_capacity=context_capacity, max_output_tokens=max_output_tokens,
    )
    root.mkdir(parents=True, mode=0o700, exist_ok=False)
    os.chmod(root, 0o700)
    models = root / "models.yml"
    base = root / "base.yml"
    models.write_text(
        "\n".join((
            "providers:", f"  {provider}:", f"    baseUrl: {provider_base_url}",
            "    api: openai-completions", "    auth: none", "    compat:",
            f"      supportsDeveloperRole: {str(supports_developer_role).lower()}",
            f"      supportsMultipleSystemMessages: {str(supports_multiple_system_messages).lower()}",
            "    models:", f"      - id: {served_model}", f"        name: {served_model}",
            "        reasoning: true", "        input: [text]", "        supportsTools: true",
            f"        contextWindow: {context_capacity}", f"        maxTokens: {max_output_tokens}", "",
        )), encoding="utf-8",
    )
    # Each required check is always validated (an invalid one stops the configuration).  It is written as an exact `approval: allow`
    # bash pattern only for an agent program release proven older than 18.11.0 (R18-ACP-APPROVAL-MATCH): older agent program
    # releases keep their previous settings, because without the pattern they cancel the check in their own approval layer after the
    # client's allow_once.  From 18.11.0 the agent program honours the pattern before it asks the client, so a matching command would
    # reach terminal/create with no session/request_permission and the runner would refuse it; a release that new, or a version
    # that is missing or not in the strict form, gets no pattern, and every command is asked for and approved once by the gate.
    bash_patterns = _validated_omp_bash_patterns(required_checks)
    if not _agent_release_needs_check_patterns(agent_version):
        bash_patterns = ()
    base_lines = [
        "autoResume: false", "includeWorkspaceTree: false", "enabledModels:",
        f"  - {model_identity}", "modelRoles:", f"  default: {model_identity}:medium",
        "tools:", "  approvalMode: always-ask", "  approval:", "    bash: prompt",
        # OMP 18 ACP routes ordinary workspace writes through the advertised
        # `fs.writeTextFile` client capability.  `prompt` invokes OMP's
        # unavailable interactive UI before that bridge, so this narrow allow
        # only lets the request reach the controller callback.  The controller
        # mints and consumes a durable one-time approval inside that callback;
        # the ACP workspace itself remains read-only.
        # OMP 18's local edit wrapper gates on ``edit`` before it reaches the
        # advertised fs.writeTextFile ACP bridge.  Both narrow allows only
        # route to that bridge; neither changes the read-only workspace mount
        # nor grants a durable write approval.
        "    edit: allow", "    write: allow", "    task: deny", "    computer: deny",
    ]
    if bash_patterns:
        base_lines.extend(("bash:", "  patterns:"))
        for check in bash_patterns:
            base_lines.extend((f"    - match: {json.dumps(check)}", "      approval: allow"))
    base_lines.extend(("advisor:", "  enabled: false", "  subagents: false", ""))
    base.write_text(
        "\n".join(base_lines), encoding="utf-8",
    )
    for path in (models, base):
        os.chmod(path, 0o600)
    return root


def publish_omp_acp_model_catalog(*, configuration_root: Path, state_dir: Path) -> str:
    """Atomically publish the generated catalog where OMP discovers it.

    OMP loads custom providers from ``PI_CODING_AGENT_DIR/models.yml`` even
    when the same file is supplied as a command-line overlay. Both controller
    dispatch paths call this bounded, no-follow publisher before starting OMP.
    """
    source = configuration_root / "models.yml"
    if source.is_symlink() or not source.is_file() or state_dir.is_symlink() or not state_dir.is_dir():
        raise PolicyBlocked("ACP model catalog source or state directory is invalid")
    models_bytes = source.read_bytes()
    if not models_bytes or len(models_bytes) > MAX_FILE_BYTES:
        raise PolicyBlocked("ACP model catalog is empty or exceeds the file bound")
    target = state_dir / "models.yml"
    descriptor = os.open(
        target,
        os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        offset = 0
        while offset < len(models_bytes):
            offset += os.write(descriptor, models_bytes[offset:])
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return sha256(models_bytes)


ALLOWED_EXECUTABLES = frozenset({"/usr/bin/git", "/usr/bin/python3", "/usr/bin/env"})   # the programs a worker's terminal command may start (FC-20.5a: named once; the skill lint reads it)
_EXECUTABLE_ALIASES = {
    "git": "/usr/bin/git", "python3": "/usr/bin/python3", "env": "/usr/bin/env",
    "/usr/bin/git": "/usr/bin/git", "/usr/bin/python3": "/usr/bin/python3",
    "/usr/bin/env": "/usr/bin/env",
}


@dataclass(frozen=True)
class CommandSpec:
    executable: str
    arguments: tuple[str, ...]
    kind: str
    writable_worktree: bool
    # FC-23.1: set only for an approved skill script (kind ``skill-command``), which is run from the controller's own verified copy (see ``skill_assets``).
    skill: str | None = None
    approval: str | None = None
    asset: str | None = None
    asset_digest: str | None = None
    package_digest: str | None = None

    @property
    def operation_digest(self) -> str:
        body: dict[str, Any] = {"executable": self.executable, "arguments": list(self.arguments), "kind": self.kind}
        if self.approval is not None:
            body.update({"approval": self.approval, "asset_digest": self.asset_digest})      # (an approved script is bound to its approval and its digest)
        return sha256(body)


class CommandPolicy:
    """Exact direct-argv allowlist for the required checks."""

    version = "beta-2.0-v1"

    def __init__(
        self, *, worktree: Path, required_checks: Iterable[str], write_scope: Iterable[str],
        agent_workspace_root: str | None = None, skill_commands: Iterable[Mapping[str, Any]] | None = None,
    ):
        self.worktree = worktree.resolve()
        self.required_checks = tuple(required_checks)
        self.write_scope = tuple(write_scope)
        self.agent_workspace_root = agent_workspace_root
        # FC-23.1: the approved skill scripts frozen into one agent attempt's packet (``skill_commands.from_capabilities``).  Only that attempt's own construction passes any; every controller-owned
        # check builds the policy without them, so it can never accept a skill command.  With none the policy behaves exactly as it always has.
        self.skill_commands = tuple(skill_commands) if skill_commands else ()

    def validate(self, executable: str, arguments: Iterable[str], cwd: str | Path) -> CommandSpec:
        args = tuple(arguments)
        if self.agent_workspace_root is not None:
            valid_cwd = isinstance(cwd, str) and cwd == self.agent_workspace_root
        else:
            valid_cwd = Path(cwd).resolve() == self.worktree
        if not valid_cwd:
            raise PolicyBlocked("terminal cwd must equal the immutable candidate worktree")
        executable = self._canonical_executable(executable)
        if executable not in ALLOWED_EXECUTABLES:
            raise PolicyBlocked("terminal executable is not in the command allowlist")
        if any(not isinstance(item, str) or len(item) > 4096 or any(char in item for char in _DISALLOWED_ARGUMENT_TEXT) for item in args):
            raise PolicyBlocked("terminal arguments contain unsupported shell syntax")
        if executable == "/usr/bin/git":
            return self._git(args)
        if executable == "/usr/bin/python3":
            if self.skill_commands and args and self._skill_script(args[0]) is not None:
                return self._skill_command(args)
            return self._python(args, display="python3 " + " ".join(args))
        return self._env(args)

    @staticmethod
    def _skill_script(first: str) -> tuple[str, str] | None:
        """``(skill id, script path)`` when a python argument names a file under the folder skills are placed in (``.forgecommand/skills/<id>/<script>``, or the same under ``/workspace``)."""
        for prefix in (SKILLS_FOLDER, f"{ACP_WORKSPACE_ROOT}/{SKILLS_FOLDER}"):
            if first.startswith(prefix + "/"):
                skill_id, _, asset = first[len(prefix) + 1:].partition("/")
                return skill_id, asset
        return None

    def _skill_command(self, args: tuple[str, ...]) -> CommandSpec:
        """An approved skill script, or ``PolicyBlocked`` with a plain reason.  Accepted only when the path names an approved script of a skill frozen into this attempt and the rest of the
        argument vector matches one approved template element by element.  The spec that comes back is what is executed: the interpreter in isolated mode on the controller's own verified copy
        (bound read-only at a fixed path in the sandbox), never the file in the working copy."""
        found = self._skill_script(args[0])
        assert found is not None
        skill_id, asset = found
        entries = [item for item in self.skill_commands if item["skill"] == skill_id and item["asset"] == asset]
        if not entries:
            raise PolicyBlocked("terminal command is not an approved skill command for this step: that script is not approved for a skill assigned to this step")
        for item in entries:
            if skill_commands_module.any_template_matches(item["arguments"], args[1:]):
                return CommandSpec(
                    "/usr/bin/python3", (*skill_commands_module.EXECUTED_PREFIX, skill_commands_module.sandbox_path(skill_id, asset), *args[1:]), "skill-command", False,
                    skill=skill_id, approval=str(item["approval"]), asset=asset, asset_digest=str(item["asset_digest"]), package_digest=str(item["package_digest"]),
                )
        raise PolicyBlocked("terminal command is not an approved skill command for this step: its arguments match none of the argument shapes approved for that script")

    @staticmethod
    def _canonical_executable(executable: str) -> str:
        """Accept ACP's command field only for the fixed local binaries."""
        return _EXECUTABLE_ALIASES.get(executable, executable)

    @staticmethod
    def executable_allowed(name: str) -> str | None:
        """The absolute path the policy maps a program name to (a bare name such as ``git``, or the path itself), or ``None`` when the policy does not allow that program.  Pure: the same
        answer ``validate`` gives for the program, before it looks at any argument."""
        if not isinstance(name, str):
            return None
        canonical = CommandPolicy._canonical_executable(name)
        return canonical if canonical in ALLOWED_EXECUTABLES else None

    def _git(self, args: tuple[str, ...]) -> CommandSpec:
        if args in {
            ("status", "--short"),
            # OMP 18 emits this equivalent, read-only porcelain-v1 spelling
            # while checking a no-change worktree before ResultPacket
            # publication. Keep it an exact tuple: no status options or
            # porcelain variants are admitted.
            ("status", "--porcelain"),
            ("diff", "--check"),
            ("diff",),
            ("diff", "--name-only"),
            ("rev-parse", "HEAD"),
        }:
            return CommandSpec("/usr/bin/git", args, "git-inspect", False)
        if args and args[0] == "status":
            raise PolicyBlocked("unsupported read-only Git status form in the command policy")
        # Candidate staging and commits are controller-owned integration work,
        # not a worker terminal capability.  Git can invoke repository-defined
        # filters, so a direct argv allowlist is not sufficient containment for
        # mutating subcommands.
        raise PolicyBlocked("worker Git mutation is not allowed by the command policy")

    def _python(self, args: tuple[str, ...], *, display: str) -> CommandSpec:
        unittest_discover = (
            len(args) >= 3 and args[:2] == ("-m", "unittest") and args[2:] in {
                ("discover", "-s", "tests", "-q"), ("discover", "-s", "tests"),
            }
        )
        unittest_targets = (
            len(args) >= 3 and args[:2] == ("-m", "unittest")
            and all(self._safe_unittest_target(target) for target in args[2:])
        )
        # ``py_compile`` only compiles named repository files (Stage 16g): no options, no absolute or parent paths.
        py_compile = (
            2 < len(args) <= 2 + MAX_COMPILE_TARGETS and args[:2] == ("-m", "py_compile")
            and all(self._safe_compile_target(target) for target in args[2:])
        )
        allowed = unittest_discover or unittest_targets or py_compile or (len(args) >= 2 and args[:2] == ("-m", "compileall"))
        # A catalog check names its program by absolute path (P8-04: it is inspected before every run), so its required-check text may spell the same program
        # ``/usr/bin/python3 ...``; both spellings start the one canonical program with the same arguments.
        listed = display in self.required_checks or "/usr/bin/" + display in self.required_checks
        if not allowed or not listed:
            raise PolicyBlocked("terminal command is not an immutable supported required check")
        return CommandSpec("/usr/bin/python3", args, "required-check", False)

    @staticmethod
    def _safe_compile_target(target: str) -> bool:
        return bool(target) and not target.startswith(("-", "/")) and ".." not in target and bool(_COMPILE_TARGET.fullmatch(target))

    @staticmethod
    def _safe_unittest_target(target: str) -> bool:
        """Allow only conservative test paths or test-module targets.

        ``unittest`` accepts many CLI forms (including dotted attributes and
        arbitrary importable modules). ACP workers need only direct test-file
        or test-module execution, so reject every option, absolute path, path
        traversal, and non-test location before an argv can become eligible.
        Shell metacharacters were already rejected by ``validate``; retaining
        this independent shape check keeps the direct target form narrow.
        """
        if not target or target.startswith("-") or target.startswith("/") or ".." in target:
            return False
        if _UNITTEST_TARGET_PATH.fullmatch(target):
            return True
        return bool(_UNITTEST_TARGET_MODULE.fullmatch(target))

    def _env(self, args: tuple[str, ...]) -> CommandSpec:
        if (
            len(args) < 4 or not args[0].startswith("PYTHONPATH=")
            or args[1] not in {"python3", "/usr/bin/python3"}
        ):
            raise PolicyBlocked("env command is not an exact allowed required check")
        path = args[0].split("=", 1)[1]
        if not path or Path(path).is_absolute() or ".." in Path(path).parts:
            raise PolicyBlocked("PYTHONPATH must be a relative path")
        # OMP emits the human-facing `python3` spelling in its Bash tool call.
        # Normalize only this fixed inner executable before execution; no shell
        # or arbitrary env-launched program becomes eligible.
        canonical = (args[0], "/usr/bin/python3", *args[2:])
        self._python(canonical[2:], display="env " + " ".join((args[0], "python3", *args[2:])))
        return CommandSpec("/usr/bin/env", canonical, "required-check", False)


def normalize_omp_terminal_command(
    command: Any, arguments: Any | None, *, arguments_present: bool,
) -> tuple[str, tuple[str, ...]]:
    """Normalize OMP's terminal callback without ever invoking a shell.

    OMP protocol-22 represents its ``bash`` tool as one ``command`` string
    when it asks for permission. ACP terminal callbacks may use the same
    shape. Split that limited form once with POSIX lexical rules, then hand the
    direct argv to ``CommandPolicy``; shell operators remain ordinary argument
    text and are rejected there. When ACP supplies an args array, it remains
    the authoritative direct-argv form.
    """
    if not isinstance(command, str) or not command or len(command) > 4096:
        raise ACPProtocolError("ACP terminal command is invalid")
    if arguments_present:
        if not isinstance(arguments, list) or not all(isinstance(item, str) for item in arguments):
            raise ACPProtocolError("ACP terminal arguments are invalid")
        if command == "/usr/bin/bash":
            wrapper = tuple(arguments)
            if len(wrapper) != 3 or wrapper[:2] != ("-l", "-c"):
                raise ACPProtocolError("ACP terminal bash wrapper is not the exact supported OMP form")
            # OMP 18 emits this wrapper after its client permission callback.
            # Discard the wrapper and validate the inner text as direct argv;
            # the controller never launches a shell.
            return normalize_omp_terminal_command(wrapper[2], None, arguments_present=False)
        return command, tuple(arguments)
    try:
        argv = shlex.split(command, posix=True)
    except ValueError as exc:
        raise ACPProtocolError("ACP terminal command cannot be parsed as direct argv") from exc
    if not argv:
        raise ACPProtocolError("ACP terminal command is empty")
    return argv[0], tuple(argv[1:])


def validate_required_check(check: str, required_checks: Iterable[str] | None = None) -> CommandSpec:
    """Parse one required check into direct argv and validate it with the dispatch ``CommandPolicy`` rules (pure).

    Planning (Stage 16g) and dispatch both call this, so a plan can never be shown as runnable and then refused when it starts.
    Raises ``ACPProtocolError`` for text that is not direct argv and ``PolicyBlocked`` for a command the policy refuses.
    """
    policy = CommandPolicy(
        worktree=Path("/nonexistent"), required_checks=tuple(required_checks) if required_checks is not None else (check,),
        write_scope=(), agent_workspace_root=ACP_WORKSPACE_ROOT,
    )
    executable, arguments = normalize_omp_terminal_command(check, None, arguments_present=False)
    spec = policy.validate(executable, arguments, ACP_WORKSPACE_ROOT)
    if spec.kind != "required-check":
        raise PolicyBlocked("ACP required check is not eligible for an OMP bash pattern")
    return spec


def _validated_omp_bash_patterns(required_checks: Iterable[str]) -> tuple[str, ...]:
    """Return only immutable checks accepted by the direct-argv policy."""
    checks = tuple(required_checks)
    accepted: list[str] = []
    for check in checks:
        validate_required_check(check, checks)
        if check not in accepted:
            accepted.append(check)
    return tuple(accepted)

class WorkspaceFiles:
    """Read/write text using directory FDs and no-follow path traversal checks."""

    def __init__(
        self, root: Path, *, read_scope: Iterable[str], write_scope: Iterable[str],
        agent_workspace_root: str | None = None, view: WorkspaceView | None = None,
    ):
        self.root = root.resolve()
        self.read_scope = tuple(read_scope)
        self.write_scope = tuple(write_scope)
        self.agent_workspace_root = agent_workspace_root
        self.written_bytes = 0
        # F-076: the worker's read-only copy of its work area; a successful write here is mirrored into it.
        self.view = view

    def read_text(self, raw_path: str) -> str:
        relative = self._relative(raw_path, self.read_scope)
        parent_fd, leaf = self._open_parent(relative)
        try:
            fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent_fd)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise WriteScopeViolation("ACP file target is not a regular file")
                data = b""
                while len(data) <= MAX_FILE_BYTES:
                    part = os.read(fd, min(65536, MAX_FILE_BYTES + 1 - len(data)))
                    if not part:
                        break
                    data += part
                if len(data) > MAX_FILE_BYTES:
                    raise PolicyBlocked("file read exceeds the ACP size limit")
                return data.decode("utf-8")
            finally:
                os.close(fd)
        finally:
            os.close(parent_fd)

    def write_text(self, raw_path: str, content: str) -> None:
        if not isinstance(content, str):
            raise ValidationFailure("ACP file content must be text")
        body = content.encode("utf-8")
        if len(body) > MAX_FILE_BYTES or self.written_bytes + len(body) > MAX_ATTEMPT_WRITE_BYTES:
            raise PolicyBlocked("file write exceeds the ACP size limit")
        relative = self._relative(raw_path, self.write_scope, writing=True)
        parent_fd, leaf = self._open_parent(relative, create=True)   # F-081: a new file may live in a new folder of its write scope
        temporary = f".conductor-{uuid.uuid4().hex}.tmp"
        try:
            self._regular_or_missing(parent_fd, leaf)
            fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=parent_fd)
            try:
                view = memoryview(body)
                while view:
                    view = view[os.write(fd, view):]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(temporary, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            self._regular_or_missing(parent_fd, leaf)
            os.fsync(parent_fd)
            self.written_bytes += len(body)
            self._mirror(relative, body)
        finally:
            try:
                os.unlink(temporary, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
            os.close(parent_fd)

    def _mirror(self, relative: str, body: bytes) -> None:
        """Show a write that already landed in the worktree to the worker (F-076).

        The worktree stays the only authority.  If the view copy cannot be updated, the stale copy is removed rather than left
        to be read as current text; if even that fails the callback is refused in plain words (the file itself is already safe
        in the worktree and will be seen by verification).
        """
        if self.view is None:
            return
        try:
            self.view.write_bytes(relative, body)
        except Exception as exc:
            try:
                self.view.discard(relative)
            except Exception:
                raise PolicyBlocked(
                    f"The file {relative} was saved, but the worker's own copy of it could not be refreshed and cannot be hidden; "
                    "the attempt cannot continue safely. The saved file is kept: stop the attempt and start it again."
                ) from exc

    def _relative(self, raw_path: str, scope: tuple[str, ...], *, writing: bool = False) -> str:
        if not isinstance(raw_path, str) or not Path(raw_path).is_absolute():
            raise WriteScopeViolation("ACP path must be absolute")
        if self.agent_workspace_root is None:
            try:
                relative = Path(raw_path).relative_to(self.root).as_posix()
            except ValueError as exc:
                raise WriteScopeViolation("ACP path is outside the immutable worktree") from exc
        else:
            agent = PurePosixPath(raw_path)
            root = PurePosixPath(self.agent_workspace_root)
            try:
                relative = agent.relative_to(root).as_posix()
            except ValueError as exc:
                raise WriteScopeViolation("ACP path is outside the agent workspace") from exc
        parts = Path(relative).parts
        if not parts or any(part in {"", ".", ".."} for part in parts) or relative == ".git" or relative.startswith(".git/"):
            raise WriteScopeViolation("ACP path is denied")
        if not any(scope_matches(relative, item) for item in scope):
            raise (WriteOutsideScope if writing else WriteScopeViolation)("ACP path is outside immutable scope")
        return relative

    def _open_parent(self, relative: str, *, create: bool = False) -> tuple[int, str]:
        """Open the directory that holds ``relative`` without following links.  With ``create`` (a write the scope allows), missing folders on the
        way are created inside the worktree; an existing link or non-directory is still refused (``O_NOFOLLOW | O_DIRECTORY``)."""
        parts = Path(relative).parts
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for part in parts[:-1]:
                if create:
                    try:
                        os.mkdir(part, 0o755, dir_fd=fd)
                    except FileExistsError:
                        pass
                next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = next_fd
            return fd, parts[-1]
        except Exception:
            os.close(fd)
            raise

    @staticmethod
    def _regular_or_missing(parent_fd: int, leaf: str) -> None:
        try:
            details = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(details.st_mode) or not stat.S_ISREG(details.st_mode):
            raise WriteScopeViolation("ACP file target is not a regular file")


def publish_result_packet(
    content: str, *, result_path: Path, task_packet: Mapping[str, Any], worker_identity: str, model_identity: str,
    corrections: Iterable[str] = (),
) -> str:
    """Validate and controller-stamp one ACP ResultPacket before publication.

    ACP workers submit a complete packet with the template's empty
    ``completed_at`` placeholder. The controller supplies that timestamp at
    the one controller-owned publication boundary; a value the worker supplied
    is never trusted or kept, and the packet's controller provenance notes that
    it was ignored (F-048). The durable packet records a digest of the
    canonical worker submission, which makes an identical retry idempotent
    without allowing a worker to choose controller provenance.

    Invalid JSON, a non-object, and schema slips raise ``RecoverableResultError``
    so the caller may return the problem to the agent; every other refusal
    (size, supplied provenance, identity mismatch, conflicting publication)
    stays an immediate ``ValidationFailure``.
    """
    if not isinstance(content, str) or len(content.encode("utf-8")) > MAX_FILE_BYTES:
        raise ValidationFailure("ResultPacket exceeds the ACP size limit")
    try:
        result = json.loads(content)
    except (json.JSONDecodeError, RecursionError) as exc:
        if isinstance(exc, json.JSONDecodeError):
            detail = f"{exc.msg} (line {exc.lineno} column {exc.colno})"
        else:
            detail = "nesting is too deep"
        raise RecoverableResultError(
            f"the result is not valid JSON: {detail}; write the whole result again"
        ) from exc
    if not isinstance(result, dict):
        raise RecoverableResultError("the result must be one JSON object; write the whole result again")
    if "controller_publication" in result:
        raise ValidationFailure("ACP ResultPacket may not supply controller publication provenance")
    try:
        validate_result_packet(result)
    except PacketValidationError as exc:
        raise RecoverableResultError(f"the result is not valid: {exc}; write the whole result again") from exc
    expected = {
        "task_id": task_packet["task_id"], "attempt_id": task_packet["attempt_id"],
        "dispatch_id": task_packet["dispatch_id"], "base_sha": task_packet["base_sha"],
        "worker_identity": worker_identity, "model_identity": model_identity,
    }
    if any(result.get(key) != value for key, value in expected.items()):
        raise ValidationFailure("ResultPacket immutable identity does not match the TaskPacket")
    # The model's completed_at is never trusted or kept; only the fact is recorded.
    ignored_completed_at = result["completed_at"] != ""
    submission_digest = sha256(result)
    if result_path.exists():
        try:
            previous = load_json(result_path)
        except Exception as exc:
            raise ValidationFailure("existing ResultPacket is malformed") from exc
        publication = previous.get("controller_publication")
        if not isinstance(publication, dict) or publication.get("worker_submission_sha256") != submission_digest:
            raise ValidationFailure("conflicting ResultPacket publication")
        return sha256(result_path.read_bytes())
    result["completed_at"] = utc_now()
    publication = {
        "schema_version": "1.0",
        "timestamp_source": "controller_publication",
        "worker_submission_sha256": submission_digest,
    }
    notes = [COMPLETED_AT_IGNORED_NOTE] if ignored_completed_at else []
    corrected = list(corrections)
    if corrected:
        notes.append(f"accepted after {len(corrected)} correction(s)")
        publication["corrections"] = corrected
    if notes:
        publication["notes"] = notes
    result["controller_publication"] = publication
    atomic_write_json(result_path, result)
    return sha256(result_path.read_bytes())


class ACPMessageValidator:
    """Strict newline-delimited JSON-RPC 2.0 validation for a single session."""

    callbacks = frozenset({
        "session/update", "session/request_permission", "fs/read_text_file", "fs/write_text_file",
        "terminal/create", "terminal/output", "terminal/wait_for_exit", "terminal/kill", "terminal/release",
    })

    def __init__(self, *, session_id: str | None = None):
        self.session_id = session_id
        self.request_ids: set[str | int] = set()
        self.violations = 0

    def parse(self, raw: bytes) -> dict[str, Any]:
        if len(raw) > MAX_MESSAGE_BYTES:
            raise ACPProtocolError("ACP message exceeds 1 MiB")
        try:
            value = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ACPProtocolError("ACP message is not JSON") from exc
        if not isinstance(value, dict) or value.get("jsonrpc") != "2.0" or isinstance(value.get("id"), (dict, list)):
            raise ACPProtocolError("ACP message is not a JSON-RPC 2.0 object")
        if isinstance(value.get("id"), (str, int)):
            if len(self.request_ids) >= 32:
                raise ACPProtocolError("ACP exceeds 32 outstanding requests")
            if value["id"] in self.request_ids:
                raise ACPProtocolError("duplicate ACP JSON-RPC id")
            self.request_ids.add(value["id"])
        method = value.get("method")
        if method is not None:
            if not isinstance(method, str) or method not in self.callbacks:
                raise ACPProtocolError("unsupported ACP callback method")
            if method != "session/update" and not isinstance(value.get("id"), (str, int)):
                raise ACPProtocolError("ACP callback request is missing its JSON-RPC id")
            params = value.get("params")
            if not isinstance(params, dict):
                raise ACPProtocolError("ACP callback parameters must be an object")
            session = params.get("sessionId")
            if not isinstance(session, str) or not self.session_id or session != self.session_id:
                raise ACPProtocolError("ACP callback session does not match the negotiated session")
        return value

    def complete(self, request_id: str | int) -> None:
        self.request_ids.discard(request_id)


@dataclass(frozen=True)
class BubblewrapCommand:
    """A direct argv bubblewrap invocation; callers must never append a shell."""

    arguments: tuple[str, ...]
    writable_worktree: bool
    kind: str
    cleanup: tuple[str, ...] = ()       # FC-23.1: temporary files the executor removes when the command ends, whatever its outcome (the controller's copy of an approved skill script)
    grants: tuple[Any, ...] = ()        # FC-32.2: the read-only directories this command's sandbox mounts, by open descriptor (``directory_grants.GrantMount``); the executor opens them just before it starts the command
    environment: tuple[tuple[str, str], ...] = ()   # R17: the allowed names a terminal request set (``normalize_acp_terminal_environment``); the executor adds them under its own fixed names, never over them

    @staticmethod
    def git_administration_mounts(worktree: Path, *, allow_git_directory: bool = False) -> tuple[str, ...]:
        """Read-only exact-path mounts for one worktree's Git admin and common dirs."""
        git_file = worktree.resolve() / ".git"
        try:
            details = os.stat(git_file, follow_symlinks=False)
            if allow_git_directory and stat.S_ISDIR(details.st_mode):
                # A standalone repository's .git lies inside the read-only
                # /workspace bind, so nothing else needs mounting.
                return ()
            if not stat.S_ISREG(details.st_mode):
                raise PolicyBlocked("candidate worktree Git pointer is not a regular file")
            marker = git_file.read_text(encoding="utf-8").strip()
            if not marker.startswith("gitdir: "):
                raise PolicyBlocked("candidate worktree Git pointer is malformed")
            git_dir = Path(marker[8:]).resolve(strict=True)
            common_marker = (git_dir / "commondir").read_text(encoding="utf-8").strip()
            common_dir = (git_dir / common_marker).resolve(strict=True)
            if not git_dir.is_dir() or not common_dir.is_dir():
                raise PolicyBlocked("candidate Git administration is unavailable")
        except (OSError, ValueError) as exc:
            raise PolicyBlocked("candidate Git administration cannot be isolated") from exc
        targets = tuple(sorted({git_dir, common_dir}, key=lambda path: len(path.parts)))
        directories: set[Path] = set()
        for target in targets:
            parent = Path("/")
            for part in target.parts[1:-1]:
                parent /= part
                directories.add(parent)
        mounts: list[str] = []
        for directory in sorted(directories, key=lambda path: len(path.parts)):
            mounts.extend(("--dir", str(directory)))
        for target in targets:
            mounts.extend(("--ro-bind", str(target), str(target)))
        return tuple(mounts)

    @classmethod
    def for_controller_check(cls, *, command: str, worktree: Path, bwrap: str = "/usr/bin/bwrap") -> "BubblewrapCommand":
        """Sandbox one controller-owned required check (a shell string authored by the task).

        The worktree is candidate-authored content, so it is mounted read-only,
        the network and every namespace are unshared, and the environment is
        cleared to a fixed allowlist.  Only the worktree's own Git metadata is
        additionally bound, read-only, at its exact paths.
        """
        if not Path(bwrap).is_absolute():
            raise PolicyBlocked("bubblewrap executable must be an absolute path")
        if not isinstance(command, str) or not command.strip() or "\x00" in command:
            raise PolicyBlocked("required check must be a non-empty command string")
        environment = (
            ("HOME", "/tmp"), ("PATH", "/usr/bin:/bin"), ("LANG", "C.UTF-8"), ("LC_ALL", "C.UTF-8"),
            ("PYTHONPYCACHEPREFIX", "/tmp/pycache"), ("GIT_OPTIONAL_LOCKS", "0"),
            ("GIT_CONFIG_NOSYSTEM", "1"), ("GIT_CONFIG_GLOBAL", "/dev/null"), ("GIT_TERMINAL_PROMPT", "0"),
        )
        arguments: tuple[str, ...] = (
            bwrap, "--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid", "--unshare-ipc",
            "--unshare-uts", "--unshare-cgroup", "--unshare-net", "--cap-drop", "ALL", "--clearenv",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--ro-bind", str(worktree.resolve()), "/workspace", "--chdir", "/workspace",
            *cls.git_administration_mounts(worktree, allow_git_directory=True),
            *(item for name, value in environment for item in ("--setenv", name, value)),
            "--", "/usr/bin/bash", "--noprofile", "--norc", "-c", command,
        )
        return cls(arguments=arguments, writable_worktree=False, kind="controller-check")

    @classmethod
    def for_command(cls, *, spec: CommandSpec, worktree: Path, bwrap: str = "/usr/bin/bwrap", skill_asset: Path | None = None, grants: Iterable[Any] = ()) -> "BubblewrapCommand":
        if not Path(bwrap).is_absolute():
            raise PolicyBlocked("bubblewrap executable must be an absolute path")
        if spec.writable_worktree:
            raise PolicyBlocked("worker terminal commands may not receive a writable worktree")
        if (spec.kind == "skill-command") != (skill_asset is not None):
            # (an approved skill script runs only from the controller's own verified copy, and nothing else is ever given one)
            raise PolicyBlocked("an approved skill command needs the controller's verified copy of its script, and no other command is given one")
        asset_mount: tuple[str, ...] = ()
        if skill_asset is not None:
            asset_mount = ("--ro-bind", str(skill_asset), skill_commands_module.sandbox_path(str(spec.skill), str(spec.asset)))
        workspace_mode = "--ro-bind"
        executable_arguments = spec.arguments
        shared = tuple(grants)
        grant_arguments = grants_module.bind_arguments(shared)      # FC-32.2: ``--ro-bind-fd <descriptor> /grants/<n>`` for each shared directory; never a path
        arguments: tuple[str, ...] = (
            bwrap, "--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid", "--unshare-ipc",
            "--unshare-uts", "--unshare-cgroup", "--unshare-net", "--cap-drop", "ALL",
            # `/usr` contains the fixed direct-argv executables, but this host
            # resolves their ELF loader through `/lib` and `/lib64`.  Mirror
            # the ACP-launch sandbox's aliases so an already-approved Python
            # check can execute without mounting another host tree.
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            workspace_mode, str(worktree.resolve()), "/workspace", "--chdir", "/workspace",
            *grant_arguments,
            *asset_mount,
            "--setenv", "HOME", "/tmp", "--setenv", "PATH", "/usr/bin:/bin",
            # A required ``compileall`` check writes bytecode by design.  The
            # worktree remains read-only, so redirect only that interpreter
            # cache to the sandbox's private tmpfs rather than granting a
            # worker write access to a source directory.
            "--setenv", "PYTHONPYCACHEPREFIX", "/tmp/pycache",
            "--setenv", "LANG", "C.UTF-8", "--setenv", "LC_ALL", "C.UTF-8",
            "--setenv", "GIT_OPTIONAL_LOCKS", "0", "--",
            spec.executable, *executable_arguments,
        )
        if spec.kind == "git-inspect":
            # A worktree's .git file points to controller-created Git metadata
            # outside the worktree.  Bind only that worktree metadata and its
            # common object database at their exact paths; no repository root,
            # hooks directory, home directory, or remote credential store is
            # mounted into the command sandbox.
            workspace_mount = "--ro-bind"
            metadata_mount = "--ro-bind"
            prefix = (bwrap, "--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid", "--unshare-ipc",
                      "--unshare-uts", "--unshare-cgroup", "--unshare-net", "--cap-drop", "ALL",
                      "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib",
                      "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
                      workspace_mount, str(worktree.resolve()), "/workspace", "--chdir", "/workspace",
                      *grant_arguments,
                      "--setenv", "HOME", "/tmp", "--setenv", "PATH", "/usr/bin:/bin",
                      "--setenv", "PYTHONPYCACHEPREFIX", "/tmp/pycache",
                      "--setenv", "LANG", "C.UTF-8", "--setenv", "LC_ALL", "C.UTF-8",
                      "--setenv", "GIT_OPTIONAL_LOCKS", "0")
            mounts = cls.git_administration_mounts(worktree)
            arguments = prefix + mounts + ("--", spec.executable, *executable_arguments)
        if shared and not grants_module.argv_is_safe(arguments, shared):
            raise PolicyBlocked("The sandbox command for a shared directory is not in the one allowed form (a descriptor mount at /grants/<n>, read-only), so it was not built")
        return cls(arguments=arguments, writable_worktree=spec.writable_worktree, kind=spec.kind, cleanup=(str(skill_asset),) if skill_asset is not None else (), grants=shared)


# The in-sandbox half of the FR-09 inference bridge: the interpreter comes from the read-only /usr mount, the
# relay script and the bridge socket are bind-mounted read-only at these fixed paths.
RELAY_PYTHON = "/usr/bin/python3"
RELAY_SANDBOX_SCRIPT = "/opt/forgecommand-inference-relay.py"
RELAY_SANDBOX_SOCKET = "/run/forgecommand-inference.sock"
# FC-20.4b3c: the second way out, used only by a step whose packet froze callable tool connections: the tool gateway's socket and the one loopback port the agent reaches it at.
RELAY_SANDBOX_TOOL_SOCKET = "/run/forgecommand-tools.sock"
TOOL_GATEWAY_PORT = 18700


def tool_gateway_port(inference_port: int) -> int:
    """The loopback port, inside the sandbox, where the agent reaches the tool gateway.  One definition serves the launch (the second relay) and the supervisor (what it tells the agent), and it is
    never the inference port: the inference relay already holds that one."""
    return TOOL_GATEWAY_PORT + 1 if inference_port == TOOL_GATEWAY_PORT else TOOL_GATEWAY_PORT


def tool_mcp_servers(connection_ids: Iterable[str], inference_port: int) -> list[dict[str, Any]]:
    """The ``mcpServers`` of ``session/new`` for the frozen connections, sorted by id: one http server each, at the gateway's relay port, with no header (no key is ever sent to the agent)."""
    port = tool_gateway_port(inference_port)
    return [{"type": "http", "name": item, "url": f"http://127.0.0.1:{port}/mcp/{item}", "headers": []} for item in sorted(connection_ids)]


@dataclass(frozen=True)
class OMPACPLaunch:
    """The exact constrained argv used to start OMP's ACP server over stdio."""

    arguments: tuple[str, ...]
    environment: dict[str, str]
    # FR-09: with an isolated worker network, the controller-side supervisor must serve this bridge for the whole
    # life of the process (``socket_path``, ``upstream_host``, ``upstream_port``); None means the host network.
    inference_forward: dict[str, Any] | None = None
    # F-076: the on-disk directory mounted read-only as ``/workspace``; the supervisor mirrors every mediated write into it.
    workspace_view: str | None = None

    @staticmethod
    def inference_bridge(inference_url: str, forwarder_socket: Path, policy: InferenceNetworkPolicy | None = None,
                         endpoint_urls: Mapping[str, str] | None = None) -> dict[str, Any]:
        """Validate the worker's inference URL and describe the one bridge that may leave the sandbox.

        Without a declared ``inference_network_policy`` only a literal loopback endpoint is bridged, exactly as before.  With one, a declared private
        target is bridged too; the policy travels with the bridge so the supervisor re-checks the target at every connect (D-021).

        A policy bound to the controller's state folder also carries that folder and the ``{endpoint_id: url}`` map the machine-grant check reads
        (``endpoint_urls``; none given means none is known, so a machine target finds no grant and is refused), so the supervisor can rebuild the same
        trust root and grant seam.  An unbound policy (a worker host) travels unbound and its ``tls`` targets stay refused.
        """
        parsed = urlparse(inference_url)
        try:
            port = parsed.port
        except ValueError:
            port = None
        declared_private = parsed.hostname != "127.0.0.1" and policy is not None and static_host_refusal(policy, parsed.hostname, parsed.scheme, port) is None
        if (parsed.scheme not in ("http", "https") or (parsed.hostname != "127.0.0.1" and not declared_private) or (parsed.scheme == "https" and not declared_private)
                or port is None or not 1 <= port <= 65535):
            raise PolicyBlocked("A network-isolated ACP worker can reach only a literal loopback HTTP inference endpoint (http://127.0.0.1:PORT) "
                                "or a private target declared in inference_network_policy (an https:// target needs a matching tls entry there)")
        socket_path = str(forwarder_socket)
        if not forwarder_socket.is_absolute() or len(socket_path) > 104:
            raise PolicyBlocked("The ACP inference bridge socket path must be absolute and shorter than 104 characters")
        if declared_private and port < 1024:
            raise PolicyBlocked("An isolated ACP worker reaches a declared private target through a relay inside its sandbox, which cannot listen on a port below 1024; "
                                "serve the model on a port from 1024 up (for example 8000) and update the endpoint URL")
        bridge: dict[str, Any] = {"socket_path": socket_path, "upstream_host": parsed.hostname if declared_private else "127.0.0.1", "upstream_port": port}
        if declared_private:
            assert policy is not None
            bridge["network_policy"] = policy.to_body()
            if policy.state_root is not None:
                bridge["state_root"] = str(policy.state_root)
                bridge["endpoint_urls"] = {str(key): str(value) for key, value in (endpoint_urls or {}).items()}
            if parsed.scheme == "https":
                # The sandbox speaks plain HTTP to its relay; the host-side forwarder must speak verified TLS upstream and never fall back to clear text.
                bridge["tls"] = True
        return bridge

    @staticmethod
    def isolated_network_parts(bridge: Mapping[str, Any], relay: Path, tool_gateway_socket: Path | None = None) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
        """The exact network-isolation arguments of an isolated worker: (namespace flag, relay/socket mounts, relay command prefix).

        One definition serves both the real launch and the doctor's reachability probe, so the probe cannot drift from production.

        FC-20.4b3c: with a ``tool_gateway_socket`` a second relay is chained after the first (``relay --listen-port INFERENCE -- relay --listen-port TOOLS -- agent``) and the gateway's socket is
        bound beside the inference one; with none the three parts are exactly what they were.
        """
        isolation = ("--unshare-net",)
        launcher: tuple[str, ...] = ("--ro-bind", str(relay), RELAY_SANDBOX_SCRIPT, "--ro-bind", str(bridge["socket_path"]), RELAY_SANDBOX_SOCKET)
        command_prefix: tuple[str, ...] = (
            RELAY_PYTHON, "-I", "-S", RELAY_SANDBOX_SCRIPT, "--listen-port", str(bridge["upstream_port"]),
            "--upstream", RELAY_SANDBOX_SOCKET, "--",
        )
        if tool_gateway_socket is not None:
            launcher += ("--ro-bind", str(tool_gateway_socket), RELAY_SANDBOX_TOOL_SOCKET)
            command_prefix += (
                RELAY_PYTHON, "-I", "-S", RELAY_SANDBOX_SCRIPT, "--listen-port", str(tool_gateway_port(int(bridge["upstream_port"]))),
                "--upstream", RELAY_SANDBOX_TOOL_SOCKET, "--",
            )
        return isolation, launcher, command_prefix

    @classmethod
    def build(
        cls, *, omp_executable: Path, worktree: Path, configuration_root: Path,
        state_dir: Path, model_identity: str, runtime_limit: int, read_scope: Iterable[str],
        workspace_view: Path, write_scope: Iterable[str] = (),
        bwrap: str = "/usr/bin/bwrap", network: str = "isolated",
        inference_url: str | None = None, forwarder_socket: Path | None = None, natives_mount: Any | None = None,
        policy: InferenceNetworkPolicy | None = None, grants: Iterable[Any] = (),
        endpoint_urls: Mapping[str, str] | None = None, tool_gateway_socket: Path | None = None,
    ) -> "OMPACPLaunch":
        if not omp_executable.is_file() or not Path(bwrap).is_file():
            raise PolicyBlocked("OMP ACP requires absolute installed OMP and bubblewrap executables")
        if network not in {"isolated", "host"}:
            raise PolicyBlocked("omp_execution.network must be isolated or host")
        if tool_gateway_socket is not None:
            if network != "isolated":
                raise PolicyBlocked("A step with callable tool connections reaches its tools only from a network-isolated sandbox (through the controller-owned relay); "
                                    'a worker on the host network is not given them. Set omp_execution.network to "isolated"')
            if not tool_gateway_socket.is_absolute() or len(str(tool_gateway_socket)) >= 104:
                raise PolicyBlocked("The ACP tool gateway socket path must be absolute and shorter than 104 characters")
        bridge: dict[str, Any] | None = None
        isolation: tuple[str, ...] = ()
        launcher: tuple[str, ...] = ()
        if network == "isolated":
            if inference_url is None or forwarder_socket is None:
                raise PolicyBlocked("A network-isolated ACP worker needs its inference endpoint and bridge socket; refusing to fall back to the host network")
            bridge = cls.inference_bridge(inference_url, forwarder_socket, policy, endpoint_urls)
            relay = Path(__file__).with_name("inference_relay.py").resolve()
            if not relay.is_file() or not Path(RELAY_PYTHON).is_file():
                raise PolicyBlocked(f"The ACP inference relay needs {RELAY_PYTHON} and its relay script; refusing to fall back to the host network")
            isolation, launcher, command_prefix = cls.isolated_network_parts(bridge, relay, tool_gateway_socket)
        else:
            if policy is not None and inference_url is not None and urlparse(inference_url).hostname != "127.0.0.1":
                raise PolicyBlocked("A worker on the host network can use only a literal loopback inference endpoint; a declared private target needs "
                                    'omp_execution.network "isolated" so the worker reaches only that target through the controller-owned relay')
            command_prefix = ()
        if runtime_limit < 1 or not model_identity:
            raise PolicyBlocked("OMP ACP launch has invalid immutable runtime identity")
        # F-076: one controller-owned directory on disk, mounted read-only as the whole of /workspace.  It is filled now with
        # the files the immutable scope selects, and the supervisor keeps it current as mediated writes land in the worktree.
        view = WorkspaceView.create(workspace_view, worktree=worktree, read_scope=read_scope, write_scope=write_scope)
        view_mounts = ("--ro-bind", str(view.root.resolve()), ACP_WORKSPACE_ROOT)
        shared = tuple(grants)
        grant_mounts = grants_module.bind_arguments(shared)      # FC-32.2: each shared directory is mounted read-only by open descriptor (placeholder here, the supervisor's descriptor number at start) at /grants/<n>
        try:
            # The installed OMP binary is dynamically linked.  `/usr` is mounted
            # read-only below, but the ELF loader resolves its standard paths
            # through `/lib` and `/lib64` on this host (both aliases into `/usr`).
            # Recreate only those aliases rather than mounting additional host
            # trees.  Without them bwrap cannot exec `/opt/omp` at all.
            arguments = (
                bwrap, "--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid", "--unshare-ipc",
                "--unshare-uts", "--unshare-cgroup", *isolation, "--cap-drop", "ALL", "--ro-bind", "/usr", "/usr",
                "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
                "--ro-bind", str(omp_executable.resolve()), "/opt/omp", *launcher, *view_mounts, *grant_mounts,
                "--ro-bind", str(configuration_root.resolve()), "/config", "--bind", str(state_dir.resolve()), "/state",
                # OMP unpacks its native modules (hundreds of MB) under $HOME/.omp/natives.  Mount that one path from disk
                # (shared and read-only, or a private on-disk copy) so they never land in the memory-backed state directory.
                *(natives_mount.arguments() if natives_mount is not None else ()),
                "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--chdir", "/workspace",
                "--setenv", "HOME", "/state", "--setenv", "PI_CODING_AGENT_DIR", "/state",
                "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "LANG", "C.UTF-8", "--setenv", "LC_ALL", "C.UTF-8",
                "--", *command_prefix, "/opt/omp", "--config", "/config/models.yml", "--config", "/config/base.yml",
                "--model", model_identity, "--no-extensions", "--no-skills", "--no-rules", "--no-lsp", "--no-pty",
                "--tools", ",".join(ACP_AGENT_TOOLS), "--max-time", str(runtime_limit),
                "--approval-mode", "always-ask", "acp",
            )
            if shared and not grants_module.argv_is_safe(arguments, shared):
                raise PolicyBlocked("The sandbox command for a shared directory is not in the one allowed form (a descriptor mount at /grants/<n>, read-only), so it was not built")
        except BaseException:
            view.remove()
            raise
        return cls(
            arguments=arguments,
            environment={"HOME": "/state", "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
            inference_forward=bridge, workspace_view=str(view.root.resolve()),
        )


class ACPProcessRunner:
    """Own one sandboxed OMP ACP process and its authenticated control socket.

    The socket is not a general command channel.  It exposes only a status
    proof and controller-routed cancellation, both tied to the immutable Linux
    process identity and a per-run secret kept in the controller-owned runner
    directory.  The secret is never put in SQLite, the environment, argv, or
    audit output.
    """

    def __init__(
        self, *, launch: OMPACPLaunch, store: "RuntimeRunStore", runner_id: str, token: bytes,
        control_identity: ProcessIdentity | None = None, transition_on_start: bool = True,
    ):
        self.launch = launch
        self.store = store
        self.runner_id = runner_id
        if len(token) < 32:
            raise ValidationFailure("ACP runner token must contain at least 256 bits")
        self._token = token
        self._token_digest = sha256(token)
        self.process: subprocess.Popen[bytes] | None = None
        self.identity: ProcessIdentity | None = None
        self._driver: ACPStreamDriver | None = None
        self._session_id: str | None = None
        self._control_socket: socket.socket | None = None
        self._control_path: Path | None = None
        self._control_thread: threading.Thread | None = None
        self._control_stop = threading.Event()
        self._callback_pump: ACPCallbackPump | None = None
        self._cancel_terminals: Any | None = None
        self._control_identity = control_identity
        self._transition_on_start = transition_on_start
        self.pass_fds: tuple[int, ...] = ()      # FC-32.2: the open descriptors of the shared directories the sandbox mounts (the only descriptors the sandbox process inherits)
        # HO-RUN-11: the agent's stderr is read on one thread into a bounded buffer.  ``_stderr_lock`` guards the buffer and the thread record;
        # the thread is recorded only after it started, and it alone reads and closes the stream.
        self._stderr_lock = threading.Lock()
        self._stderr_tail = bytearray()
        self._stderr_trimmed = False      # the head was cut: its first, partial line is dropped (a secret cut in half would escape redaction)
        self._stderr_thread: threading.Thread | None = None

    @property
    def durable_identity(self) -> ProcessIdentity | None:
        return self._control_identity or self.identity

    def set_terminal_canceller(self, callback: Any) -> None:
        """Register the only terminal owner before exposing cancellation."""
        if not callable(callback):
            raise ValidationFailure("ACP terminal cancellation callback must be callable")
        self._cancel_terminals = callback

    def start(self, factory: Any = subprocess.Popen) -> ProcessIdentity:
        extra = {"pass_fds": self.pass_fds} if self.pass_fds else {}
        process = factory(
            self.launch.arguments, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=False, close_fds=True, start_new_session=True, env=self.launch.environment, **extra,
        )
        try:
            self._start_stderr_reader(process)
        except BaseException:
            # The pipe would fill and block the agent with nobody reading it: the agent this call started is stopped instead.
            try:
                try:
                    os.killpg(process.pid, signal.SIGKILL)      # (its own session: the sandbox and the agent go together)
                except (OSError, TypeError):
                    process.kill()
                process.wait(timeout=5)
            finally:
                for stream in (process.stdin, process.stdout, process.stderr):
                    if stream is not None:
                        stream.close()
            raise
        identity = process_identity(process.pid)
        if identity is None:
            process.terminate()
            process.wait(timeout=5)
            raise ValidationFailure("ACP runner PID identity could not be recorded")
        if self._transition_on_start and not self.store.transition(
            self.runner_id, "PREPARED", "STARTING", pid=(self.durable_identity or identity).pid,
            process=self.durable_identity or identity,
        ):
            process.terminate()
            process.wait(timeout=5)
            raise ValidationFailure("ACP runner was not in PREPARED state")
        self.process = process
        self.identity = identity
        return identity

    def _start_stderr_reader(self, process: Any) -> None:
        stream = getattr(process, "stderr", None)
        if stream is None:
            return      # (a test factory without a stderr pipe)
        with self._stderr_lock:
            if self._stderr_thread is not None:
                raise ValidationFailure("ACP runner stderr is already being read")
            reader = threading.Thread(target=self._read_stderr, args=(process, stream), name=f"acp-stderr-{self.runner_id}", daemon=True)
            reader.start()                  # raises before anything is recorded: no thread is recorded that did not start
            self._stderr_thread = reader

    def _read_stderr(self, process: Any, stream: Any) -> None:
        """Keep the last ``STDERR_TAIL_BYTES`` of the agent's stderr.  Ends at EOF, or once the process has ended and nothing more is waiting
        (a child that inherited the pipe may keep it open after the agent ended).  It owns ``stream`` and closes it."""
        try:
            try:
                fd = stream.fileno()
            except (OSError, ValueError, TypeError, AttributeError):
                return
            try:
                # poll, not select: select.select refuses a descriptor >= FD_SETSIZE (1024), which a busy controller's pipes reach; the reader
                # would then give up and close the pipe while the agent still writes to it (batch 4 review).
                waiter = select.poll()
                waiter.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR)
            except (OSError, ValueError, TypeError):      # (a closed or fake stream)
                return
            while True:
                try:
                    ready = waiter.poll(_STDERR_POLL_SECONDS * 1000)
                except (OSError, ValueError, TypeError):
                    return
                if not ready:
                    if process.poll() is not None:
                        return
                    continue
                try:
                    chunk = os.read(fd, 4096)
                except OSError:
                    return
                if not chunk:
                    return
                with self._stderr_lock:
                    self._stderr_tail += chunk
                    if len(self._stderr_tail) > STDERR_TAIL_BYTES:
                        del self._stderr_tail[:-STDERR_TAIL_BYTES]
                        self._stderr_trimmed = True
        finally:
            try:
                stream.close()
            except OSError:
                pass

    def stderr_tail(self, *, wait_seconds: float = 1.0) -> str:
        """The agent's last error output, decoded and redacted (at most ``STDERR_TAIL_BYTES``).  Waits up to ``wait_seconds`` for the reader to finish
        when the process has ended, so what it wrote just before it exited is included."""
        with self._stderr_lock:
            reader = self._stderr_thread
        if reader is not None and self.process is not None and self.process.poll() is not None:
            reader.join(timeout=wait_seconds)
        with self._stderr_lock:
            raw, trimmed = bytes(self._stderr_tail), self._stderr_trimmed
        if trimmed and b"\n" in raw:
            raw = raw.split(b"\n", 1)[1]
        from ..security import redact_text
        return redact_text(raw.decode("utf-8", errors="replace"))

    def open_control_socket(self, *, path: Path, driver: "ACPStreamDriver", session_id: str) -> None:
        """Bind a mode-0600 local socket after ACP session negotiation.

        A controller that is reconstructed in the same host process can attach
        via this durable path using the token file.  If the socket or process
        cannot be proven, recovery deliberately leaves the lease protected.
        """
        durable = self.durable_identity
        if durable is None or not process_matches(
            durable.pid, durable.boot_id, durable.start_ticks,
        ):
            raise ACPProtocolError("ACP runner identity became ambiguous before control socket setup")
        if self._control_socket is not None:
            raise ACPProtocolError("ACP control socket is already configured")
        if path.exists() or path.is_symlink():
            raise ACPProtocolError("ACP control socket path already exists")
        if not path.parent.is_dir() or stat.S_IMODE(path.parent.stat().st_mode) != 0o700:
            raise ACPProtocolError("ACP control directory must be controller-owned mode 0700")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            listener.bind(str(path))
            os.chmod(path, 0o600)
            listener.listen(8)
            listener.settimeout(0.2)
        except Exception:
            listener.close()
            raise
        self._driver = driver
        self._session_id = session_id
        self._control_socket = listener
        self._control_path = path
        self.store.set_control_socket(self.runner_id, str(path))
        self._control_thread = threading.Thread(
            target=self._serve_control, name=f"acp-control-{self.runner_id}", daemon=True,
        )
        self._control_thread.start()

    @staticmethod
    def request_control(
        *, path: Path, token: bytes, runner_id: str, expected: ProcessIdentity,
        operation: str, timeout_seconds: float = 2.0,
    ) -> dict[str, Any]:
        """Authenticate a single narrow control request over a Unix socket."""
        if operation not in {"status", "cancel"}:
            raise ACPProtocolError("unsupported ACP control operation")
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(timeout_seconds)
        try:
            client.connect(str(path))
            hello = ACPProcessRunner._receive_control(client)
            if hello.get("runner_id") != runner_id or hello.get("pid") != expected.pid \
                    or hello.get("boot_id") != expected.boot_id or hello.get("start_ticks") != expected.start_ticks:
                raise ACPProtocolError("ACP control socket identity does not match the durable run")
            nonce = hello.get("nonce")
            if not isinstance(nonce, str):
                raise ACPProtocolError("ACP control socket did not provide a nonce")
            proof = hmac.new(token, nonce.encode("ascii"), hashlib.sha256).hexdigest()
            ACPProcessRunner._send_control(client, {"operation": operation, "runner_id": runner_id, "proof": proof})
            response = ACPProcessRunner._receive_control(client)
            if response.get("runner_id") != runner_id or response.get("ok") is not True:
                raise ACPProtocolError("ACP control request was denied")
            return response
        finally:
            client.close()

    @staticmethod
    def _send_control(connection: socket.socket, value: Mapping[str, Any]) -> None:
        body = canonical_json(dict(value)).encode("utf-8")
        if len(body) > MAX_CONTROL_MESSAGE_BYTES:
            raise ACPProtocolError("ACP control message is too large")
        connection.sendall(body + b"\n")

    @staticmethod
    def _receive_control(connection: socket.socket) -> dict[str, Any]:
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_CONTROL_MESSAGE_BYTES:
            block = connection.recv(min(4096, MAX_CONTROL_MESSAGE_BYTES + 1 - total))
            if not block:
                break
            chunks.append(block)
            total += len(block)
            if b"\n" in block:
                break
        raw = b"".join(chunks)
        if len(raw) > MAX_CONTROL_MESSAGE_BYTES or not raw.endswith(b"\n"):
            raise ACPProtocolError("ACP control message is malformed")
        try:
            value = json.loads(raw[:-1])
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ACPProtocolError("ACP control message is not JSON") from exc
        if not isinstance(value, dict):
            raise ACPProtocolError("ACP control message must be an object")
        return value

    def _serve_control(self) -> None:
        assert self._control_socket is not None
        while not self._control_stop.is_set():
            try:
                connection, _ = self._control_socket.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with connection:
                connection.settimeout(2.0)
                try:
                    self._serve_control_connection(connection)
                except (OSError, ACPProtocolError):
                    # A malformed peer is intentionally not given details.
                    continue

    def _serve_control_connection(self, connection: socket.socket) -> None:
        durable = self.durable_identity
        if self.identity is None or durable is None or not process_matches(
            self.identity.pid, self.identity.boot_id, self.identity.start_ticks,
        ):
            return
        nonce = secrets.token_hex(32)
        self._send_control(connection, {
            "runner_id": self.runner_id, "pid": durable.pid,
            "boot_id": durable.boot_id, "start_ticks": durable.start_ticks, "nonce": nonce,
        })
        request = self._receive_control(connection)
        proof = request.get("proof")
        correct = hmac.new(self._token, nonce.encode("ascii"), hashlib.sha256).hexdigest()
        if request.get("runner_id") != self.runner_id or not isinstance(proof, str) or not hmac.compare_digest(proof, correct):
            return
        operation = request.get("operation")
        if operation == "status":
            self._send_control(connection, {"ok": True, "runner_id": self.runner_id, "state": "live"})
            return
        if operation != "cancel":
            return
        if self._driver is None or self._session_id is None:
            return
        # ACP cancellation is emitted before process termination.  No worker
        # process may receive an arbitrary control command through this socket.
        # ACP specifies session/cancel as a notification.  A request ID would
        # leave an unsolicited response competing with the prompt-turn reader.
        self._driver.send_notification("session/cancel", {"sessionId": self._session_id})
        if self._cancel_terminals is None:
            return
        # The terminal mediator owns real subprocess handles.  Database rows
        # alone are never evidence that a terminal process has been stopped.
        self._cancel_terminals()
        terminated = self._terminate_authenticated()
        if terminated:
            self.store.record_authenticated_cancellation(self.runner_id, durable)
            self._send_control(connection, {"ok": True, "runner_id": self.runner_id, "state": "cancelled"})

    def _terminate_authenticated(self) -> bool:
        durable = self.durable_identity
        if self.identity is None or durable is None or not process_matches(
            durable.pid, durable.boot_id, durable.start_ticks,
        ):
            return False
        if self.process is not None and self.process.poll() is not None:
            return True
        if not process_matches(self.identity.pid, self.identity.boot_id, self.identity.start_ticks):
            return False
        try:
            os.killpg(self.identity.pid, signal.SIGTERM)
        except ProcessLookupError:
            return True
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if self.process is not None and self.process.poll() is not None:
                return True
            if not process_matches(self.identity.pid, self.identity.boot_id, self.identity.start_ticks):
                return True
            time.sleep(0.05)
        try:
            os.killpg(self.identity.pid, signal.SIGKILL)
        except ProcessLookupError:
            return True
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if self.process is not None and self.process.poll() is not None:
                return True
            if not process_matches(self.identity.pid, self.identity.boot_id, self.identity.start_ticks):
                return True
            time.sleep(0.05)
        return False

    def ready(self, session_id: str) -> None:
        if not isinstance(session_id, str) or not session_id:
            raise ACPProtocolError("ACP session identifier is required")
        durable = self.durable_identity
        if self.process is None or self.identity is None or durable is None or not process_matches(
            self.identity.pid, self.identity.boot_id, self.identity.start_ticks,
        ):
            raise ACPProtocolError("ACP runner identity became ambiguous before session readiness")
        if not self.store.transition(self.runner_id, "STARTING", "READY", session_id=session_id, process=durable):
            raise ACPProtocolError("ACP runner could not become READY")

    def start_callbacks(self, pump: "ACPCallbackPump") -> None:
        if self._callback_pump is not None:
            raise ACPProtocolError("ACP callback pump is already running")
        self._callback_pump = pump
        pump.start()

    def running(self) -> None:
        durable = self.durable_identity
        if self.identity is None or durable is None or not process_matches(self.identity.pid, self.identity.boot_id, self.identity.start_ticks):
            raise ACPProtocolError("ACP runner identity became ambiguous before prompt delivery")
        if not self.store.transition(self.runner_id, "READY", "RUNNING", process=durable):
            raise ACPProtocolError("ACP runner could not become RUNNING")

    def stop(self, token: bytes) -> bool:
        if not hmac.compare_digest(sha256(token), self._token_digest):
            return False
        return self._terminate_authenticated()

    def finish_turn(self) -> int:
        """Close one completed ACP turn without leaving capacity-owning OMP alive.

        ACP does not give this runner a general session-close authority.
        Once its sole bounded prompt has completed, close stdin and then use the
        same identity-checked process-group stop path as cancellation.  This is
        runner cleanup only; it has no task-state or acceptance authority.
        """
        if self.process is None or self.identity is None:
            raise ACPProtocolError("ACP process is unavailable after completed turn")
        if self.process.poll() is None and self.process.stdin is not None:
            self.process.stdin.close()
            try:
                return self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
        if self.process.poll() is None and not self._terminate_authenticated():
            raise ACPProtocolError("completed ACP turn could not prove runner shutdown")
        try:
            return self.process.wait(timeout=5)
        except subprocess.TimeoutExpired as exc:
            raise ACPProtocolError("completed ACP turn did not terminate within bound") from exc

    def close(self) -> None:
        self._control_stop.set()
        if self._callback_pump is not None:
            self._callback_pump.stop()
        if self._control_socket is not None:
            self._control_socket.close()
            self._control_socket = None
        if self._control_thread is not None:
            self._control_thread.join(timeout=1)
        if self._control_path is not None:
            try:
                self._control_path.unlink()
            except FileNotFoundError:
                pass
        with self._stderr_lock:
            reader = self._stderr_thread
        if reader is not None:
            reader.join(timeout=1)      # the reader owns stderr and closes it itself; it ends once the process has ended
        for stream in (self.process.stdin if self.process else None, self.process.stdout if self.process else None,
                       self.process.stderr if self.process and reader is None else None):
            if stream is not None:
                stream.close()


class ACPStreamDriver:
    """Small strict JSON-RPC driver used by the controller-owned ACP process.

    The driver has no task-state authority.  Its caller persists READY only
    after ``initialize`` and ``session/new`` have both returned schema-valid
    responses, and persists RUNNING only after it has emitted ``session/prompt``.
    """

    def __init__(self, *, read: Any, write: Any):
        self.read = read
        self.write = write
        self._next_id = 1
        self._write_lock = threading.Lock()

    def initialize(self) -> dict[str, Any]:
        response = self.request("initialize", {
            "protocolVersion": ACP_PROTOCOL_VERSION,
            "clientCapabilities": {"fs": {"readTextFile": True, "writeTextFile": True}, "terminal": True, "auth": {"terminal": False}},
            "clientInfo": {"name": "forgecommand", "version": "0.1.0"},
        })
        if response.get("protocolVersion") != ACP_PROTOCOL_VERSION:
            raise ACPProtocolError("ACP agent did not negotiate protocol version 1")
        return response

    def new_session(self, mcp_servers: Sequence[Mapping[str, Any]] = ()) -> str:
        """``session/new``.  ``mcp_servers`` (FC-20.4b3c) are the tool servers the agent is told about, each already the full entry; none is exactly the empty list it always sent."""
        response = self.request("session/new", {"cwd": "/workspace", "mcpServers": [dict(item) for item in mcp_servers]})
        session_id = response.get("sessionId")
        if not isinstance(session_id, str) or not session_id:
            raise ACPProtocolError("ACP agent did not return a session id")
        return session_id

    def prompt(
        self, session_id: str, text: str, *, callback_dispatcher: "ACPCallbackDispatcher | None" = None,
    ) -> dict[str, Any]:
        request_id = self.begin_prompt(session_id, text)
        return self.wait_for_response(
            request_id, callback_dispatcher=callback_dispatcher, callback_session_id=session_id,
        )

    def begin_prompt(self, session_id: str, text: str) -> int:
        """Write one prompt request and return before the turn finishes.

        ACP answers ``session/prompt`` only when the complete turn ends.  The
        caller can therefore make durable RUNNING state true after the request
        is delivered, then use ``wait_for_response`` to mediate the turn.
        """
        if not isinstance(text, str) or not text or len(text.encode("utf-8")) > MAX_MESSAGE_BYTES:
            raise ACPProtocolError("ACP prompt is empty or exceeds the message limit")
        return self.send_request(
            "session/prompt", {"sessionId": session_id, "prompt": [{"type": "text", "text": text}]},
        )

    def request(
        self, method: str, params: Mapping[str, Any], *, callback_dispatcher: "ACPCallbackDispatcher | None" = None,
        callback_session_id: str | None = None,
    ) -> dict[str, Any]:
        request_id = self.send_request(method, params)
        return self.wait_for_response(
            request_id, callback_dispatcher=callback_dispatcher, callback_session_id=callback_session_id,
        )

    def wait_for_response(
        self, request_id: int, *, callback_dispatcher: "ACPCallbackDispatcher | None" = None,
        callback_session_id: str | None = None,
        stop_after_callback: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        validator = ACPMessageValidator(session_id=callback_session_id)
        while True:
            try:
                raw = self.read(MAX_MESSAGE_BYTES + 1)
            except TypeError:
                raw = self.read()
            if not isinstance(raw, bytes) or not raw:
                raise ACPProtocolError("ACP process ended before responding")
            value = validator.parse(raw)
            if value.get("method") is not None:
                if callback_dispatcher is None:
                    raise ACPProtocolError("ACP sent a callback before its session mediator was available")
                try:
                    result = callback_dispatcher.dispatch(value)
                except ACPCallbackRejected as rejected:
                    # F-048: a correctable ResultPacket slip is answered with a
                    # plain JSON-RPC error; the agent may write the result again.
                    if isinstance(value.get("id"), (str, int)):
                        self.respond_error(value["id"], rejected.code, rejected.message)
                        validator.complete(value["id"])
                    continue
                if isinstance(value.get("id"), (str, int)):
                    self.respond(value["id"], result)
                    validator.complete(value["id"])
                # A validated ResultPacket is controller-owned runtime
                # evidence.  The single-turn runner may now finish its
                # bounded session without accepting arbitrary follow-up tool
                # requests from a model that has already reported completion.
                # The supervisor still proves runner/terminal shutdown before
                # it records normal exit; this is not an acceptance shortcut.
                if stop_after_callback is not None and stop_after_callback():
                    return {"stopReason": "controller_result_published"}
                continue
            if value.get("id") != request_id:
                raise ACPProtocolError("ACP response id does not match the outstanding request")
            if "error" in value:
                error = value["error"]
                if not isinstance(error, Mapping) or isinstance(error.get("code"), bool) or not isinstance(error.get("code"), int):
                    raise ACPProtocolError("ACP error response is malformed")
                message = error.get("message")
                if not isinstance(message, str) or not message:
                    raise ACPProtocolError("ACP error response is malformed")
                # Retain the protocol error class and a bounded explanation;
                # never persist arbitrary response data or model output.
                raise ACPProtocolError(f"ACP request failed ({error['code']}): {message[:512]}")
            if not isinstance(value.get("result"), dict):
                raise ACPProtocolError("ACP response result is malformed")
            return value["result"]

    def send_request(self, method: str, params: Mapping[str, Any]) -> int:
        with self._write_lock:
            request_id = self._next_id
            self._next_id += 1
            payload = canonical_json({"jsonrpc": "2.0", "id": request_id, "method": method, "params": dict(params)})
            if len(payload.encode("utf-8")) > MAX_MESSAGE_BYTES:
                raise ACPProtocolError("ACP request exceeds the message limit")
            self.write((payload + "\n").encode("utf-8"))
        return request_id

    def send_notification(self, method: str, params: Mapping[str, Any]) -> None:
        with self._write_lock:
            payload = canonical_json({"jsonrpc": "2.0", "method": method, "params": dict(params)})
            if len(payload.encode("utf-8")) > MAX_MESSAGE_BYTES:
                raise ACPProtocolError("ACP notification exceeds the message limit")
            self.write((payload + "\n").encode("utf-8"))

    def respond(self, request_id: str | int, result: Mapping[str, Any]) -> None:
        if not isinstance(request_id, (str, int)):
            raise ACPProtocolError("ACP callback response requires an id")
        with self._write_lock:
            payload = canonical_json({"jsonrpc": "2.0", "id": request_id, "result": dict(result)})
            if len(payload.encode("utf-8")) > MAX_MESSAGE_BYTES:
                raise ACPProtocolError("ACP callback response exceeds the message limit")
            self.write((payload + "\n").encode("utf-8"))

    def respond_error(self, request_id: str | int, code: int = -32602, message: str = "cancelled") -> None:
        if not isinstance(request_id, (str, int)):
            return
        with self._write_lock:
            payload = canonical_json({"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message[:512]}})
            self.write((payload + "\n").encode("utf-8"))


def supervisor_configuration(
    *, runner_id: str, database: str, ledger: str | None, token_path: str, control_socket_path: str, worktree: str, worker_identity: str, model_identity: str,
    agent_executable: str, agent_version: str, launch: "OMPACPLaunch", task_packet: Mapping[str, Any], activity: Mapping[str, str] | None = None,
    pod_only_nonce_sha256: str | None = None, live_questions: bool = False, agent_configuration: bool = False, agent_tool_sha256: str | None = None,
    tool_gateway_socket: str | None = None, snapshot_roots: Sequence[str] | None = None, directory_grants: Sequence[Any] = (),
) -> dict[str, Any]:
    """The mode-0600 configuration file a detached supervisor reads (the controller's local dispatch and a worker's executor both write exactly this).

    ``live_questions`` is set only when the controller that holds this job's lease said it can relay a live question (FC-29 B-1); without it the supervisor behaves as before the feature.
    RC-F2c: ``snapshot_roots`` (the worker's own snapshot folders) and ``directory_grants`` (the placed folder copies, as ``GrantMount``) are written only when given."""
    body: dict[str, Any] = {
        "runner_id": runner_id, "database": database, "token_path": token_path, "control_socket_path": control_socket_path, "prompt": "bounded job", "worktree": worktree,
        "worker_identity": worker_identity, "model_identity": model_identity, "omp_executable": agent_executable, "omp_version": agent_version,
        "launch_arguments": list(launch.arguments), "launch_environment": launch.environment, "inference_forward": launch.inference_forward,
        "workspace_view": launch.workspace_view, "task_packet": dict(task_packet),
    }
    if agent_tool_sha256 is None:
        # FC-48c: the supervisor refuses a configuration with no program hash.  A worker service is not yet on the stored copy (a later slice), so until then it pins the program it
        # was configured with, by its real path and its bytes as they are now.
        body["omp_executable"] = os.path.realpath(agent_executable)
        agent_tool_sha256 = program_sha256(Path(body["omp_executable"]))
    body["agent_tool_sha256"] = agent_tool_sha256
    if ledger is not None:
        body["ledger"] = ledger
    if live_questions:
        body["live_questions"] = True
    if agent_configuration:
        body["agent_configuration"] = True      # (FC-34.1: set only when the controller that holds this job's lease offered a configuration; without it the supervisor behaves as before the feature)
    if activity is not None:
        body["activity"] = dict(activity)
    if tool_gateway_socket is not None:
        body["tool_gateway"] = {"socket_path": tool_gateway_socket}      # (FC-20.4b3c: exactly the one key the supervisor's validator accepts; the address and key name never travel here)
    if pod_only_nonce_sha256 is not None:
        body["isolation"] = "pod-only"          # (a lower trust level: only a single-job pod that made its attestation may ask for it - see runtime/pod_only.py)
        body["pod_only_nonce_sha256"] = pod_only_nonce_sha256
    if snapshot_roots is not None:
        body["snapshot_roots"] = list(snapshot_roots)
    if directory_grants:
        body["directory_grants"] = [item.to_config() for item in directory_grants]      # (the same key and shape the controller's local dispatch writes)
    return body


def record_prepared_run(database: Database, *, runner_id: str, task_id: str, attempt_id: str, dispatch_id: str, configuration_digest: str, control_socket_path: str, token_digest: str) -> None:
    """The durable PREPARED record of a run (before anything is started)."""
    with database.transaction() as connection:
        connection.execute(
            """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,control_socket_path,token_digest,started_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (runner_id, task_id, attempt_id, dispatch_id, RUNTIME_ADAPTER_ID, ACP_PROTOCOL_VERSION, configuration_digest, "PREPARED", control_socket_path, token_digest, utc_now()))


def bind_run_configuration(database: Database, *, runner_id: str, agent_version: str, configuration_digest: str) -> bool:
    with database.transaction() as connection:
        return connection.execute("UPDATE runtime_runs SET omp_version=?,configuration_digest=? WHERE runner_id=? AND state='PREPARED'", (agent_version, configuration_digest, runner_id)).rowcount == 1


class RuntimeRunStore:
    """Narrow persistence boundary for ACP runtime and terminal evidence."""

    def __init__(self, database: Database):
        self.database = database

    def prepare(
        self, *, runner_id: str, task_id: str, attempt_id: str, dispatch_id: str,
        configuration_digest: str, token_digest: str,
    ) -> None:
        with self.database.transaction() as connection:
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,
                   protocol_version,configuration_digest,state,token_digest,started_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (runner_id, task_id, attempt_id, dispatch_id, "omp-acp", ACP_PROTOCOL_VERSION,
                 configuration_digest, "PREPARED", token_digest, utc_now()),
            )

    def transition(self, runner_id: str, expected: str, target: str, *, session_id: str | None = None, pid: int | None = None, process: ProcessIdentity | None = None, evidence: Mapping[str, Any] | None = None) -> bool:
        if target not in {"STARTING", "READY", "RUNNING", "CANCEL_REQUESTED", "EXITED", "FAILED", "LOST"}:
            raise ValidationFailure("invalid ACP runtime state")
        with self.database.transaction() as connection:
            try:
                result = connection.execute(
                    """UPDATE runtime_runs SET state=?,session_id=COALESCE(?,session_id),pid=COALESCE(?,pid),
                       boot_id=COALESCE(?,boot_id),process_start_ticks=COALESCE(?,process_start_ticks),
                       last_heartbeat=?,evidence_json=? WHERE runner_id=? AND state=?""",
                    (target, session_id, pid, process.boot_id if process else None,
                     process.start_ticks if process else None, utc_now(), canonical_json(dict(evidence or {})), runner_id, expected),
                )
            except sqlite3.IntegrityError as exc:
                if not is_session_reuse(exc):
                    raise
                raise RuntimeSessionReused() from exc
            return result.rowcount == 1

    def bind_starting_process(self, runner_id: str, process: ProcessIdentity) -> bool:
        """Bind the exact supervisor identity while startup ownership is active.

        The controller and detached supervisor may observe the same process
        during startup. Either may record it, but only the same immutable
        process identity is accepted.
        """
        with self.database.transaction() as connection:
            row = connection.execute(
                """SELECT state,pid,boot_id,process_start_ticks FROM runtime_runs
                   WHERE runner_id=?""",
                (runner_id,),
            ).fetchone()
            if row is None or row["state"] not in {"STARTING", "READY", "RUNNING"}:
                return False
            existing = (row["pid"], row["boot_id"], row["process_start_ticks"])
            expected = (process.pid, process.boot_id, process.start_ticks)
            if any(item is not None for item in existing) and existing != expected:
                return False
            updated = connection.execute(
                """UPDATE runtime_runs SET pid=?,boot_id=?,process_start_ticks=?,last_heartbeat=?
                   WHERE runner_id=? AND state IN ('STARTING','READY','RUNNING')
                     AND (pid IS NULL OR (pid=? AND boot_id=? AND process_start_ticks=?))""",
                (
                    process.pid, process.boot_id, process.start_ticks, utc_now(), runner_id,
                    process.pid, process.boot_id, process.start_ticks,
                ),
            )
            return updated.rowcount == 1

    def set_control_socket(self, runner_id: str, path: str) -> None:
        if not isinstance(path, str) or not path.startswith("/"):
            raise ValidationFailure("ACP control socket path must be absolute")
        with self.database.transaction() as connection:
            result = connection.execute(
                "UPDATE runtime_runs SET control_socket_path=?,last_heartbeat=? "
                "WHERE runner_id=? AND state='STARTING' "
                "AND (control_socket_path IS NULL OR control_socket_path=?)",
                (path, utc_now(), runner_id, path),
            )
            if result.rowcount != 1:
                raise ACPProtocolError("ACP control socket could not be bound to the durable runtime run")

    def prepare_terminal(
        self, *, runner_id: str, attempt_id: str, dispatch_id: str, session_id: str,
        tool_call_id: str, permission_request: Mapping[str, Any], spec: CommandSpec,
    ) -> str:
        """Persist policy validation before, but never instead of, gate approval.

        ``POLICY_VALIDATED`` is deliberately not executable.  The approval gate
        atomically changes it to ``ALLOW_ONCE`` only after it records the ACP
        request decision with all immutable identity bindings.
        """
        if not isinstance(permission_request, Mapping):
            raise ValidationFailure("ACP terminal permission request must be an object")
        terminal_id = f"terminal-{uuid.uuid4()}"
        request_digest = sha256(dict(permission_request))
        arguments_digest = sha256("\x00".join(spec.arguments))
        working_directory_digest = sha256("/workspace")
        with self.database.transaction() as connection:
            runner = connection.execute(
                "SELECT 1 FROM runtime_runs WHERE runner_id=? AND attempt_id=? AND dispatch_id=? AND session_id=? AND state IN ('READY','RUNNING')",
                (runner_id, attempt_id, dispatch_id, session_id),
            ).fetchone()
            if runner is None:
                raise ValidationFailure("ACP runner is not ready for this immutable terminal request")
            prior_approval = connection.execute(
                """SELECT request_digest FROM operation_approvals
                   WHERE runner_id=? AND attempt_id=? AND dispatch_id=? AND acp_session_id=? AND tool_call_id=?""",
                (runner_id, attempt_id, dispatch_id, session_id, tool_call_id),
            ).fetchone()
            if prior_approval is not None and prior_approval["request_digest"] != request_digest:
                raise ACPProtocolError("ACP terminal request conflicts with an existing immutable operation")
            existing = connection.execute(
                """SELECT terminal_operation_id,attempt_id,dispatch_id,session_id,tool_call_id,
                   request_digest,command_policy_version,executable,arguments_digest,
                   working_directory_digest,environment_names_json,decision,state
                   FROM terminal_operations WHERE runner_id=? AND tool_call_id=?""",
                (runner_id, tool_call_id),
            ).fetchone()
            if existing is not None:
                expected = (
                    attempt_id, dispatch_id, session_id, tool_call_id, request_digest,
                    CommandPolicy.version, spec.executable, arguments_digest,
                    working_directory_digest, "[]",
                )
                observed = tuple(existing[column] for column in (
                    "attempt_id", "dispatch_id", "session_id", "tool_call_id", "request_digest",
                    "command_policy_version", "executable", "arguments_digest",
                    "working_directory_digest", "environment_names_json",
                ))
                if observed != expected:
                    raise ACPProtocolError("ACP terminal request conflicts with an existing immutable operation")
                if existing["state"] != "PREPARED" or existing["decision"] not in {"POLICY_VALIDATED", "ALLOW_ONCE"}:
                    raise ACPProtocolError("ACP terminal request replay is no longer pending")
                return str(existing["terminal_operation_id"])
            connection.execute(
                """INSERT INTO terminal_operations(terminal_operation_id,runner_id,attempt_id,dispatch_id,
                   session_id,tool_call_id,request_digest,command_policy_version,executable,arguments_digest,
                   working_directory_digest,environment_names_json,operation_digest,decision,reason,state,started_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (terminal_id, runner_id, attempt_id, dispatch_id, session_id, tool_call_id, request_digest,
                 CommandPolicy.version, spec.executable, arguments_digest,
                 working_directory_digest, "[]", spec.operation_digest, "POLICY_VALIDATED",
                 # FC-23.1: an approved skill script names its approval and skill here (the existing reason column; no new field)
                 "direct argv accepted by controller command policy" if spec.approval is None
                 else f"approved skill command accepted by controller command policy (approval {spec.approval}, skill {spec.skill})", "PREPARED", utc_now()),
            )
        return terminal_id

    def consume_file_approval(
        self, *, approval_id: str, runner_id: str, attempt_id: str, dispatch_id: str,
        session_id: str, tool_call_id: str,
    ) -> bool:
        """Atomically consume exactly one persisted file-operation approval."""
        with self.database.transaction() as connection:
            result = connection.execute(
                """UPDATE operation_approvals SET consumed_at=? WHERE approval_id=? AND runner_id=?
                   AND attempt_id=? AND dispatch_id=? AND acp_session_id=? AND tool_call_id=?
                   AND decision='ALLOW_ONCE' AND consumed_at IS NULL AND terminal_operation_id IS NULL
                   AND EXISTS(SELECT 1 FROM runtime_runs WHERE runner_id=? AND attempt_id=?
                              AND dispatch_id=? AND session_id=? AND state IN ('READY','RUNNING'))""",
                (utc_now(), approval_id, runner_id, attempt_id, dispatch_id, session_id, tool_call_id,
                 runner_id, attempt_id, dispatch_id, session_id),
            )
            return result.rowcount == 1

    def consume_terminal_approval(
        self, *, terminal_operation_id: str, approval_id: str, runner_id: str,
        attempt_id: str, dispatch_id: str, session_id: str, tool_call_id: str,
    ) -> bool:
        """Bind one allow-once gate record to one terminal before execution."""
        with self.database.transaction() as connection:
            terminal = connection.execute(
                """SELECT 1 FROM terminal_operations WHERE terminal_operation_id=? AND approval_id=?
                   AND runner_id=? AND attempt_id=? AND dispatch_id=? AND session_id=? AND tool_call_id=?
                   AND decision='ALLOW_ONCE' AND state='PREPARED'""",
                (terminal_operation_id, approval_id, runner_id, attempt_id, dispatch_id, session_id, tool_call_id),
            ).fetchone()
            if terminal is None:
                return False
            consumed = connection.execute(
                """UPDATE operation_approvals SET consumed_at=? WHERE approval_id=? AND runner_id=?
                   AND attempt_id=? AND dispatch_id=? AND acp_session_id=? AND tool_call_id=?
                   AND terminal_operation_id=? AND decision='ALLOW_ONCE' AND consumed_at IS NULL
                   AND EXISTS(SELECT 1 FROM runtime_runs WHERE runner_id=? AND attempt_id=?
                              AND dispatch_id=? AND session_id=? AND state IN ('READY','RUNNING'))""",
                (utc_now(), approval_id, runner_id, attempt_id, dispatch_id, session_id, tool_call_id,
                 terminal_operation_id, runner_id, attempt_id, dispatch_id, session_id),
            )
            if consumed.rowcount != 1:
                return False
            started = connection.execute(
                "UPDATE terminal_operations SET state='RUNNING',started_at=? WHERE terminal_operation_id=? AND state='PREPARED'",
                (utc_now(), terminal_operation_id),
            )
            if started.rowcount != 1:
                raise RuntimeError("terminal operation changed after approval consumption")
            return True

    def terminal_finished(
        self, terminal_operation_id: str, *, exit_code: int | None, output_digest: str | None,
        output_artifact_path: str | None, output_truncated: bool, termination_reason: str | None = None,
    ) -> bool:
        with self.database.transaction() as connection:
            result = connection.execute(
                """UPDATE terminal_operations SET state='EXITED',completed_at=?,exit_code=?,output_digest=?,
                   output_artifact_path=?,output_truncated=?,termination_reason=?
                   WHERE terminal_operation_id=? AND state='RUNNING'""",
                (utc_now(), exit_code, output_digest, output_artifact_path, int(output_truncated),
                 termination_reason, terminal_operation_id),
            )
            return result.rowcount == 1

    def record_terminal_environment(self, terminal_operation_id: str, *, applied: Iterable[str], dropped: Iterable[str]) -> None:
        """R17: keep, on the running terminal's audit row, the environment names its request set (applied) and the ones it did not get (dropped).  Names only, never values."""
        names = canonical_json({"applied": sorted(set(applied)), "dropped": sorted(set(dropped))})
        with self.database.transaction() as connection:
            result = connection.execute(
                "UPDATE terminal_operations SET environment_names_json=? WHERE terminal_operation_id=? AND state='RUNNING'",
                (names, terminal_operation_id),
            )
        if result.rowcount != 1:
            raise ACPProtocolError("ACP terminal environment names could not be recorded, so the command was not started")

    def release_prepared_terminals(self, runner_id: str, *, reason: str) -> int:
        """Close approvals that never acquired a terminal process."""
        with self.database.transaction() as connection:
            result = connection.execute(
                """UPDATE terminal_operations SET state='RELEASED',completed_at=?,termination_reason=?
                   WHERE runner_id=? AND state='PREPARED'""",
                (utc_now(), reason[:256], runner_id),
            )
            return result.rowcount

    def heartbeat(self, runner_id: str, *, evidence: Mapping[str, Any] | None = None) -> None:
        preview = canonical_json(dict(evidence or {}))[:4096]
        with self.database.transaction() as connection:
            result = connection.execute(
                "UPDATE runtime_runs SET last_heartbeat=?,evidence_json=? "
                "WHERE runner_id=? AND state IN ('READY','RUNNING','CANCEL_REQUESTED')",
                (utc_now(), preview, runner_id),
            )
            if result.rowcount != 1:
                raise ACPProtocolError("ACP heartbeat has no live durable runner")

    def record_authenticated_cancellation(self, runner_id: str, process: ProcessIdentity) -> None:
        """Persist trusted child-stop evidence before the supervisor exits."""
        evidence = canonical_json({
            "cancellation": "authenticated_omp_child_terminated",
            "runner_pid": process.pid,
            "runner_boot_id": process.boot_id,
            "runner_start_ticks": process.start_ticks,
        })
        with self.database.transaction() as connection:
            result = connection.execute(
                "UPDATE runtime_runs SET cancellation_evidence_json=? WHERE runner_id=? AND state='CANCEL_REQUESTED'",
                (evidence, runner_id),
            )
            if result.rowcount != 1:
                raise ACPProtocolError("ACP cancellation evidence has no cancel-requested runtime")

class ACPSessionMediator:
    """Controller-owned callback mediator for one negotiated immutable ACP session.

    The ACP stream driver supplies decoded callbacks to this object.  It has no
    lifecycle authority and cannot transition tasks: it only returns bounded
    callback results after durable approvals and consumes the approval before a
    file mutation or terminal handoff.
    """

    def __init__(
        self, *, database: Database, task_packet: Mapping[str, Any], worktree: Path,
        runner_id: str, session_id: str, worker_identity: str, model_identity: str,
        workspace_view: Path | None = None, skill_assets: SkillAssetSource | None = None, grants: Iterable[Any] = (),
    ):
        self.packet = dict(task_packet)
        # FC-32.2: the read-only directories this attempt's sandbox mounts at /grants/<n> (empty for every runtime but the controller-owned sandboxed one).  The agent's file reads may be served from them; no write ever is.
        self.grants = tuple(grants)
        self.grant_reader = grants_module.GrantReader(self.grants)
        self.directory_request: Callable[[str, str], Callable[[], Any]] | None = None      # the supervisor installs it when a directory can be asked for from here (roots are configured and the database is the controller's): it checks the path and returns what creates the request
        self.runner_id = runner_id
        self.session_id = session_id
        self.worker_identity = worker_identity
        self.model_identity = model_identity
        read_scope = self.packet.get("read_scope")
        if not isinstance(read_scope, list) or not read_scope or not all(isinstance(item, str) and item for item in read_scope):
            raise ACPProtocolError("ACP TaskPacket requires an explicit immutable read scope")
        self.files = WorkspaceFiles(
            worktree, read_scope=tuple(read_scope),
            write_scope=tuple(self.packet["allowed_write_scope"]),
            agent_workspace_root=ACP_WORKSPACE_ROOT,
            view=None if workspace_view is None else WorkspaceView.attach(workspace_view),
        )
        self.policy = CommandPolicy(
            worktree=worktree, required_checks=tuple(self.packet["required_checks"]),
            write_scope=tuple(self.packet["allowed_write_scope"]),
            agent_workspace_root=ACP_WORKSPACE_ROOT,
            # FC-23.1: the approved skill scripts frozen into this attempt's packet, and nowhere else (verification and the environment saga build their policies without any).
            skill_commands=skill_commands_module.from_capabilities(self.packet.get("capabilities")),
        )
        self.skill_assets = skill_assets
        self.store = RuntimeRunStore(database)
        self.gate = OperationApprovalGate(
            database,
            ApprovalContext(
                self.packet["task_id"], self.packet["attempt_id"], self.packet["dispatch_id"],
                worktree, tuple(self.packet["allowed_write_scope"]),
                tuple(read_scope), runner_id, session_id,
                Path(self.packet["result_path"]), ACP_WORKSPACE_ROOT,
                str(self.packet.get("result_agent_path", ACP_RESULT_PATH)),
                tuple(item.mount for item in self.grants),
            ),
            policy_version=str(self.packet["policy_version"]),
        )
        # Explicit OMP permission requests are retained even when denied so a
        # later callback cannot turn a denied request into an implicit read.
        self._approvals: dict[str, tuple[str, ApprovalDecision]] = {}
        self._terminal_ids: dict[str, str] = {}
        self._terminal_specs: dict[str, CommandSpec] = {}
        self.command_builder: Any = None     # the sandboxed command, unless the pod-only runtime (runtime/pod_only.py) installs its own
        # F-048: correctable ResultPacket slips seen in this attempt (one mediator per attempt).
        self.result_corrections: list[str] = []
        self._permission_requests = 0     # R18: counted for the refusal evidence only; it grants nothing

    @staticmethod
    def _callback_key(kind: str, *, path: str | None = None, content: str | None = None,
                      executable: str | None = None, arguments: Iterable[str] = (),
                      cwd: str | None = None) -> str:
        value: dict[str, Any] = {"kind": kind}
        if path is not None:
            value["path"] = path
        if content is not None:
            value["content_digest"] = sha256(content)
        if executable is not None:
            value.update({"executable": executable, "arguments": list(arguments), "cwd": cwd})
        return canonical_json(value)

    @staticmethod
    def terminal_cwd(raw: Mapping[str, Any]) -> str:
        """Normalize OMP's omitted terminal cwd to the immutable ACP root.

        OMP 18 may omit ``cwd`` from both sides of one terminal operation.  An
        omitted field has one safe interpretation because the ACP session is
        bound to ``/workspace``.  A supplied value remains subject to the
        normal exact-worktree policy and malformed supplied values fail closed.
        """
        return normalize_acp_terminal_cwd(raw)

    def _permission_operation(self, tool: Mapping[str, Any]) -> tuple[str, CommandSpec | None]:
        kind = str(tool.get("kind", "")).lower()
        raw = tool.get("rawInput")
        if not isinstance(raw, Mapping):
            raise ACPProtocolError("ACP permission request lacks structured operation input")
        if kind in {"read", "search"}:
            path = raw.get("path")
            if not isinstance(path, str):
                raise ACPProtocolError("ACP file-read permission lacks a path")
            return self._callback_key("read", path=path), None
        if kind in {"edit", "write"}:
            path = raw.get("path")
            content = raw.get("content")
            if not isinstance(path, str) or not isinstance(content, str):
                raise ACPProtocolError("ACP file-write permission lacks an exact path and content")
            return self._callback_key("write", path=path, content=content), None
        if kind in {"terminal", "execute", "bash"}:
            if "executable" in raw:
                executable = raw.get("executable")
                arguments = raw.get("arguments", raw.get("args"))
                arguments_present = True
            else:
                executable = raw.get("command")
                arguments_present = "arguments" in raw or "args" in raw
                arguments = raw.get("arguments", raw.get("args"))
            cwd = self.terminal_cwd(raw)
            executable, arguments = normalize_omp_terminal_command(
                executable, arguments, arguments_present=arguments_present,
            )
            if raw.get("env") not in (None, []):
                raise ACPProtocolError("ACP terminal permission requests an unsupported environment")
            normalize_acp_output_limit(
                raw.get("outputByteLimit"), context="ACP terminal permission request",
            )
            spec = self.policy.validate(executable, arguments, cwd)
            if spec.kind == "skill-command":
                self._check_skill_script(spec)     # (a refusal here is a persisted denial, like any other policy refusal; nothing is prepared)
            return self._callback_key("terminal", executable=spec.executable, arguments=spec.arguments, cwd=cwd), spec
        raise ACPProtocolError("unsupported ACP permission tool kind")

    def _check_skill_script(self, spec: CommandSpec) -> None:
        """An approved skill script runs only where the controller can read its own verified copy: a session without that (a worker's ledger, the pod-only runtime) refuses it."""
        if self.skill_assets is None or self.command_builder is not None:
            raise PolicyBlocked("terminal command is not allowed: this runtime does not run approved skill commands")
        self.skill_assets.check(spec)

    def request_permission(self, request: Mapping[str, Any]) -> ApprovalDecision:
        if not isinstance(request, dict) or request.get("sessionId") != self.session_id:
            raise ACPProtocolError("ACP permission request has the wrong session")
        tool = request.get("toolCall")
        if not isinstance(tool, dict) or not isinstance(tool.get("toolCallId"), str):
            raise ACPProtocolError("ACP permission request has no tool call id")
        self._permission_requests += 1
        try:
            key, spec = self._permission_operation(tool)
        except PolicyBlocked as exc:
            # A parsed, session-bound terminal request can be refused without
            # aborting the whole ACP turn.  Preserve the identity-bound DENY
            # through the normal gate so an exact replay is stable, while a
            # changed request under the same tool-call ID remains an immutable
            # protocol conflict.  Never create a terminal operation for a
            # command that failed CommandPolicy validation.
            if not self.gate.has_unambiguous_allow_once(request):
                raise ACPProtocolError("ACP terminal policy denial request lacks an unambiguous one-time option") from exc
            prior = self.gate.prior_terminal_denial(request)
            if prior is not None:
                return prior
            if self.gate.has_conflicting_operation_identity(request):
                raise ACPProtocolError("ACP terminal request conflicts with an existing immutable operation") from exc
            return self.gate.deny(
                request, reason=f"terminal command denied by controller policy: {str(exc)}",
            )
        if spec is not None:
            prior_denial = self.gate.prior_terminal_denial(request)
            if prior_denial is not None:
                return prior_denial
            pending = self._approvals.get(key)
            has_once = self.gate.has_unambiguous_allow_once(request)
            if pending is not None and pending[1].decision == "ALLOW_ONCE":
                # ACP terminal/create does not carry a tool-call ID. Retain one
                # pending authorization for each normalized command so the
                # callback cannot be attributed to a different request.  A
                # malformed replay of the same ID must also leave that pending
                # approval intact: recording its denial is evidence, not a
                # replacement callback binding.
                if pending[0] != tool["toolCallId"]:
                    return self.gate.deny(
                        request,
                        reason="an identical terminal command already has a pending one-time approval",
                    )
                if not has_once:
                    return self.gate.deny(
                        request,
                        reason="a pending terminal approval cannot be changed",
                    )
            # A malformed request still receives a durable denial, but it
            # cannot reserve a terminal-operation identity or command digest.
            # A later, distinct ACP tool call must be independently validated.
            if not has_once:
                decision = self.gate.decide(request)
                self._approvals[key] = (tool["toolCallId"], decision)
                return decision
            terminal_id = self.store.prepare_terminal(
                runner_id=self.runner_id, attempt_id=self.packet["attempt_id"], dispatch_id=self.packet["dispatch_id"],
                session_id=self.session_id, tool_call_id=tool["toolCallId"], permission_request=request, spec=spec,
            )
            decision = self.gate.decide_terminal(request, terminal_operation_id=terminal_id)
            if decision.decision == "ALLOW_ONCE":
                self._terminal_ids[key] = terminal_id
                self._terminal_specs[key] = spec
        else:
            decision = self.gate.decide(request)
        self._approvals[key] = (tool["toolCallId"], decision)
        return decision

    @staticmethod
    def _direct_read_tool_call_id(*, callback_id: str | int, path: str) -> str:
        """Bind an OMP direct read callback to one durable approval record.

        OMP protocol-22 issues `fs/read_text_file` directly for ordinary reads;
        it does not first emit `session/request_permission`.  ACP callback IDs
        are unique while outstanding, so derive an opaque tool-call identity
        from that exact ID and path rather than trusting a model-supplied title.
        """
        if isinstance(callback_id, bool) or not isinstance(callback_id, (str, int)):
            raise ACPProtocolError("ACP filesystem callback is missing its JSON-RPC id")
        material = canonical_json({"callback_id": callback_id, "path": path})
        return "acp-fs-read-" + sha256(material)[:32]

    def _direct_read_approval(self, *, path: str, callback_id: str | int) -> tuple[str, ApprovalDecision]:
        tool_call_id = self._direct_read_tool_call_id(callback_id=callback_id, path=path)
        request = {
            "sessionId": self.session_id,
            "toolCall": {
                "toolCallId": tool_call_id,
                "kind": "read",
                "rawInput": {"path": path},
            },
            # This is a controller-created representation of a direct ACP
            # filesystem callback.  It is never returned to OMP as a broad
            # grant and is consumed atomically by this one callback.
            "options": [{"optionId": "controller-read-once", "kind": "allow_once"}],
        }
        decision = self.gate.decide(request)
        if decision.decision != "ALLOW_ONCE":
            raise ACPProtocolError("ACP direct filesystem read is outside immutable scope")
        return tool_call_id, decision

    @staticmethod
    def _direct_write_tool_call_id(*, callback_id: str | int) -> str:
        """Return the stable controller identity for one direct write callback.

        OMP 18 does not precede its normal ACP write bridge with
        ``session/request_permission``.  The callback ID is therefore the
        immutable transport identity; the persisted request digest binds that
        identity to the exact path and content digest.
        """
        if isinstance(callback_id, bool) or not isinstance(callback_id, (str, int)):
            raise ACPProtocolError("ACP filesystem callback is missing its JSON-RPC id")
        return "acp-fs-write-" + sha256(canonical_json({"callback_id": callback_id}))[:32]

    def _direct_write_approval(
        self, *, path: str, content: str, callback_id: str | int,
    ) -> tuple[str, ApprovalDecision]:
        tool_call_id = self._direct_write_tool_call_id(callback_id=callback_id)
        request = {
            "sessionId": self.session_id,
            "toolCall": {
                "toolCallId": tool_call_id,
                "kind": "write",
                "rawInput": {"path": path, "content": content},
            },
            # This controller-created request represents OMP's direct
            # fs/write_text_file bridge. It permits exactly this callback and
            # is never returned to OMP as an ongoing grant.
            "options": [{"optionId": "controller-write-once", "kind": "allow_once"}],
        }
        if self.gate.has_conflicting_operation_identity(request):
            self.gate.deny(
                request,
                reason="ACP direct filesystem callback conflicts with its immutable identity",
            )
            raise ACPProtocolError("ACP direct filesystem callback conflicts with its immutable identity")
        decision = self.gate.decide(request)
        if decision.decision != "ALLOW_ONCE":
            raise RuntimeWriteOutsideScope("ACP direct filesystem write is outside immutable scope")
        return tool_call_id, decision

    live_questions = True   # (the supervisor turns it off when the controller holding the lease did not offer live questions: FC-29 B-1)

    def read_text(self, *, path: str, callback_id: str | int) -> str:
        if self.live_questions and path == REPLY_PATH:
            try:
                return RuntimeQuestions(self.store.database).wait(
                    runner_id=self.runner_id, session_id=self.session_id,
                    heartbeat=lambda: self.store.heartbeat(self.runner_id, evidence={"event": "waiting_for_human"}),
                    alive=getattr(self, "session_alive", None),
                )
            except ConductorError as exc:
                raise ACPCallbackRejected(str(exc)) from exc
        if self.live_questions and path == QUESTION_PATH:
            raise ACPCallbackRejected("The question endpoint accepts writes only.")
        key = self._callback_key("read", path=path)
        if key in self._approvals:
            tool_call_id, decision = self._approval(key, terminal=False)
        else:
            tool_call_id, decision = self._direct_read_approval(path=path, callback_id=callback_id)
        if not self.store.consume_file_approval(
            approval_id=decision.approval_id, runner_id=self.runner_id, attempt_id=self.packet["attempt_id"],
            dispatch_id=self.packet["dispatch_id"], session_id=self.session_id, tool_call_id=tool_call_id,
        ):
            raise ACPProtocolError("ACP file read approval is missing, stale, or already consumed")
        if grants_module.GrantReader.handles(path):
            # FC-32.2: a file under a shared directory (the gate allowed only a granted /grants/<n>): read through the no-follow walk, never a link, never anything but a regular text file
            try:
                return self.grant_reader.read_text(path)
            except grants_module.DirectoryGrantError as exc:
                raise ACPCallbackRejected(str(exc)) from exc
        return self.files.read_text(path)

    def write_text(self, *, path: str, content: str, callback_id: str | int) -> dict[str, Any]:
        if grants_module.GrantReader.handles(path):
            # FC-32.2: a shared directory is read-only.  Refused before any approval is consumed or any file is touched, whatever the content and whether or not the path is granted to this step.
            raise ACPCallbackRejected(grants_module.READ_ONLY_WORDS)
        if self.live_questions and path == QUESTION_PATH:
            try:
                if len(content.encode("utf-8")) > MAX_QUESTION_BYTES + 128:
                    raise ConductorError("The question exceeds its text limit.")
                value = json.loads(content)
                if not isinstance(value, dict) or set(value) not in ({"question"}, {"question", "directory", "why"}):
                    raise ConductorError('Write exactly {"question":"your question"} to the question endpoint (to ask to read a directory, add "directory" and "why" together).')
                if "directory" in value:
                    # FC-32.2: the question also asks to read a directory.  The path is checked first; an invalid one creates nothing (not even the question) and the agent is told why in plain words.
                    if self.directory_request is None:
                        raise ConductorError("Asking to read a directory is not available here. Ask your question without a directory.")
                    if not isinstance(value["directory"], str) or not isinstance(value["why"], str):
                        raise ConductorError('"directory" and "why" must be text.')
                    try:
                        create_request = self.directory_request(value["directory"], value["why"])
                    except grants_module.DirectoryGrantError as exc:
                        raise ConductorError(str(exc)) from exc
                else:
                    create_request = None
                RuntimeQuestions(self.store.database).create(
                    runner_id=self.runner_id, task_id=self.packet["task_id"], attempt_id=self.packet["attempt_id"],
                    dispatch_id=self.packet["dispatch_id"], session_id=self.session_id,
                    callback_id=callback_id, question=value["question"],
                )
                if create_request is not None:
                    create_request()      # (the question is recorded first, so a request is never made for a question that was refused)
                return {}  # ACP WriteTextFileResponse has no content payload.
            except (ConductorError, ValueError) as exc:
                raise ACPCallbackRejected("The question was refused: " + str(exc)) from exc
        if self.live_questions and path == REPLY_PATH:
            raise ACPCallbackRejected("The reply endpoint accepts reads only.")
        key = self._callback_key("write", path=path, content=content)
        if key in self._approvals:
            tool_call_id, decision = self._approval(key, terminal=False)
        else:
            tool_call_id, decision = self._direct_write_approval(
                path=path, content=content, callback_id=callback_id,
            )
        if not self.store.consume_file_approval(
            approval_id=decision.approval_id, runner_id=self.runner_id, attempt_id=self.packet["attempt_id"],
            dispatch_id=self.packet["dispatch_id"], session_id=self.session_id, tool_call_id=tool_call_id,
        ):
            raise ACPProtocolError("ACP file write approval is missing, stale, or already consumed")
        if path == str(self.packet.get("result_agent_path", ACP_RESULT_PATH)):
            try:
                return {"result_digest": publish_result_packet(
                    content, result_path=Path(self.packet["result_path"]), task_packet=self.packet,
                    worker_identity=self.worker_identity, model_identity=self.model_identity,
                    corrections=self.result_corrections,
                )}
            except RecoverableResultError as slip:
                if len(self.result_corrections) >= MAX_RESULT_CORRECTIONS:
                    raise
                problem = str(slip)[:300]
                self.result_corrections.append(problem)
                self.store.heartbeat(self.runner_id, evidence={
                    "event": "result_correction", "corrections": len(self.result_corrections),
                    "limit": MAX_RESULT_CORRECTIONS, "result_corrections": self.result_corrections,
                })
                raise ACPCallbackRejected(
                    f"{problem}. Corrections left in this attempt: "
                    f"{MAX_RESULT_CORRECTIONS - len(self.result_corrections)}."
                ) from slip
        self.files.write_text(path, content)
        return {"written": True}

    def record_terminal_environment(self, terminal_id: str, *, applied: Iterable[str], dropped: Iterable[str]) -> None:
        """R17: the environment names of one approved terminal request, on its audit row (names only)."""
        self.store.record_terminal_environment(terminal_id, applied=applied, dropped=dropped)

    def terminal_command(self, *, executable: str, arguments: Iterable[str], cwd: str) -> tuple[str, BubblewrapCommand]:
        spec = self.policy.validate(executable, arguments, cwd)
        key = self._callback_key("terminal", executable=spec.executable, arguments=spec.arguments, cwd=cwd)
        tool_call_id, decision = self._approval(key, terminal=True)
        asset: Path | None = None
        if spec.kind == "skill-command":
            # FC-23.1: the controller's own copy, read from the store and checked against the digest frozen for this attempt, BEFORE the one-time approval is consumed, so a refusal leaves nothing half-done.
            self._check_skill_script(spec)
            assert self.skill_assets is not None
            asset = self.skill_assets.materialize(spec)
        try:
            terminal_id = self._terminal_ids.get(key)
            if terminal_id is None or not self.store.consume_terminal_approval(
                terminal_operation_id=terminal_id, approval_id=decision.approval_id, runner_id=self.runner_id,
                attempt_id=self.packet["attempt_id"], dispatch_id=self.packet["dispatch_id"],
                session_id=self.session_id, tool_call_id=tool_call_id,
            ):
                raise ACPProtocolError("ACP terminal approval is missing, stale, or already consumed")
            pending_spec = self._terminal_specs.get(key)
            if pending_spec is None or pending_spec != spec:
                raise ACPProtocolError("ACP terminal command was not retained after validation")
            del self._approvals[key]
            del self._terminal_ids[key]
            del self._terminal_specs[key]
            if self.command_builder is not None:
                return terminal_id, self.command_builder(spec, self.files.root)
            # A check the agent starts runs code it may have written, so it sees only what the agent may read: the read-scope view, never the whole working copy.  Only the fixed
            # read-only Git inspections run from the working copy (they need its Git metadata, as in the pod-only runtime).
            if spec.kind == "git-inspect":
                source = self.files.root
            elif self.files.view is not None:
                source = self.files.view.root
            else:
                raise PolicyBlocked(
                    "This command was not run: the agent has no read-scope view (the read-only copy of the files it may read), and without one the command would see the whole "
                    "working copy, including files outside the step's read scope. The controller still runs the step's required checks itself when the step finishes.")
            if asset is not None:
                return terminal_id, BubblewrapCommand.for_command(spec=spec, worktree=source, skill_asset=asset, grants=self.grants)
            return terminal_id, BubblewrapCommand.for_command(spec=spec, worktree=source, grants=self.grants)
        except BaseException:
            if asset is not None:
                discard_temporary_files((str(asset),))
            raise

    _REFUSAL_METHODS = {"terminal": "terminal/create", "write": "fs/write_text_file", "read": "fs/read_text_file"}
    _REFUSAL_FIELDS = ("path", "content_digest", "executable", "arguments", "cwd")

    @staticmethod
    def _refusal_shown(fields: Mapping[str, Any]) -> dict[str, Any]:
        """One side of a refused comparison, bounded and content-free: arguments and content only as a count and a digest."""
        shown: dict[str, Any] = {}
        for name in ("path", "executable", "cwd"):
            if name in fields:
                shown[name] = str(fields[name])[:200]
        if "content_digest" in fields:
            shown["content_sha256"] = fields["content_digest"]
        if "arguments" in fields:
            shown["argument_count"] = len(fields["arguments"])
            shown["arguments_sha256"] = sha256(canonical_json(fields["arguments"]))
        return shown

    def _refusal_evidence(self, key: str) -> dict[str, Any]:
        """R18: what a refused callback was compared with, for the failed run's record (never file contents or argument text)."""
        wanted = json.loads(key)
        kind = str(wanted.get("kind"))
        compared = [name for name in self._REFUSAL_FIELDS if name in wanted]
        pending = [value for value in (json.loads(item) for item in self._approvals) if value.get("kind") == kind]
        evidence: dict[str, Any] = {
            "method": self._REFUSAL_METHODS.get(kind, kind), "compared": compared, "callback": self._refusal_shown(wanted),
            "permission_requests": self._permission_requests, "pending_same_kind": len(pending),
        }
        if not pending:
            evidence["differs"] = "no permission request preceded it"
            return evidence
        nearest = min(pending, key=lambda value: sum(value.get(name) != wanted.get(name) for name in compared))
        evidence["differs"] = [name for name in compared if nearest.get(name) != wanted.get(name)]
        evidence["nearest_pending"] = self._refusal_shown(nearest)
        return evidence

    def _approval(self, key: str, *, terminal: bool) -> tuple[str, ApprovalDecision]:
        approval = self._approvals.get(key)
        if approval is None:
            evidence = self._refusal_evidence(key)
            differs = evidence["differs"]
            said = differs if isinstance(differs, str) else "differs from the pending approval in: " + ", ".join(differs)
            raise ACPCallbackRefused(f"ACP callback has no exact pending allow-once approval ({evidence['method']}: {said})", evidence)
        tool_call_id, decision = approval
        if decision.decision != "ALLOW_ONCE":
            raise ACPProtocolError("ACP callback has no matching allow-once approval")
        if terminal != (key in self._terminal_ids):
            raise ACPProtocolError("ACP callback tool class does not match its approval")
        return tool_call_id, decision


class BubblewrapTerminalExecutor:
    """Execute an already-approved direct argv only inside the networkless sandbox."""

    def __init__(
        self, *, store: RuntimeRunStore, artifact_dir: Path, bwrap: str = "/usr/bin/bwrap",
        worktree: Path | None = None, write_scope: Iterable[str] = (),
    ):
        self.store = store
        self.artifact_dir = artifact_dir.resolve()
        self.bwrap = bwrap
        self.worktree = worktree.resolve() if worktree is not None else None
        self.write_scope = tuple(write_scope)
        self._processes: dict[str, subprocess.Popen[bytes]] = {}
        self._process_lock = threading.Lock()
        self._results: dict[str, dict[str, Any]] = {}
        self._events: dict[str, threading.Event] = {}
        self._cancel_pending: set[str] = set()

    def _require_permitted(self, command: Any) -> None:
        """A command runs only through the configured bubblewrap executable (the pod-only executor replaces exactly this check)."""
        if not Path(self.bwrap).is_file() or command.arguments[0] != self.bwrap:
            raise PolicyBlocked("terminal requires the configured absolute bubblewrap executable")

    @staticmethod
    def _process_environment(command: Any) -> dict[str, str]:
        return {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}

    def start(
        self, *, terminal_id: str, command: BubblewrapCommand, timeout_seconds: int,
        output_limit: int = MAX_OUTPUT_BYTES,
    ) -> None:
        """Start one already-approved mediated terminal without blocking ACP."""
        with self._process_lock:
            if terminal_id in self._events:
                raise ACPProtocolError("ACP terminal operation already has a process owner")
            complete = threading.Event()
            self._events[terminal_id] = complete

        def run() -> None:
            try:
                self._results[terminal_id] = self.execute(
                    terminal_id=terminal_id, command=command, timeout_seconds=timeout_seconds,
                    output_limit=output_limit,
                )
            except Exception as exc:
                self._results[terminal_id] = {
                    "exit_code": None, "output": "", "output_digest": None,
                    "output_truncated": False, "termination_reason": "terminal mediator failure",
                    "error": str(exc)[:512],
                }
            finally:
                complete.set()

        threading.Thread(target=run, name=f"acp-terminal-{terminal_id}", daemon=True).start()

    def result(self, terminal_id: str, *, wait: bool = False, timeout_seconds: float = 60) -> dict[str, Any] | None:
        with self._process_lock:
            complete = self._events.get(terminal_id)
        if complete is None:
            raise ACPProtocolError("ACP terminal identifier is unknown")
        if wait:
            complete.wait(timeout_seconds)
        return self._results.get(terminal_id)

    def kill(self, terminal_id: str, *, reason: str = "ACP terminal kill") -> bool:
        with self._process_lock:
            process = self._processes.get(terminal_id)
            complete = self._events.get(terminal_id)
            if complete is None:
                raise ACPProtocolError("ACP terminal identifier is unknown")
            self._cancel_pending.add(terminal_id)
        if process is not None and process.poll() is None:
            self._terminate(process)
            return True
        return not complete.is_set()

    def cancel_all(self) -> int:
        """Terminate only terminal processes this mediator started.

        The caller records CANCEL_REQUESTED before calling this method.  A
        process that cannot be proved to be this mediator's process is never
        signalled by PID alone.
        """
        with self._process_lock:
            active = list(self._processes.items())
            self._cancel_pending.update(self._events)
        stopped = 0
        for terminal_id, process in active:
            if process.poll() is None:
                self._terminate(process)
                stopped += 1
        return stopped

    def wait_all(self, *, timeout_seconds: float) -> bool:
        """Wait a bounded time for every terminal owned by this mediator."""
        deadline = time.monotonic() + timeout_seconds
        with self._process_lock:
            events = tuple(self._events.values())
        for event in events:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not event.wait(remaining):
                return False
        return True

    def execute(
        self, *, terminal_id: str, command: BubblewrapCommand, timeout_seconds: int,
        output_limit: int = MAX_OUTPUT_BYTES,
    ) -> dict[str, Any]:
        try:
            return self._execute(terminal_id=terminal_id, command=command, timeout_seconds=timeout_seconds, output_limit=output_limit)
        finally:
            discard_temporary_files(getattr(command, "cleanup", ()))      # (FC-23.1: the controller's copy of an approved skill script goes after the run, whatever happened)

    def _execute(
        self, *, terminal_id: str, command: BubblewrapCommand, timeout_seconds: int,
        output_limit: int = MAX_OUTPUT_BYTES,
    ) -> dict[str, Any]:
        if timeout_seconds < 1:
            raise PolicyBlocked("terminal timeout must be positive")
        output_limit = normalize_acp_output_limit(output_limit, context="ACP terminal executor")
        self._require_permitted(command)
        self.artifact_dir.mkdir(parents=True, exist_ok=True)
        shared = tuple(getattr(command, "grants", ()) or ())
        opened: Any = None
        arguments = command.arguments
        extra: dict[str, Any] = {}
        if shared:
            # FC-32.2: the shared directories are opened now, by the no-follow walk, and must be the device and inode the controller saw; the sandbox gets the open descriptors, never a path.  Any failure here
            # raises, so the command does not run (and nothing is shared).
            if not grants_module.argv_is_safe(command.arguments, shared):
                raise PolicyBlocked("terminal command for a shared directory is not in the one allowed sandbox form")
            opened = grants_module.OpenedGrants.open(shared)
            try:
                arguments = opened.substitute(command.arguments)
            except BaseException:
                opened.close()
                raise
            extra["pass_fds"] = opened.descriptors
        try:
            process = subprocess.Popen(
                arguments, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=False, close_fds=True, start_new_session=True,
                env={**dict(getattr(command, "environment", ()) or ()), **self._process_environment(command)},     # (R17: the controller's fixed names always win)
                cwd=getattr(command, "cwd", None), **extra,
            )
        except BaseException:
            if opened is not None:
                opened.close()
            raise
        with self._process_lock:
            self._processes[terminal_id] = process
            cancelled_before_start = terminal_id in self._cancel_pending
        assert process.stdout is not None
        chunks: list[bytes] = []
        digest = hashlib.sha256()
        total = 0
        timed_out = False
        exceeded = False
        cancelled = False
        deadline = time.monotonic() + timeout_seconds
        fd = process.stdout.fileno()
        try:
            if cancelled_before_start:
                self._terminate(process)
            while process.poll() is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                readable, _, _ = select.select([fd], [], [], min(remaining, 0.2))
                if readable:
                    block = os.read(fd, 65536)
                    if block:
                        digest.update(block)
                        total += len(block)
                        if total > output_limit:
                            retained = output_limit - (total - len(block))
                            if retained > 0:
                                chunks.append(block[:retained])
                            exceeded = True
                            break
                        chunks.append(block)
            if timed_out or exceeded:
                self._terminate(process)
            while True:
                block = os.read(fd, 65536)
                if not block:
                    break
                digest.update(block)
                total += len(block)
                if total <= output_limit:
                    chunks.append(block)
            exit_code = process.wait(timeout=5)
        except Exception:
            self._terminate(process)
            raise
        finally:
            process.stdout.close()
            if opened is not None:
                opened.close()      # (FC-32.2: the command has ended, so its shared-directory descriptors go too)
            with self._process_lock:
                self._processes.pop(terminal_id, None)
                cancelled = terminal_id in self._cancel_pending
                self._cancel_pending.discard(terminal_id)
        output = b"".join(chunks)
        output_path = self.artifact_dir / f"{terminal_id}.log"
        output_path.write_bytes(output)
        # The artifact is intentionally bounded, but the digest covers every
        # byte observed from the sandboxed command.  Thus a preview/artifact
        # cannot masquerade as the full command output.
        output_digest = digest.hexdigest()
        termination_reason = (
            "runner cancellation" if cancelled else "timeout" if timed_out else "output-limit" if exceeded else None
        )
        self.store.terminal_finished(
            terminal_id, exit_code=exit_code if not timed_out and not exceeded and not cancelled else None,
            output_digest=output_digest, output_artifact_path=str(output_path),
            output_truncated=exceeded, termination_reason=termination_reason,
        )
        preview = output[:MAX_OUTPUT_PREVIEW_BYTES].decode("utf-8", errors="replace")
        return {
            "exit_code": exit_code if not timed_out and not exceeded and not cancelled else None,
            "output": preview, "output_digest": output_digest, "output_truncated": exceeded,
            "termination_reason": termination_reason,
        }

    @staticmethod
    def _terminate(process: subprocess.Popen[bytes]) -> None:
        if process.poll() is not None:
            return
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)


def _file_error(exc: OSError, verb: str) -> None:
    """Answer a file callback that failed (F-081).  A link or a non-directory on the way stays a scope violation, exactly as strict as before;
    any other file error (a missing file, no space) is told to the agent in plain words, without a host path, and the runner carries on."""
    if exc.errno in {errno.ELOOP, errno.ENOTDIR, errno.EXDEV}:
        raise WriteScopeViolation("ACP path crosses a link or something that is not a folder") from None
    raise ACPCallbackRejected(f"The file could not be {verb}: {exc.strerror or 'file error'}.") from None


class ACPCallbackDispatcher:
    """Strict, bounded implementation of the few ACP callbacks the worker needs.

    It deliberately has no controller lifecycle methods.  Each mutation first
    consumes a durable one-time decision through ``ACPSessionMediator``; all
    other callbacks are denied with a JSON-RPC cancellation response by the
    pump below.
    """

    def __init__(self, *, mediator: ACPSessionMediator, executor: BubblewrapTerminalExecutor, runner_id: str, activity: Any | None = None):
        self.mediator = mediator
        self.executor = executor
        self.runner_id = runner_id
        # Stage 18a: an optional activity feed (``activity.ActivitySink``).  Recording it can never change what the agent is told or stop the run.
        self.activity = activity
        self._terminals: dict[str, dict[str, Any]] = {}
        self._released: set[str] = set()
        self._result_published = False

    @property
    def result_corrections(self) -> list[str]:
        """Correctable ResultPacket slips returned to the agent in this attempt (F-048)."""
        return list(getattr(self.mediator, "result_corrections", ()))

    @property
    def result_published(self) -> bool:
        """Whether this one bounded turn published a validated ResultPacket."""
        return self._result_published

    @staticmethod
    def _string(params: Mapping[str, Any], key: str) -> str:
        value = params.get(key)
        if not isinstance(value, str) or not value:
            raise ACPProtocolError(f"ACP callback is missing {key}")
        return value

    def dispatch(self, message: Mapping[str, Any]) -> dict[str, Any]:
        method = message.get("method")
        params = message.get("params")
        if not isinstance(method, str) or not isinstance(params, Mapping):
            raise ACPProtocolError("ACP callback is malformed")
        if method == "session/update":
            update = params.get("update")
            if update is not None and not isinstance(update, Mapping):
                raise ACPProtocolError("ACP progress update is malformed")
            evidence: dict[str, Any] = {"event": "session/update", "has_update": update is not None}
            if self.result_corrections:
                evidence["result_corrections"] = self.result_corrections
            RuntimeRunStore(self.mediator.store.database).heartbeat(self.runner_id, evidence=evidence)
            self._note_update(update)
            return {}
        if method != "session/update" and getattr(self.mediator, "live_questions", True) and getattr(getattr(self.mediator, "store", None), "database", None) is not None:
            waiting = self.mediator.store.database.query(
                "SELECT 1 FROM runtime_questions WHERE runner_id=? AND session_id=? AND state IN ('PENDING','ANSWERED') LIMIT 1",
                (self.runner_id, self.mediator.session_id),
            )
            endpoint = params.get("path")
            if waiting and not ((method == "fs/read_text_file" and endpoint == REPLY_PATH)
                                or (method == "fs/write_text_file" and endpoint == QUESTION_PATH)):
                raise ACPCallbackRejected("Read /workspace/.forgecommand-reply.json and wait for the human reply before continuing this task.")
        if method == "session/request_permission":
            return self.mediator.request_permission(params).acp_response()
        if method == "fs/read_text_file":
            callback_id = message.get("id")
            if isinstance(callback_id, bool) or not isinstance(callback_id, (str, int)):
                raise ACPProtocolError("ACP filesystem callback is missing its JSON-RPC id")
            try:
                return {"content": self.mediator.read_text(
                    path=self._string(params, "path"), callback_id=callback_id,
                )}
            except OSError as exc:   # F-081: the agent is told, the runner carries on (no host path in the words)
                _file_error(exc, "read")
        if method == "fs/write_text_file":
            content = params.get("content")
            if not isinstance(content, str):
                raise ACPProtocolError("ACP file write content must be text")
            callback_id = message.get("id")
            if isinstance(callback_id, bool) or not isinstance(callback_id, (str, int)):
                raise ACPProtocolError("ACP filesystem callback is missing its JSON-RPC id")
            if params.get("sessionId") != self.mediator.session_id:
                raise ACPProtocolError("ACP callback session does not match the negotiated session")
            try:
                result = self.mediator.write_text(
                    path=self._string(params, "path"), content=content, callback_id=callback_id,
                )
            except OSError as exc:   # F-081: the agent is told, the runner carries on (no host path in the words)
                _file_error(exc, "written")
            # Only the exact controller ResultPacket endpoint returns this
            # digest after schema and immutable-identity validation.  Normal
            # scope-contained writes return {"written": true} instead.
            if "result_digest" in result:
                self._result_published = True
            elif not (getattr(self.mediator, "live_questions", True) and params.get("path") == QUESTION_PATH):
                self._note("file_changed", self._activity_text(str(params.get("path"))))
            return result
        if method == "terminal/create":
            executable, arguments = normalize_omp_terminal_command(
                self._string(params, "command"), params.get("args"), arguments_present="args" in params,
            )
            # R17: a malformed env stops here, before any approval is used; allowed names go to the sandboxed command, the rest are dropped and recorded.
            environment, dropped = normalize_acp_terminal_environment(params.get("env"))
            output_limit = normalize_acp_output_limit(
                params.get("outputByteLimit"), context="ACP terminal callback",
            )
            terminal_id, command = self.mediator.terminal_command(
                executable=executable, arguments=arguments,
                cwd=normalize_acp_terminal_cwd(params),
            )
            if terminal_id in self._released:
                discard_temporary_files(getattr(command, "cleanup", ()))
                raise ACPProtocolError("ACP terminal has already been released")
            if terminal_id in self._terminals:
                discard_temporary_files(getattr(command, "cleanup", ()))
                return {"terminalId": terminal_id}
            try:
                if environment or dropped:
                    command, applied, dropped = self._with_environment(command, environment, dropped)
                    self.mediator.record_terminal_environment(terminal_id, applied=applied, dropped=dropped)
                self.executor.start(
                    terminal_id=terminal_id, command=command, timeout_seconds=60,
                    output_limit=output_limit,
                )
            except BaseException:
                discard_temporary_files(getattr(command, "cleanup", ()))
                raise
            self._terminals[terminal_id] = {"started": True, "command": " ".join((executable, *arguments)), "check": getattr(command, "kind", "") == "required-check"}
            self._note("command_started", terminal_id, self._activity_text(" ".join((Path(executable).name, *arguments))))
            return {"terminalId": terminal_id}
        terminal_id = self._string(params, "terminalId")
        if terminal_id in self._released or terminal_id not in self._terminals:
            raise ACPProtocolError("ACP terminal identifier is unknown or released")
        if method == "terminal/output":
            result = self.executor.result(terminal_id) or {
                "output": "", "output_truncated": False,
            }
            response = {"output": result["output"], "truncated": result["output_truncated"]}
            if "exit_code" in result:
                response["exitStatus"] = {
                    "exitCode": result["exit_code"],
                    "signal": self._terminal_signal(result),
                }
                self._note_finished(terminal_id, result)
            return response
        if method == "terminal/wait_for_exit":
            # The command itself is bounded.  A separate finite wait cannot
            # truthfully report an exit state, so a still-running command is a
            # protocol failure rather than a fabricated null exit.
            result = self.executor.result(terminal_id, wait=True, timeout_seconds=65)
            if result is None:
                raise ACPProtocolError("ACP terminal did not exit within the controller bound")
            self._note_finished(terminal_id, result)
            return {"exitCode": result["exit_code"], "signal": self._terminal_signal(result)}
        if method == "terminal/kill":
            return {"alreadyExited": not self.executor.kill(terminal_id)}
        if method == "terminal/release":
            self.executor.kill(terminal_id, reason="ACP terminal release")
            self._released.add(terminal_id)
            return {}
        raise ACPProtocolError("unsupported ACP terminal callback")

    @staticmethod
    def _with_environment(command: Any, environment: tuple[tuple[str, str], ...], dropped: tuple[str, ...]) -> tuple[Any, tuple[str, ...], tuple[str, ...]]:
        """The command with the allowed names attached, the names applied, and the names dropped.  A command kind that carries no environment
        (the pod-only runtime's direct command) gets none of them, and they are all recorded as dropped."""
        if environment and isinstance(command, BubblewrapCommand):
            return dataclasses.replace(command, environment=environment), tuple(name for name, _value in environment), dropped
        return command, (), dropped + tuple(name for name, _value in environment)

    def _activity_text(self, value: str) -> str:
        """What the feed shows of a path or a command: relative to the working copy, never the host's own folder names."""
        root = str(getattr(self.mediator, "root", "") or "")
        return value.replace(root + "/", "").replace(root, ".") if root else value

    def _note(self, method: str, *arguments: Any) -> None:
        """Hand one fact to the activity feed, if there is one.  Never raises: the feed is a courtesy to the person watching, not part of the run."""
        if self.activity is None:
            return
        try:
            getattr(self.activity, method)(*arguments)
        except Exception:  # noqa: BLE001
            try:
                self.activity.failures += 1
            except Exception:  # noqa: BLE001
                pass

    def _note_update(self, update: Mapping[str, Any] | None) -> None:
        """Agent text arrives as small chunks in ``session/update``; only the text of an agent message is passed on (the feed joins the pieces)."""
        if self.activity is None or not isinstance(update, Mapping) or update.get("sessionUpdate") != "agent_message_chunk":
            return
        content = update.get("content")
        if isinstance(content, Mapping) and content.get("type") == "text" and isinstance(content.get("text"), str):
            self._note("message", content["text"])

    def _note_finished(self, terminal_id: str, result: Mapping[str, Any]) -> None:
        """A command's end is reported once: its exit code and a digest and size of its output, never the output.  A required check also yields its result."""
        entry = self._terminals.get(terminal_id)
        if self.activity is None or entry is None or entry.get("finished"):
            return
        entry["finished"] = True
        output = str(result.get("output") or "").encode("utf-8")
        digest = hashlib.sha256(output).hexdigest()
        self._note("command_finished", terminal_id, result.get("exit_code"), digest, len(output), bool(result.get("output_truncated")))
        if entry.get("check"):
            self._note("check_result", entry.get("command", ""), result.get("exit_code"), digest)

    @staticmethod
    def _terminal_signal(result: Mapping[str, Any]) -> str | None:
        reason = result.get("termination_reason")
        if reason in {"timeout", "output-limit", "runner cancellation", "ACP terminal kill", "ACP terminal release"}:
            return "SIGTERM"
        return None


class ACPCallbackPump:
    """Read one ACP stream after prompt delivery and answer only safe callbacks."""

    def __init__(self, *, read: Any, driver: ACPStreamDriver, session_id: str, dispatcher: ACPCallbackDispatcher):
        self.read = read
        self.driver = driver
        self.validator = ACPMessageValidator(session_id=session_id)
        self.dispatcher = dispatcher
        self._stop = threading.Event()
        self.thread: threading.Thread | None = None

    def start(self) -> None:
        self.thread = threading.Thread(target=self._run, name="acp-callback-pump", daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self.thread is not None:
            self.thread.join(timeout=1)

    def _run(self) -> None:
        violations = 0
        while not self._stop.is_set():
            try:
                raw = self.read(MAX_MESSAGE_BYTES + 1)
            except TypeError:
                # Deterministic fakes historically expose a zero-argument
                # reader.  They remain bounded by the validation below.
                raw = self.read()
            if not isinstance(raw, bytes) or not raw:
                return
            try:
                message = self.validator.parse(raw)
                method = message.get("method")
                if method is None:
                    continue
                result = self.dispatcher.dispatch(message)
                if isinstance(message.get("id"), (str, int)):
                    self.driver.respond(message["id"], result)
                    self.validator.complete(message["id"])
            except ACPCallbackRejected as rejected:
                if isinstance(message.get("id"), (str, int)):
                    self.driver.respond_error(message["id"], rejected.code, rejected.message)
                    self.validator.complete(message["id"])
            except (ACPProtocolError, PolicyBlocked, ValidationFailure, WriteScopeViolation):
                violations += 1
                request_id: Any = None
                try:
                    decoded = json.loads(raw)
                    request_id = decoded.get("id") if isinstance(decoded, dict) else None
                except (UnicodeDecodeError, json.JSONDecodeError):
                    pass
                self.driver.respond_error(request_id)
                if violations >= 3 or len(raw) > MAX_MESSAGE_BYTES:
                    return
