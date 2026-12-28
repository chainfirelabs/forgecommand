"""Guided model change (D-018, Stage 13): ``forgecommand model observe | change | apply | rollback | restore-guide | history``.

The operator changes a model server; ForgeCommand follows.  This module never edits, restarts or configures a model server.  It
OBSERVES the identity a server really shows (the catalog it serves, the image or file it runs from, the configuration files it reads),
shows the difference in words, and, after one plain yes, records the change: a backed-up atomic update of the endpoint entry in
``config/controller.json``, the next Fleet version, a requalification and a second yes to activate it.

Authority and safety rules this module keeps:

* Identity is observed, never typed.  The digests come from the sources an endpoint declares (``identity_sources``) and are fixed here:
  ``catalog_digest`` is the endpoint probe's own derivation, ``harness_digest`` is the running container's image id (or the sha256 of a
  harness file), ``config_digest`` is the sha256 of the canonical list of ``{path, sha256}`` of the declared configuration files.  File
  contents are never stored, logged or shown; only digests are.
* Observation is read-only and bounded: loopback catalog fetch with the existing deadline and byte limits, at most one subprocess per
  source (argv only, never a shell), bounded file reads.  A source that cannot be read fails closed and is named with its reason.
* Qualification binds the exact identity.  Applying a change does NOT activate anything: the old Fleet version stays active, its
  qualification no longer matches the changed endpoint, and dispatch is refused until a new qualification is activated.
* ``controller.json`` is never partly written: a verified backup is kept first, then a temporary file is fsynced and renamed.  The plan
  directory (plan, journal, backup) is private and never deleted by the flow.
* Deployment profiles (``config/deployment-profiles/*.json``) that pin this endpoint's model identity follow the change (F-036): the same plan
  records each pinned profile's digest before and after, backs it up, replaces it atomically after ``controller.json`` and restores it on
  rollback.  A profile that does not name the endpoint is never touched.
* Activation uses the existing plan, confirm and activate path with its re-verification, only after a typed y/N, and never from
  a non-interactive run.  Rollback restores the previous configuration and Fleet version only when the running server again shows the
  previous identity and the previous qualification is still valid for this controller build.
* No database schema change: durable truth is the audit trail (``MODEL_CHANGE_APPLIED``, ``MODEL_ROLLBACK_APPLIED``) and the existing
  Fleet and qualification ledgers.
"""
from __future__ import annotations

import copy
import hashlib
import itertools
import json
import os
import re
import shlex
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from . import __version__
from . import operator_commands as oc
from . import qualification_run as qrun
from .build_identity import controller_build
from .config import IDENTITY_ENGINES, InferenceEndpoint, MachineServiceSource, Settings, require_allowed_inference_url, validate_identity_sources
from .inference_policy import InferenceNetworkPolicy, is_loopback_host
from .database import CURRENT_SCHEMA_VERSION, make_private_folders, read_only_connection
from .endpoints import (
    MAX_PROBE_BYTES, PROBE_TIMEOUT_SECONDS, _catalog_url, _failure_class, _fetch_catalog_with_deadline, _model_ids, canonical_json_bytes,
)
from .environment_contracts import FleetManifest, payload_sha256
from .errors import ConductorError, ConfigurationError
from .fleet_ids import FLEET_ID_PATTERN, fleet_directory, suggest_fleet_id, taken_message
from .fleet_lifecycle import FleetLifecycle
from .qualification_gate import DEFAULT_MIN_KIND, KIND_ORDER, ActiveFleet, dispatch_capability_id, exact_qualification, load_active_fleet, runtime_adapter_of

PLAN_SCHEMA = "forgecommand-model-change-plan/1"
CHANGE_DIRECTORY = "model-change"
EVENT_APPLIED = "MODEL_CHANGE_APPLIED"
EVENT_ROLLBACK = "MODEL_ROLLBACK_APPLIED"
POLICY_VERSION = "model-change-1"
SOURCE_TIMEOUT_SECONDS = 15.0
MAX_SOURCE_OUTPUT = 65_536
MAX_CONFIG_FILE_BYTES = 1_048_576
MAX_HARNESS_FILE_BYTES = 8 * 1024 ** 3
HASH_DEADLINE_SECONDS = 120.0
STEPS = ("planned", "backup_written", "config_replaced", "profiles_replaced", "fleet_imported", "applied", "qualified", "activated")
IDENTITY_FIELDS = ("served_model_id", "catalog_digest", "harness_digest", "config_digest", "build")
_FIELD_WORDS = {
    "served_model_id": "the model the server serves", "catalog_digest": "the model catalog the server lists",
    "harness_digest": "the model server's program (container image or file)", "config_digest": "the model server's configuration files",
    "build": "the model server's build",
}
_PROBE_WORDS = {
    "HTTP_STATUS": "the server answered the catalog request with an error status", "MALFORMED_CATALOG": "the server's model catalog was not a valid list of models",
    "NETWORK_ERROR": "the server could not be reached", "REDIRECT_BLOCKED": "the server tried to redirect the catalog request, which is never followed",
    "RESPONSE_TOO_LARGE": "the server's model catalog was larger than the safety limit", "TIMEOUT": "the server did not answer the catalog request in time",
}
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class ModelChangeRefusal(ConductorError):
    """A plain, already-worded refusal with a stable code; the named state was not changed."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def refuse(code: str, what: str, why: str, nxt: str) -> ModelChangeRefusal:
    return ModelChangeRefusal(code, f"{what} {why} Next: {nxt}")


# ----------------------------------------------------------------------------------------------- seams
class SourceFailure(ConductorError):
    """One identity source could not be read; the message is the plain reason."""


def _run_argv(argv: list[str], timeout: float) -> tuple[int, str]:
    """One bounded subprocess, argv only (never a shell), no stdin; returns (exit status, bounded stdout)."""
    try:
        completed = subprocess.run(argv, capture_output=True, timeout=timeout, check=False, stdin=subprocess.DEVNULL, shell=False)
    except subprocess.TimeoutExpired as exc:
        raise SourceFailure(f"`{argv[0]}` did not answer within {int(timeout)} seconds") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise SourceFailure(f"`{argv[0]}` could not be run ({type(exc).__name__}: {getattr(exc, 'strerror', None) or exc})") from exc
    return completed.returncode, completed.stdout[:MAX_SOURCE_OUTPUT].decode("utf-8", "replace")


def _hash_file(path: str, limit: int) -> str:
    """sha256 of a regular file (a symlink is followed), read in chunks within a byte and time limit; contents are never kept."""
    deadline = time.monotonic() + HASH_DEADLINE_SECONDS
    try:
        status = os.stat(path)
        if not stat.S_ISREG(status.st_mode):
            raise SourceFailure(f"{path} is not a regular file")
        if status.st_size > limit:
            raise SourceFailure(f"{path} is larger than the {limit // 1024} KiB safety limit")
        digest, total = hashlib.sha256(), 0
        with open(path, "rb") as handle:
            while chunk := handle.read(1024 * 1024):
                total += len(chunk)
                if total > limit:
                    raise SourceFailure(f"{path} grew past the {limit // 1024} KiB safety limit while it was read")
                if time.monotonic() > deadline:
                    raise SourceFailure(f"{path} could not be read within {int(HASH_DEADLINE_SECONDS)} seconds")
                digest.update(chunk)
        return digest.hexdigest()
    except OSError as exc:
        raise SourceFailure(f"{path} could not be read ({exc.strerror or type(exc).__name__})") from exc


def _default_controller(settings: Settings) -> Any:
    from .controller import Controller
    return Controller(settings)


@dataclass
class Seams:
    """Everything a deterministic test replaces; the defaults are the production behavior."""

    fetch: Callable[[str, float, int], bytes] = _fetch_catalog_with_deadline
    run: Callable[[list[str], float], tuple[int, str]] = _run_argv
    hash_file: Callable[[str, int], str] = _hash_file
    controller_factory: Callable[[Settings], Any] = _default_controller
    qualification: qrun.Seams = field(default_factory=qrun.Seams)
    clock: Callable[[], datetime] = lambda: datetime.now(UTC)
    ask: Callable[[str], str] = qrun._default_ask
    say: Callable[[str], None] = lambda line: print(line, file=sys.stderr)
    after_step: Callable[[str], None] = lambda step: None   # tests raise here to interrupt the flow after a step was journaled


def default_seams() -> Seams:
    """The production seams (the CLI calls this; tests replace it)."""
    return Seams()


# ------------------------------------------------------------------------------------------- small helpers
def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds")


def _short(value: Any) -> str:
    return str(value)[:12] + "..." if isinstance(value, str) and _HEX64.fullmatch(value) else str(value)


def _bounded(value: Any, limit: int = 400) -> str:
    return " ".join(str(value).split())[:limit]


def model_change_root(settings: Settings) -> Path:
    return Path(settings.runtime_dir) / CHANGE_DIRECTORY


def controller_config_path(settings: Settings) -> Path:
    return Path(settings.root) / "config" / "controller.json"


def _mkdir_private(path: Path) -> Path:
    make_private_folders(path)      # (missing folders above it are 0700 too, so a new state folder is never group-writable)
    os.chmod(path, 0o700)
    return path


def _write_new(path: Path, data: bytes) -> None:
    """Create a private file that must not exist yet (never overwrites), contents fsynced."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _atomic_replace(path: Path, data: bytes, like: os.stat_result) -> None:
    """Temp file in the same directory (mode and owner of the file it replaces), fsync, rename, fsync the directory."""
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        os.fchmod(descriptor, stat.S_IMODE(like.st_mode))
        if (like.st_uid, like.st_gid) != (os.getuid(), os.getgid()):
            os.fchown(descriptor, like.st_uid, like.st_gid)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    _fsync_directory(path.parent)


def _require_regular_config(path: Path) -> None:
    """The configuration is replaced atomically, which would turn a symbolic link into a plain file and leave its target stale."""
    try:
        status = path.lstat()
    except OSError as exc:
        raise refuse("CONFIG_UNREADABLE", f"The controller configuration {path} could not be read.", f"{exc.strerror or type(exc).__name__}.", "check --root and config/controller.json.") from exc
    if not stat.S_ISREG(status.st_mode):
        raise refuse("CONFIG_NOT_REGULAR", f"{path} is not a regular file (it is a link or something else).",
                     "Replacing it atomically would break the link and leave the file it points to unchanged.",
                     "replace the link with the file it points to, then run this again.")


def _read_config(path: Path) -> tuple[bytes, dict[str, Any], os.stat_result]:
    _require_regular_config(path)
    try:
        status = path.stat()
        data = path.read_bytes()
        body = json.loads(data.decode("utf-8"))
    except (OSError, ValueError) as exc:
        if isinstance(exc, ValueError):
            raise refuse("CONFIG_UNREADABLE", f"The controller configuration {path} could not be read.", f"{type(exc).__name__}: it is not valid JSON, and a damaged file is never made worse.",
                         "run: forgecommand setup restore controller (it shows the saved copy it would put back and writes nothing until you confirm).") from exc
        raise refuse("CONFIG_UNREADABLE", f"The controller configuration {path} could not be read.", f"{type(exc).__name__}.", "check --root and config/controller.json.") from exc
    if not isinstance(body, dict):
        raise refuse("CONFIG_UNREADABLE", f"The controller configuration {path} is not a JSON object.", "It cannot be changed safely.",
                     "run: forgecommand setup restore controller (it shows the saved copy it would put back and writes nothing until you confirm).")
    return data, body, status


def _render_config(body: dict[str, Any]) -> bytes:
    return (json.dumps(body, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")


# The one writer of controller.json is this module's; sibling commands that change the same file (setup endpoint add) reuse it under public names.
read_config = _read_config
render_config = _render_config
replace_config = _atomic_replace
make_private_directory = _mkdir_private
write_new_file = _write_new


# ------------------------------------------------------------------------------------------- identity
def recorded_identity(endpoint: InferenceEndpoint) -> dict[str, Any]:
    return {"served_model_id": endpoint.served_model_id, "model_identity": endpoint.model_identity, "build": endpoint.build,
            "catalog_digest": endpoint.catalog_digest, "harness_digest": endpoint.harness_digest, "config_digest": endpoint.config_digest}


@dataclass
class Observation:
    identity: dict[str, Any] | None
    problems: list[dict[str, str]]
    sources: dict[str, Any]
    build_observed: bool = True
    config_files: list[dict[str, str]] | None = None     # [{path, sha256}] as hashed into config_digest; never file contents


def sources_from_flags(*, harness_container: str | None = None, engine: str | None = None, harness_file: str | None = None,
                       config_files: list[str] | None = None) -> dict[str, Any]:
    """The identity sources named on the command line (D-018); validated exactly like the configuration form."""
    result: dict[str, Any] = {}
    if harness_container and harness_file:
        raise refuse("SOURCE_FLAGS_CONFLICT", "Both --harness-container and --harness-file were given.", "An endpoint has one harness source.", "pass only one of them.")
    if harness_container:
        if engine not in IDENTITY_ENGINES:
            raise refuse("SOURCE_FLAGS_INVALID", "--harness-container needs --engine docker or --engine podman.", "The engine runs the one read-only `inspect` query.", "add --engine docker (or podman).")
        result["harness"] = {"kind": "container-image", "engine": engine, "container": harness_container}
    elif engine:
        raise refuse("SOURCE_FLAGS_INVALID", "--engine was given without --harness-container.", "It only says which engine to ask about that container.", "add --harness-container NAME, or drop --engine.")
    if harness_file:
        result["harness"] = {"kind": "file", "path": os.path.abspath(harness_file)}
    if config_files:
        result["configuration"] = {"kind": "files", "paths": [os.path.abspath(item) for item in config_files]}
    try:
        return validate_identity_sources(result) if result else {}
    except ConfigurationError as exc:
        raise refuse("SOURCE_FLAGS_INVALID", "The identity source flags are not valid.", f"{exc}.", "use absolute paths and plain container names.") from exc


def describe_source(source: dict[str, Any] | None) -> str:
    """One identity source in words (container name, file path, file list); only names, never contents."""
    if not source:
        return "none declared"
    if source.get("kind") == "container-image":
        return f"{source.get('engine')} container {source.get('container')}"
    if source.get("kind") == "file":
        return f"file {source.get('path')}"
    return "files " + ", ".join(str(item) for item in source.get("paths", []))


def source_change_lines(changes: list[dict[str, Any]]) -> list[str]:
    return [f"{item['part']} source: {describe_source(item['old'])} -> {describe_source(item['new'])}" for item in changes]


def source_changes(endpoint: InferenceEndpoint, flagged: dict[str, Any]) -> list[dict[str, Any]]:
    """The flagged parts whose value differs from what the endpoint declares: ``[{part, old, new}]`` (old is None for a part not declared)."""
    declared = endpoint.identity_sources or {}
    return [{"part": part, "old": declared.get(part), "new": flagged[part]} for part in ("harness", "configuration") if part in flagged and declared.get(part) != flagged[part]]


def effective_sources(endpoint: InferenceEndpoint, flagged: dict[str, Any], replace: bool = False) -> dict[str, Any]:
    """The endpoint's declared sources plus flagged ones for parts it does not declare; a flag overrides a declared source only with ``replace`` (--replace-sources)."""
    declared = endpoint.identity_sources or {}
    merged = dict(declared)
    if replace and not source_changes(endpoint, flagged):
        raise refuse("NOTHING_TO_REPLACE", f"--replace-sources was given but no source flag differs from what endpoint {endpoint.endpoint_id!r} declares." if flagged else "--replace-sources was given without a source flag.",
                     "It replaces a declared identity source with the one named by --harness-container, --harness-file or --config-file, so there is nothing to replace.",
                     "add the new source flag (for example --harness-container NEW-NAME --engine docker), or drop --replace-sources.")
    for part, source in flagged.items():
        if part in declared and declared[part] != source and not replace:
            raise refuse("SOURCE_ALREADY_DECLARED", f"Endpoint {endpoint.endpoint_id!r} already declares its {part} identity source and it differs from the flag.",
                         "Identity sources are part of the endpoint's recorded configuration, so a one-off flag must not silently replace them.",
                         f"run the command again without the --{'harness-container or --harness-file' if part == 'harness' else 'config-file'} flag to use the declared source. "
                         "To use the new source instead, add --replace-sources (the new source must show the same running server, or the change is planned and requalified).")
        merged[part] = source
    return merged


def _observe_harness(source: dict[str, Any], seams: Seams, build: str | None) -> tuple[str, str | None]:
    if source["kind"] == "file":
        return seams.hash_file(source["path"], MAX_HARNESS_FILE_BYTES), build
    argv = [source["engine"], "inspect", "--format", "{{.State.Running}} {{.Image}} {{.Config.Image}}", source["container"]]
    status, output = seams.run(argv, SOURCE_TIMEOUT_SECONDS)
    if status != 0:
        raise SourceFailure(f"`{source['engine']} inspect {source['container']}` failed (exit {status}); is the container name right and is the engine running")
    tokens = output.split()
    if len(tokens) != 3:
        raise SourceFailure(f"`{source['engine']} inspect {source['container']}` answered in an unexpected form")
    running, image_id, image_ref = tokens
    image_id = image_id[len("sha256:"):] if image_id.startswith("sha256:") else image_id
    if running != "true":
        raise SourceFailure(f"container {source['container']!r} is not running, so it shows no running image")
    if not _HEX64.fullmatch(image_id) or len(image_ref) > 512 or any(ord(char) < 33 or ord(char) == 127 for char in image_ref):
        raise SourceFailure(f"`{source['engine']} inspect {source['container']}` returned an image identity this release cannot read")
    return image_id, image_ref


NOT_IN_CATALOG = "is not in the server's catalog"      # the words of the catalog problem when the named model is not listed; setup_endpoint upgrade reads them


def observe(endpoint: InferenceEndpoint, sources: dict[str, Any], seams: Seams, *, model: str | None = None, build: str | None = None,
            policy: InferenceNetworkPolicy | None = None, declared_only: bool = False) -> Observation:
    """Read-only: what the running server actually shows, or the per-source reasons it cannot be observed (fail closed).

    ``declared_only`` (FC-43) reads only the identity sources the endpoint declares: a part with no declared source is simply not observed (no problem is recorded) and is absent from the identity, so
    a caller compares only the parts that are present.  A declared source that cannot be read is still a problem.  The default is unchanged for ``model change`` and ``model observe``."""
    problems: list[dict[str, str]] = []
    identity: dict[str, Any] = {}
    build_observed = True
    entries: list[dict[str, str]] | None = None
    try:
        require_allowed_inference_url(endpoint.url, policy, "inference endpoint URL")
        # Off loopback the fetch connects to an address that passed the declared policy; loopback keeps the unchanged call.
        checked = {} if policy is None or is_loopback_host(urlsplit(endpoint.url).hostname) else {"policy": policy}
        raw = seams.fetch(_catalog_url(endpoint.url), PROBE_TIMEOUT_SECONDS, MAX_PROBE_BYTES, **checked)
        if len(raw) > MAX_PROBE_BYTES:
            raise SourceFailure(_PROBE_WORDS["RESPONSE_TOO_LARGE"])
        ids = _model_ids(raw)
        identity["catalog_digest"] = _sha(canonical_json_bytes({"model_ids": ids}))
        if model is not None:
            if model not in ids:
                raise SourceFailure(f"--model {model!r} {NOT_IN_CATALOG} ({', '.join(ids)})")
            identity["served_model_id"] = model
        elif len(ids) == 1:
            identity["served_model_id"] = ids[0]
        else:
            raise SourceFailure(f"the server lists {len(ids)} models ({', '.join(ids[:10])}) and the endpoint serves one of them; pass --model ID")
    except SourceFailure as exc:
        problems.append({"source": "catalog", "reason": str(exc)})
    except ConfigurationError as exc:
        problems.append({"source": "catalog", "reason": f"{exc}"})
    except Exception as exc:  # noqa: BLE001 - every failure is the same plain statement: not observable
        problems.append({"source": "catalog", "reason": _PROBE_WORDS.get(_failure_class(exc), _PROBE_WORDS["NETWORK_ERROR"])})
    harness = sources.get("harness")
    if harness is None:
        if not declared_only:
            problems.append({"source": "harness", "reason": "this endpoint declares no harness identity source"})
    else:
        try:
            digest, observed_build = _observe_harness(harness, seams, build)
            identity["harness_digest"] = digest
            if observed_build is None:
                build_observed = False
            else:
                identity["build"] = observed_build
        except SourceFailure as exc:
            problems.append({"source": "harness", "reason": str(exc)})
    configuration = sources.get("configuration")
    if configuration is None:
        if not declared_only:
            problems.append({"source": "configuration", "reason": "this endpoint declares no configuration identity source"})
    else:
        try:
            entries = [{"path": path, "sha256": seams.hash_file(path, MAX_CONFIG_FILE_BYTES)} for path in sorted(configuration["paths"])]
            identity["config_digest"] = _sha(canonical_json_bytes(entries))
        except SourceFailure as exc:
            problems.append({"source": "configuration", "reason": str(exc)})
    if problems:
        return Observation(None, problems, sources, build_observed)
    if declared_only and harness is None:
        build_observed = False      # no harness source, so no build was observed: it is not compared
    identity["model_identity"] = f"{endpoint.provider}/{identity['served_model_id']}"
    return Observation(identity, [], sources, build_observed, entries)


def differences(recorded: dict[str, Any], observed: dict[str, Any], *, build_observed: bool = True) -> list[dict[str, Any]]:
    """Each changed identity part with the words an operator reads; the full digests stay in the JSON."""
    found: list[dict[str, Any]] = []
    for name in IDENTITY_FIELDS:
        if name == "build" and not build_observed:
            continue
        old, new = recorded.get(name), observed.get(name)
        if old == new:
            continue
        if name == "served_model_id":
            words = f"The model the server serves changed from {old!r} to {new!r}."
        elif name == "build":
            words = f"The server's build changed from {old!r} to {new!r}."
        else:
            words = f"{_FIELD_WORDS[name][:1].upper()}{_FIELD_WORDS[name][1:]} changed (recorded {_short(old)}, observed {_short(new)})."
        found.append({"field": name, "recorded": old, "observed": new, "summary": words})
    return found


def _state(endpoint: InferenceEndpoint, observation: Observation) -> tuple[str, list[dict[str, Any]]]:
    if observation.identity is None:
        return "UNOBSERVABLE", []
    changes = differences(recorded_identity(endpoint), observation.identity, build_observed=observation.build_observed)
    return ("CHANGED" if changes else "UNCHANGED"), changes


def observe_command(settings: Settings, endpoint_id: str, seams: Seams, *, model: str | None = None, build: str | None = None,
                    flagged: dict[str, Any] | None = None, replace_sources: bool = False) -> tuple[int, dict[str, Any]]:
    """``model observe``: read-only; exit 0 only when the observed identity equals the recorded one.  Source flags fill only the parts
    the endpoint does not declare (same rule as ``model change``); nothing is recorded."""
    endpoint = _endpoint(settings, endpoint_id)
    sources = effective_sources(endpoint, flagged or {}, replace_sources)
    observation = observe(endpoint, sources, seams, model=model, build=build, policy=settings.inference_network_policy)
    state, changes = _state(endpoint, observation)
    result: dict[str, Any] = {"endpoint_id": endpoint_id, "status": state, "recorded": recorded_identity(endpoint), "observed": observation.identity,
                              "differences": changes, "problems": observation.problems, "sources": observation.sources or None, "next": []}
    if replace_sources:
        result["source_changes"] = source_changes(endpoint, flagged or {})
        result["next"].append("Read-only: nothing was recorded. To record the new sources, run `model change` with the same flags.")
    if not endpoint.identity_sources and not flagged:
        result["next"].append(f"This endpoint declares no identity sources. Name them when you change the model: `forgecommand model change --endpoint {endpoint_id} --harness-container my-model-container --engine docker --config-file /path/to/model-config.yaml --actor {oc.suggested_actor()} --reason \"{oc.REASONS['model_change']}\"` (example values: the container that runs the server and the file that configures it).")
    if state == "CHANGED":
        result["next"].append(f"The server no longer matches what is recorded, so the old qualification no longer applies. Record the change: `{oc.model_change_command(settings, endpoint_id)}`.")
    elif state == "UNOBSERVABLE":
        result["next"].append("Fix the sources named under problems (each says what could not be read), then run `model observe` again.")
    return (0 if state == "UNCHANGED" else 1), result


def _endpoint(settings: Settings, endpoint_id: str) -> InferenceEndpoint:
    try:
        endpoint = settings.endpoint(endpoint_id)
    except ConfigurationError as exc:
        known = ", ".join(sorted(item.endpoint_id for item in settings.inference_endpoints))
        raise refuse("ENDPOINT_NOT_CONFIGURED", f"Endpoint {endpoint_id!r} is not configured.", f"Configured endpoints: {known}.", "pass --endpoint with one of those ids.") from exc
    if not endpoint.environment_eligible:
        raise refuse("ENDPOINT_IDENTITY_INCOMPLETE", f"Endpoint {endpoint_id!r} is a legacy entry without a full identity.", "A model change can only follow an endpoint that holds a qualifiable identity.",
                     f"upgrade it with: forgecommand setup endpoint upgrade --endpoint {endpoint_id} (it reads the server, shows the entry it would write, and writes nothing until you confirm).")
    return endpoint


# --------------------------------------------------------------------------------------------- database
def _active_leases(connection: Any) -> int:
    return int(connection.execute("SELECT COUNT(*) FROM leases WHERE state IN ('ACTIVE','SUSPENDED')").fetchone()[0])


def _open(settings: Settings) -> Any:
    if not Path(settings.database).is_file():
        raise refuse("DATABASE_MISSING", f"No controller database exists at {settings.database}.", "The active Fleet is read from it and this command never creates one.", "check --root.")
    return read_only_connection(settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False)


def _require_idle(connection: Any) -> None:
    count = _active_leases(connection)
    if count:
        raise refuse("WORK_IN_PROGRESS", f"{count} worker lease(s) are active.", "The controller only reloads endpoint configuration while no worker is running, and a running worker's identity evidence must not change under it.",
                     "pause new work (`forgecommand pause`), drain the workers (`forgecommand workers drain`), wait until `forgecommand workers list` shows none running, then run this again.")


def _active_fleet(connection: Any, endpoint_id: str) -> ActiveFleet:
    fleet, reason = load_active_fleet(connection)
    if fleet is None:
        raise refuse("NO_ACTIVE_FLEET", "No Fleet is active.", f"The change is recorded as the next version of the active Fleet ({reason}).",
                     "activate a Fleet first (`forgecommand qualification run ... --activate`), then change the model.")
    if endpoint_id not in fleet.endpoints:
        raise refuse("ENDPOINT_NOT_IN_FLEET", f"The active Fleet {fleet.activation['fleet_id']!r} does not contain endpoint {endpoint_id!r}.", "A model change follows an endpoint the active Fleet already uses.",
                     "draft and activate a Fleet that includes the endpoint, or name an endpoint of the active Fleet.")
    return fleet


# ------------------------------------------------------------------------------------------------ the plan
def _plan_digest(plan: dict[str, Any]) -> str:
    return _sha(_canonical({key: value for key, value in plan.items() if key != "plan_digest"}))


def new_config_bytes(before: bytes, plan: dict[str, Any]) -> bytes:
    """The exact new ``controller.json``: the old file with the endpoint entry, the pool schema and the primary alias replaced as planned.

    A pure function of the old bytes and the plan's content (not of the plan's key order), so a plan read back from disk reproduces the
    same bytes as the one built in memory: existing keys keep their place, new keys are appended in sorted order."""
    body = json.loads(before.decode("utf-8"))
    pool = body["inference_endpoints"]
    pool["schema_version"] = "1.3"
    entry = json.loads(json.dumps(plan["new_endpoint_entry"], sort_keys=True))
    merged: list[Any] = []
    for item in pool["endpoints"]:
        if item.get("endpoint_id") == plan["endpoint_id"]:
            item = dict(item)
            for key in sorted(entry):
                item[key] = entry[key]
            if "config_files" not in entry:
                item.pop("config_files", None)      # a list never outlives the digest it explained (a plan written before the field has none either way)
        merged.append(item)
    pool["endpoints"] = merged
    alias = plan.get("primary_alias") or {}
    for key in sorted(alias):
        body[key] = alias[key]
    return _render_config(body)


PROFILE_DIRECTORY = "deployment-profiles"


def deployment_profile_dir(settings: Settings) -> Path:
    return Path(settings.root) / "config" / PROFILE_DIRECTORY


def _object_spans(text: str) -> list[tuple[int, int]]:
    """Every ``{...}`` span of a JSON text (start, end-exclusive), string-aware."""
    spans: list[tuple[int, int]] = []
    stack: list[int] = []
    in_string = escaped = False
    for index, character in enumerate(text):
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character == "{":
            stack.append(index)
        elif character == "}" and stack:
            spans.append((stack.pop(), index + 1))
    return spans


def _patched_profile_text(text: str, plan: dict[str, Any], pinned_local: bool) -> str:
    """The profile text with only the pinned values replaced, every other byte (indentation, inline lists, key order) left as the operator wrote it."""
    endpoint_id, old, new = plan["endpoint_id"], plan["recorded"], plan["observed"]
    spans = _object_spans(text)
    edits: list[tuple[int, int, str]] = []

    def value_edit(span: tuple[int, int], key: str, replacement: str) -> None:
        match = re.search(r'("' + key + r'"\s*:\s*)("(?:[^"\\]|\\.)*")', text[span[0]:span[1]])
        if match is not None and json.loads(match.group(2)) != replacement:
            edits.append((span[0] + match.start(2), span[0] + match.end(2), json.dumps(replacement, ensure_ascii=False)))
    for found in re.finditer(r'"endpoint_id"\s*:\s*' + re.escape(json.dumps(endpoint_id)), text):
        enclosing = min((span for span in spans if span[0] <= found.start() and found.end() <= span[1]), key=lambda span: span[1] - span[0], default=None)
        if enclosing is not None:
            for key in ("model_identity", "served_model_id"):
                value_edit(enclosing, key, new[key])
    roles = re.search(r'"roles"\s*:\s*\{', text)
    if pinned_local and roles is not None:
        container = min((span for span in spans if span[0] == roles.end() - 1), default=None)
        if container is not None:
            for span in spans:
                if container[0] < span[0] and span[1] <= container[1] and '"local_worker"' in text[span[0]:span[1]]:
                    inside = text[span[0]:span[1]]
                    match = re.search(r'("model"\s*:\s*)("(?:[^"\\]|\\.)*")', inside)
                    if match is not None and json.loads(match.group(2)) == old["model_identity"]:
                        edits.append((span[0] + match.start(2), span[0] + match.end(2), json.dumps(new["model_identity"], ensure_ascii=False)))
    patched = text
    for start, end, replacement in sorted(set(edits), reverse=True):
        patched = patched[:start] + replacement + patched[end:]
    return patched


def new_profile_bytes(before: bytes, plan: dict[str, Any]) -> bytes | None:
    """The deployment profile with this endpoint's pinned model identity updated, or ``None`` when nothing in it has to change.

    A profile pins the endpoint when its ``local_inference`` or an ``endpoint_pool`` entry carries the endpoint's id.  Only the identity fields
    (``model_identity``, ``served_model_id``) change; the local worker roles that name the endpoint's old identity follow it.  The profile is edited in place, so everything else keeps
    the operator's own formatting; if the edit cannot be proven to give exactly the intended document, the profile is written whole instead.  A pure function of the old bytes and
    the plan, so a plan read back from disk reproduces the same bytes."""
    try:
        text = before.decode("utf-8")
        body = json.loads(text)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(body, dict):
        return None
    endpoint_id, old, new = plan["endpoint_id"], plan["recorded"], plan["observed"]
    target = json.loads(text)

    def follow(entry: Any) -> bool:
        if not isinstance(entry, dict) or entry.get("endpoint_id") != endpoint_id:
            return False
        for key in ("model_identity", "served_model_id"):
            if key in entry:
                entry[key] = new[key]
        return True
    pinned_local = follow(target.get("local_inference"))
    pool = target.get("endpoint_pool")
    pinned_pool = False
    if isinstance(pool, dict) and isinstance(pool.get("endpoints"), list):
        for item in pool["endpoints"]:
            pinned_pool = follow(item) or pinned_pool
    if not (pinned_local or pinned_pool):
        return None
    roles = target.get("roles")
    if pinned_local and isinstance(roles, dict):
        for role in roles.values():
            if isinstance(role, dict) and role.get("execution_class") == "local_worker" and role.get("model") == old["model_identity"]:
                role["model"] = new["model_identity"]
    if target == body:
        return None          # the identity fields already say what the plan records: nothing to rewrite
    patched = _patched_profile_text(text, plan, pinned_local)
    try:
        if json.loads(patched) == target:
            return patched.encode("utf-8")
    except ValueError:
        pass
    return _render_config(target)


def profile_skipped(settings: Settings) -> list[dict[str, str]]:
    """Profile files the change cannot look at, with the reason (a link, or unreadable): they are named in the plan and left untouched, never silently skipped."""
    out: list[dict[str, str]] = []
    try:
        candidates = sorted(deployment_profile_dir(settings).glob("*.json"))
    except OSError:
        return out
    for path in candidates:
        if path.is_symlink():
            out.append({"name": path.name, "why": "it is a link, so it is not touched"})
        elif path.is_file():
            try:
                path.read_bytes()
            except OSError:
                out.append({"name": path.name, "why": "it could not be read"})
    return out


def profile_changes(settings: Settings, plan_without_profiles: dict[str, Any]) -> list[dict[str, Any]]:
    """Every deployment profile that pins the endpoint: its name, the digest now and the digest the plan will leave (sorted by name)."""
    directory = deployment_profile_dir(settings)
    changes: list[dict[str, Any]] = []
    try:
        candidates = sorted(path for path in directory.glob("*.json") if path.is_file() and not path.is_symlink())
    except OSError:
        return []
    for path in candidates:
        try:
            before = path.read_bytes()
        except OSError:
            continue
        after = new_profile_bytes(before, plan_without_profiles)
        if after is not None:
            changes.append({"name": path.name, "digest_before": _sha(before), "digest_after": _sha(after)})
    return changes


def _profile_state(settings: Settings, change: dict[str, Any]) -> str:
    """``before``, ``after`` or a refusal: a profile edited since the plan was made is never overwritten."""
    path = deployment_profile_dir(settings) / change["name"]
    try:
        digest = _sha(path.read_bytes())
    except OSError as exc:
        raise refuse("PROFILE_CHANGED", f"The deployment profile {change['name']} could not be read.", f"{exc.strerror or type(exc).__name__}.",
                     "restore it, then make a new plan with `forgecommand model change ...`; nothing was changed.") from exc
    if digest == change["digest_before"]:
        return "before"
    if digest == change["digest_after"]:
        return "after"
    raise refuse("PROFILE_CHANGED", f"The deployment profile {change['name']} changed after this plan was made.", "The plan was derived from, and is bound to, the file as it was.",
                 "make a new plan with `forgecommand model change ...`; nothing was changed.")


def _apply_profiles(settings: Settings, plan: dict[str, Any], directory: Path) -> None:
    """Back up and atomically replace every pinned profile still in its planned 'before' state (an interrupted run resumes here)."""
    for change in plan.get("deployment_profiles") or []:
        path = deployment_profile_dir(settings) / change["name"]
        backup = directory / ("profile-" + change["name"] + ".before")
        if _profile_state(settings, change) != "before":
            continue
        before = path.read_bytes()
        if not backup.exists():
            _write_new(backup, before)
        if _sha(backup.read_bytes()) != change["digest_before"]:
            raise refuse("BACKUP_UNVERIFIED", f"The backup of deployment profile {change['name']} does not match the file it was copied from.",
                         "A change is never made without a verified backup.", f"inspect {backup.parent} and make a new plan.")
        after = new_profile_bytes(before, plan)
        if after is None or _sha(after) != change["digest_after"]:
            raise refuse("PLAN_NOT_REPRODUCIBLE", f"The planned deployment profile {change['name']} cannot be reproduced exactly.",
                         "The plan and this release disagree, so it was not written.", "make a new plan with `forgecommand model change ...`.")
        try:
            _atomic_replace(path, after, path.stat())
        except OSError as exc:
            raise refuse("PROFILE_NOT_WRITTEN", f"The deployment profile {change['name']} could not be replaced.", f"{exc.strerror or type(exc).__name__}; the original is untouched.",
                         "check permissions on the deployment-profiles directory and run this again.") from exc
        if _profile_state(settings, change) != "after":
            raise refuse("PROFILE_NOT_WRITTEN", f"The deployment profile {change['name']} does not hold the planned content after the replace.",
                         "Something changed it at the same time.", f"restore {backup} and run this again.")


def _next_manifest(active: ActiveFleet, new_settings: Settings, endpoint_id: str, fleet_id: str) -> dict[str, Any]:
    """The next Fleet version: the active manifest with only this endpoint's observed identity replaced (profile, roles, suites, health kept)."""
    drafted, _notes = qrun.draft_fleet_manifest(new_settings, fleet_id=fleet_id, deployment_profile_id=active.manifest.envelope.payload["deployment_profile_id"], endpoint_ids=[endpoint_id])
    fresh = next(item for item in drafted["payload"]["endpoints"] if item["endpoint_id"] == endpoint_id)
    payload = copy.deepcopy(active.manifest.envelope.payload)
    payload["fleet_id"] = fleet_id
    for entry in payload["endpoints"]:
        if entry["endpoint_id"] == endpoint_id:
            entry.update({key: fresh[key] for key in ("provider", "model", "build", "catalog_digest", "config_digest", "harness_digest")})
    envelope = {"schema_version": active.manifest.envelope.schema_version, "object_id": fleet_id, "payload": payload, "payload_sha256": payload_sha256(payload)}
    FleetManifest.from_object(envelope)
    return envelope


def new_plan_id(now: datetime) -> str:
    return f"mc-{now.astimezone(UTC):%Y%m%dt%H%M%Sz}-{uuid.uuid4().hex[:6]}"


def checked_sources(endpoint: InferenceEndpoint, flagged: dict[str, Any], build: str | None, replace: bool) -> dict[str, Any]:
    """The sources to observe through, with the shared refusals (both parts present, build given exactly when the harness is a file)."""
    sources = effective_sources(endpoint, flagged, replace)
    missing = [part for part in ("harness", "configuration") if part not in sources]
    if missing:
        raise refuse("NO_IDENTITY_SOURCES", f"Endpoint {endpoint.endpoint_id!r} declares no identity source for: {', '.join(missing)}.", "Identity is observed from those sources and never typed, so there is nothing to observe.",
                     "name them now (--harness-container NAME --engine docker | --harness-file PATH --build TEXT, and --config-file PATH for each configuration file).")
    if sources["harness"]["kind"] == "file" and not build:
        raise refuse("BUILD_REQUIRED", "The harness is a file, which carries no build name.", "The build is part of the qualified identity.", "add --build TEXT (for example the version you installed).")
    if sources["harness"]["kind"] != "file" and build:
        raise refuse("BUILD_NOT_ACCEPTED", "--build was given but the harness is a container.", "The build is read from the container's configured image reference.", "drop --build.")
    return sources


def file_list(value: Any) -> list[dict[str, str]] | None:
    """A per-file list as a plan keeps it (exactly path and sha256 per item), or None for any other shape."""
    if not isinstance(value, list) or not all(isinstance(item, dict) and set(item) == {"path", "sha256"} and isinstance(item["path"], str) and isinstance(item["sha256"], str) for item in value):
        return None
    return value


def proven_file_list(value: Any, digest: Any) -> list[dict[str, str]] | None:
    """The list only when its hash is the configuration digest it claims to explain; None otherwise."""
    files = file_list(value)
    return files if files is not None and isinstance(digest, str) and _sha(canonical_json_bytes(files)) == digest else None


def store_file_list(entry: dict[str, Any], files: Any, digest: Any) -> None:
    """Keep the per-file list in an endpoint entry beside the configuration digest it explains, or remove any old list when none proves the digest."""
    proven = proven_file_list(files, digest)
    if proven is None:
        entry.pop("config_files", None)
    else:
        entry["config_files"] = copy.deepcopy(proven)


def _earlier_file_lists(settings: Settings) -> Any:
    """Both per-file lists of each earlier plan this controller can read back, newest first; unreadable plans are skipped."""
    try:
        directories = sorted(model_change_root(settings).iterdir(), reverse=True)
    except OSError:
        return
    for directory in directories:
        try:
            lists = load_plan(settings, directory / "plan.json").get("config_file_digests")
        except (ModelChangeRefusal, OSError, ValueError, TypeError):
            continue
        if isinstance(lists, dict):
            yield lists.get("new")
            yield lists.get("previous")


def previous_file_list(settings: Settings, recorded_digest: Any, observed: list[dict[str, str]] | None,
                       stored: list[dict[str, str]] | None = None) -> list[dict[str, str]] | None:
    """The per-file list behind the recorded configuration digest, which the changed server can no longer show.  Taken only from a list whose
    hash equals that digest: the list the endpoint entry stores with it, this change's observed list, then the lists in earlier readable plans.
    None when no list proves it."""
    candidates = itertools.chain([stored, observed], _earlier_file_lists(settings))     # lazy: earlier plans are read only until one proves it
    for candidate in candidates:
        files = proven_file_list(candidate, recorded_digest)
        if files is not None:
            return copy.deepcopy(files)
    return None


def build_plan(settings: Settings, endpoint_id: str, *, actor: str, reason: str, flagged: dict[str, Any], model: str | None, build: str | None, fleet_id: str | None,
               service_unit: str | None, system_service: bool, seams: Seams, replace_sources: bool = False) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Preflight, observe, plan and write it privately.  Returns ``(plan or None when nothing changed, result facts)``; refuses plainly otherwise."""
    endpoint = _endpoint(settings, endpoint_id)
    sources = checked_sources(endpoint, flagged, build, replace_sources)
    changes_of_sources = source_changes(endpoint, flagged) if replace_sources else []
    config_path = controller_config_path(settings)
    with _open(settings) as connection:
        _require_idle(connection)
        active = _active_fleet(connection, endpoint_id)
        versions, active_id = fleet_directory(connection)
    observation = observe(endpoint, sources, seams, model=model, build=build, policy=settings.inference_network_policy)
    if observation.identity is None:
        reasons = "; ".join(f"{item['source']}: {item['reason']}" for item in observation.problems)
        raise refuse("SOURCE_UNREADABLE", "The running server's identity could not be observed.", f"{reasons}. Unknown identity is never recorded.", "fix each source named above, then run this again.")
    state, changes = _state(endpoint, observation)
    facts = {"endpoint_id": endpoint_id, "recorded": recorded_identity(endpoint), "observed": observation.identity, "differences": changes}
    if state == "UNCHANGED":
        return None, facts
    before, body, _status = _read_config(config_path)
    pool = body.get("inference_endpoints")
    raw_entry = next((item for item in (pool or {}).get("endpoints", []) if isinstance(item, dict) and item.get("endpoint_id") == endpoint_id), None)
    if not isinstance(pool, dict) or raw_entry is None:
        raise refuse("CONFIG_ENTRY_MISSING", f"config/controller.json has no inference_endpoints entry for {endpoint_id!r}.", "The file changed while this ran, so the change would have nothing to update.", "run the command again.")
    observed = observation.identity
    entry = copy.deepcopy(raw_entry)
    entry.update({"served_model_id": observed["served_model_id"], "model_identity": observed["model_identity"], "build": observed["build"] if "build" in observed else build,
                  "catalog_digest": observed["catalog_digest"], "harness_digest": observed["harness_digest"], "config_digest": observed["config_digest"],
                  "identity_sources": copy.deepcopy(sources)})
    store_file_list(entry, observation.config_files, observed["config_digest"])
    primary_id = body.get("inference_primary_endpoint_id", settings.inference_primary_endpoint_id)
    alias = {"inference_primary_model_identity": observed["model_identity"], "inference_primary_served_model_id": observed["served_model_id"]} if primary_id == endpoint_id else None
    plan_id = new_plan_id(seams.clock())
    new_id = fleet_id
    if new_id is None:
        new_id = suggest_fleet_id(str(active.activation["fleet_id"]), versions, active_id)
    elif not FLEET_ID_PATTERN.fullmatch(new_id):
        raise refuse("FLEET_ID_INVALID", f"{new_id!r} is not a valid Fleet id.", "Use a lowercase letter first, then lowercase letters, digits or hyphens.", "pass a valid --fleet-id, or omit it to use the suggested next id.")
    elif new_id == active_id:
        raise refuse("FLEET_ID_TAKEN", taken_message(new_id, suggest_fleet_id(new_id, versions, active_id)), "The active Fleet's id cannot hold a different manifest.", "omit --fleet-id to use the suggested next id.")
    plan: dict[str, Any] = {
        "schema": PLAN_SCHEMA, "plan_id": plan_id, "created_at": _iso(seams.clock()), "endpoint_id": endpoint_id, "actor": actor, "reason": reason,
        "recorded": recorded_identity(endpoint), "observed": observed, "differences": changes, "sources": sources,
        "model_choice": model, "controller_config_path": str(config_path), "controller_config_digest_before": _sha(before), "new_endpoint_entry": entry, "primary_alias": alias,
        "service_unit": service_unit, "system_service": bool(system_service), "controller_config_digest_after": None,
        "other_endpoints": sorted(item for item in active.endpoints if item != endpoint_id),
        "fleet": {"previous": {"fleet_id": str(active.activation["fleet_id"]), "manifest_digest": str(active.activation["manifest_digest"]),
                               "activation_event_id": str(active.activation["event_id"]), "activation_event_digest": str(active.activation["payload_sha256"]),
                               "deployment_profile_id": active.manifest.envelope.payload["deployment_profile_id"]},
                  "next": {"fleet_id": new_id, "manifest": None, "manifest_digest": None}},
        # path and sha256 per configuration file (never contents): the new list as observed, the previous one only when its hash proves it
        "config_file_digests": {"new": copy.deepcopy(observation.config_files),
                                "previous": previous_file_list(settings, endpoint.config_digest, observation.config_files, endpoint.config_files)},
    }
    after = new_config_bytes(before, plan)
    if changes_of_sources:
        plan["source_changes"] = changes_of_sources
    plan["deployment_profiles"] = profile_changes(settings, plan)
    plan["deployment_profiles_skipped"] = profile_skipped(settings)
    try:
        new_settings = Settings.from_body(Path(settings.root), json.loads(after.decode("utf-8")))
    except ConfigurationError as exc:
        raise refuse("NEW_CONFIG_INVALID", "The updated endpoint configuration would not load.", f"{exc}.", "the model server's observed identity cannot be recorded as it is; check the endpoint entry.") from exc
    plan["controller_config_digest_after"] = _sha(after)
    try:
        manifest = _next_manifest(active, new_settings, endpoint_id, new_id)
    except (qrun.QualificationRefusal, ConfigurationError) as exc:
        raise refuse("NEXT_FLEET_INVALID", "The next Fleet version could not be drafted from the new endpoint entry.", f"{exc}.", "check the endpoint entry and the active Fleet.") from exc
    plan["fleet"]["next"].update({"manifest": manifest, "manifest_digest": manifest["payload_sha256"]})
    plan["plan_digest"] = _plan_digest(plan)
    directory = _mkdir_private(_mkdir_private(model_change_root(settings)) / plan_id)
    _write_new(directory / "plan.json", json.dumps(plan, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8"))
    journal_append(directory, "planned", {"plan_digest": plan["plan_digest"]}, seams)
    return plan, {**facts, "plan_id": plan_id, "plan_path": str(directory / "plan.json"), "plan_digest": plan["plan_digest"]}


def load_plan(settings: Settings, path: Path) -> dict[str, Any]:
    """Read a plan back: it must be this controller's own private plan file and its digest must still match its contents."""
    try:
        status, parent = path.lstat(), path.parent.lstat()
    except OSError as exc:
        raise refuse("PLAN_UNREADABLE", f"The model change plan {path} could not be read.", f"{exc.strerror or type(exc).__name__}.", "check the plan id or path.") from exc
    if not stat.S_ISREG(status.st_mode) or status.st_mode & 0o077 or parent.st_mode & 0o077 or status.st_uid != os.getuid():
        raise refuse("PLAN_NOT_PRIVATE", f"{path} is not a private (0700 directory, 0600 file) file owned by you.", "A plan that others could change is never applied.", "use the plan file the command wrote, unmodified.")
    try:
        plan = json.loads(path.read_bytes())
    except ValueError as exc:
        raise refuse("PLAN_TAMPERED", f"{path} is not valid JSON.", "It was edited or damaged.", "make a new plan with `forgecommand model change ... --plan-only`.") from exc
    if (not isinstance(plan, dict) or plan.get("schema") != PLAN_SCHEMA or not isinstance(plan.get("plan_digest"), str) or plan["plan_digest"] != _plan_digest(plan)):
        raise refuse("PLAN_TAMPERED", "The plan's contents no longer match its digest.", "It was edited after it was written, so it cannot be trusted.", "make a new plan with `forgecommand model change ... --plan-only`.")
    expected = model_change_root(settings) / str(plan.get("plan_id")) / "plan.json"
    if path.resolve() != expected.resolve():
        raise refuse("PLAN_NOT_OURS", "The plan is not stored in this controller's model-change directory.", "Only plans this controller wrote are applied.", f"copy nothing by hand; use the plan under {expected.parent}.")
    return plan


# ------------------------------------------------------------------------------------------------ journal
def journal_append(directory: Path, step: str, data: dict[str, Any], seams: Seams | None = None) -> None:
    line = json.dumps({"step": step, "at": _iso((seams.clock if seams else (lambda: datetime.now(UTC)))()), "data": data}, sort_keys=True) + "\n"
    descriptor = os.open(directory / "journal.jsonl", os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        os.write(descriptor, line.encode("utf-8"))
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    if seams is not None:
        seams.after_step(step)


def journal_read(directory: Path) -> dict[str, dict[str, Any]]:
    """The completed steps with their data; a torn last line (a crash while writing) is ignored, any other damage refuses."""
    path = directory / "journal.jsonl"
    if not path.exists():
        return {}
    lines = path.read_text(encoding="utf-8").split("\n")
    done: dict[str, dict[str, Any]] = {}
    for index, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
            if entry["step"] not in STEPS or not isinstance(entry["data"], dict):
                raise ValueError
        except (ValueError, KeyError, TypeError) as exc:
            if index >= len(lines) - 2:
                continue
            raise refuse("JOURNAL_DAMAGED", f"The journal {path} is damaged.", "What was already done cannot be told safely.", "keep the plan directory and ask for help; nothing was changed by this attempt.") from exc
        done.setdefault(str(entry["step"]), entry["data"])
    return done


# ------------------------------------------------------------------------------------------------ apply
def _config_state(plan: dict[str, Any], current_digest: str) -> str:
    if current_digest == plan["controller_config_digest_before"]:
        return "before"
    if current_digest == plan["controller_config_digest_after"]:
        return "after"
    raise refuse("CONFIG_CHANGED", "config/controller.json changed after this plan was made.", "The plan was derived from, and is bound to, the file as it was.", "make a new plan with `forgecommand model change ...`; nothing was changed.")


def _audit_exists(connection: Any, event_type: str, plan_id: str) -> int | None:
    for row in connection.execute("SELECT audit_id,details_json FROM audit_events WHERE event_type=? ORDER BY audit_id", (event_type,)):
        try:
            if json.loads(row["details_json"]).get("plan_id") == plan_id:
                return int(row["audit_id"])
        except ValueError:
            continue
    return None


def _head(connection: Any) -> dict[str, str] | None:
    row = connection.execute("SELECT event_id,payload_sha256 FROM fleet_activation_events ORDER BY sequence_id DESC LIMIT 1").fetchone()
    return None if row is None else {"event_id": str(row["event_id"]), "payload_sha256": str(row["payload_sha256"])}


def apply_plan(settings: Settings, plan: dict[str, Any], *, actor: str, reason: str, seams: Seams) -> dict[str, Any]:
    """Step 6: backup, atomic configuration replace, Fleet import, audit.  Each sub-step first looks at the real state, so an interrupted run
    resumes exactly where it stopped and never repeats a completed step.  Nothing is activated."""
    directory = model_change_root(settings) / plan["plan_id"]
    done = journal_read(directory)
    if "applied" in done:
        return {"plan_id": plan["plan_id"], "already_applied": True, **done["applied"]}
    config_path = controller_config_path(settings)
    previous = plan["fleet"]["previous"]
    with _open(settings) as connection:
        if _head(connection) != {"event_id": previous["activation_event_id"], "payload_sha256": previous["activation_event_digest"]}:
            raise refuse("FLEET_HEAD_CHANGED", "The active Fleet changed after this plan was made.", "The plan's next Fleet version was drafted from the Fleet that was active then.", "make a new plan with `forgecommand model change ...`; nothing further was changed.")
        data_now = config_path.read_bytes()
        state = _config_state(plan, _sha(data_now))
        if state == "before":
            _require_idle(connection)
            for change in plan.get("deployment_profiles") or []:
                _profile_state(settings, change)   # a profile edited since the plan was made refuses before anything is written
    backup = directory / "controller.json.before"
    if state == "before":
        if "config_replaced" not in done:
            endpoint = _endpoint(settings, plan["endpoint_id"])
            build = plan["new_endpoint_entry"]["build"] if plan["sources"]["harness"]["kind"] == "file" else None
            reobserved = observe(endpoint, plan["sources"], seams, model=plan.get("model_choice"), build=build, policy=settings.inference_network_policy)
            if reobserved.identity is None or any(reobserved.identity.get(name) != plan["observed"][name] for name in IDENTITY_FIELDS if name in plan["observed"]):
                raise refuse("SERVER_CHANGED_AGAIN", "The running model server no longer shows the identity this plan was made for.", "Recording the plan would record an identity that is not what runs.", "make a new plan with `forgecommand model change ...`; nothing was changed.")
        if not backup.exists():
            _write_new(backup, data_now)
        if _sha(backup.read_bytes()) != plan["controller_config_digest_before"]:
            raise refuse("BACKUP_UNVERIFIED", "The configuration backup does not match the file it was copied from.", "A change is never made without a verified backup.", f"remove nothing; inspect {directory} and make a new plan.")
        if "backup_written" not in done:
            journal_append(directory, "backup_written", {"path": str(backup), "sha256": plan["controller_config_digest_before"]}, seams)
        fresh = config_path.read_bytes()
        if _sha(fresh) != plan["controller_config_digest_before"]:
            raise refuse("CONFIG_CHANGED", "config/controller.json changed while the plan was being applied.", "The plan is bound to the file as it was.", "make a new plan with `forgecommand model change ...`; nothing was changed.")
        replacement = new_config_bytes(fresh, plan)
        if _sha(replacement) != plan["controller_config_digest_after"]:
            raise refuse("PLAN_NOT_REPRODUCIBLE", "The planned configuration cannot be reproduced exactly.", "The plan and this release disagree, so nothing was written.", "make a new plan with `forgecommand model change ...`.")
        _require_regular_config(config_path)
        try:
            _atomic_replace(config_path, replacement, config_path.stat())
        except OSError as exc:
            raise refuse("CONFIG_NOT_WRITTEN", "config/controller.json could not be replaced.", f"{exc.strerror or type(exc).__name__}; the original is untouched.", "check permissions on the config directory and run this again.") from exc
    else:  # the replacement already happened (an interrupted earlier run)
        if not backup.exists() or _sha(backup.read_bytes()) != plan["controller_config_digest_before"]:
            raise refuse("BACKUP_UNVERIFIED", "The configuration was replaced but its verified backup is missing or damaged.", "Rollback needs that backup.", f"restore {backup} by hand if you have it, and ask for help.")
    if _sha(config_path.read_bytes()) != plan["controller_config_digest_after"]:
        raise refuse("CONFIG_NOT_WRITTEN", "config/controller.json does not hold the planned content after the replace.", "Something changed it at the same time.", f"restore {backup} and run this again.")
    if "config_replaced" not in done:
        journal_append(directory, "config_replaced", {"sha256": plan["controller_config_digest_after"]}, seams)
    if plan.get("deployment_profiles"):
        _apply_profiles(settings, plan, directory)
        if "profiles_replaced" not in done:
            journal_append(directory, "profiles_replaced", {"profiles": [item["name"] for item in plan["deployment_profiles"]]}, seams)
    settings_now = Settings.from_root(settings.root)
    controller = seams.controller_factory(settings_now)
    manifest = plan["fleet"]["next"]
    if controller.contract_ledger.get_fleet(manifest["fleet_id"], manifest["manifest_digest"]) is None:
        controller.import_fleet_manifest(FleetManifest.from_object(manifest["manifest"]), actor=actor, reason=f"next Fleet version after model change {plan['plan_id']}: {reason}"[:1000])
    if "fleet_imported" not in done:
        journal_append(directory, "fleet_imported", {"fleet_id": manifest["fleet_id"], "manifest_digest": manifest["manifest_digest"]}, seams)
    details = {"plan_id": plan["plan_id"], "plan_digest": plan["plan_digest"], "plan_dir": str(directory), "endpoint_id": plan["endpoint_id"],
               "recorded": plan["recorded"], "observed": plan["observed"], "previous_fleet": previous, "next_fleet": {"fleet_id": manifest["fleet_id"], "manifest_digest": manifest["manifest_digest"]},
               "config_digest_before": plan["controller_config_digest_before"], "config_digest_after": plan["controller_config_digest_after"], "backup": str(backup),
               "differences": [item["field"] for item in plan["differences"]]}
    with controller.db.transaction() as connection:
        existing = _audit_exists(connection, EVENT_APPLIED, plan["plan_id"])
        audit_id = existing if existing is not None else controller.db.audit(
            connection, actor=actor, event_type=EVENT_APPLIED, reason=reason, controller_version=__version__, policy_version=POLICY_VERSION, details=details,
            correlation={"outcome_class": "SUCCEEDED"})
    result = {"plan_id": plan["plan_id"], "audit_id": audit_id, "fleet_id": manifest["fleet_id"], "manifest_digest": manifest["manifest_digest"], "backup": str(backup)}
    journal_append(directory, "applied", result, seams)
    return {**result, "already_applied": False}


def follow_up_commands(root: Path, plan: dict[str, Any], *, actor: str) -> list[str]:
    unit = plan.get("service_unit") or "UNIT"
    system = " --system-service" if plan.get("system_service") else ""
    return [f"forgecommand --root {shlex.quote(str(root))} qualification run --endpoint {plan['endpoint_id']} --fleet-id {plan['fleet']['next']['fleet_id']} --service-unit {unit}{system} "
            f"--actor {shlex.quote(actor)} --reason {shlex.quote('requalify after model change ' + plan['plan_id'])} --activate"]


def plan_lines(plan: dict[str, Any]) -> list[str]:
    """The plan in words (also what the operator reads before the y/N)."""
    previous, new = plan["fleet"]["previous"], plan["fleet"]["next"]
    lines = [f"Model change plan {plan['plan_id']} for endpoint {plan['endpoint_id']}:", "What changed on the model server:"]
    lines += [f"  - {item['summary']}" for item in plan["differences"]]
    lines += source_change_lines(plan.get("source_changes") or [])
    lines += [f"The endpoint will be recorded as serving {plan['observed']['served_model_id']!r} (identity {plan['observed']['model_identity']}).",
              f"Fleet {previous['fleet_id']} stays active for now; the next version is imported as Fleet {new['fleet_id']} and is NOT activated by this step.",
              "Until you qualify and activate it, work for this endpoint is refused (the old qualification no longer matches the server).",
              f"config/controller.json is backed up first ({_short(plan['controller_config_digest_before'])}), then replaced atomically ({_short(plan['controller_config_digest_after'])}).",
              "The model server itself is never touched."]
    if plan.get("deployment_profiles"):
        lines.insert(-1, "Deployment profile(s) that pin this model follow the change, backed up first: " + ", ".join(item["name"] for item in plan["deployment_profiles"]) + ".")
    if plan.get("deployment_profiles_skipped"):
        lines.insert(-1, "Deployment profile file(s) that could not be looked at were left alone: " + "; ".join(f"{item['name']} ({item['why']})" for item in plan["deployment_profiles_skipped"]) + ". Check them by hand.")
    if plan.get("other_endpoints"):
        lines.append(f"Fleet {previous['fleet_id']} also contains endpoint(s) {', '.join(plan['other_endpoints'])}. A qualification never carries over to a new Fleet version, "
                     "so each of them needs its own `qualification run` against the new version before it takes work again.")
    return lines


# ------------------------------------------------------------------------------------------------ restore steps
_PREVIOUS_WORDS = (("served_model_id", "Model served"), ("build", "Build"), ("catalog_digest", "Model catalog"), ("harness_digest", "Server program"), ("config_digest", "Server configuration"))


def _rollback_command(root: Path, endpoint_id: str, actor: str) -> str:
    return f"forgecommand --root {shlex.quote(str(root))} model rollback --endpoint {endpoint_id} --actor {shlex.quote(actor)} --reason {shlex.quote(oc.REASONS['model_rollback'])}"


def declared_before(settings: Settings, plan: dict[str, Any]) -> dict[str, Any]:
    """The identity sources the endpoint declared before the change, read from the change's verified configuration backup and validated.
    ``{}`` when it declared none.  Refuses plainly when the backup is missing, its digest is wrong, or it does not show valid sources for the endpoint."""
    directory = model_change_root(settings) / plan["plan_id"]
    try:
        data = (directory / "controller.json.before").read_bytes()
    except OSError:
        data = None
    if data is None or _sha(data) != plan["controller_config_digest_before"]:
        raise refuse("BACKUP_UNVERIFIED", "The configuration backup from the change is missing or does not match its digest.", "A rollback restores only a verified copy.", f"inspect {directory}; nothing was changed.")
    try:
        entries = json.loads(data)["inference_endpoints"]["endpoints"]
        entry = next(item for item in entries if isinstance(item, dict) and item.get("endpoint_id") == plan["endpoint_id"])
        declared = entry.get("identity_sources")
        return {} if declared is None else dict(validate_identity_sources(declared))
    except (ValueError, KeyError, TypeError, AttributeError, StopIteration, ConfigurationError) as exc:
        raise refuse("BACKUP_SOURCES_UNREADABLE", f"The configuration backup from change {plan['plan_id']} does not show valid identity sources for endpoint {plan['endpoint_id']!r}.",
                     "Rollback checks the server through the sources declared before the change, and it never guesses them.", f"inspect {directory}; nothing was changed.") from exc


def rollback_sources(settings: Settings, plan: dict[str, Any]) -> dict[str, Any]:
    """What rollback observes through: for each part, the source declared before the change, else the change's own source for that part."""
    before = declared_before(settings, plan)
    return {part: before.get(part) or plan["sources"][part] for part in ("harness", "configuration")}


def _previous_sources(settings: Settings, plan: dict[str, Any]) -> dict[str, Any] | None:
    """``declared_before`` for the restore steps: None when the backup cannot be read exactly (the steps then say so)."""
    try:
        return declared_before(settings, plan)
    except ModelChangeRefusal:
        return None


def _source_flags(part: str, source: dict[str, Any]) -> str:
    """The ``model observe`` flags that name one identity source."""
    if part == "configuration":
        return " ".join(f"--config-file {shlex.quote(path)}" for path in source["paths"])
    if source["kind"] == "file":
        return f"--harness-file {shlex.quote(source['path'])}"
    return f"--harness-container {shlex.quote(source['container'])} --engine {source['engine']}"


def _file_lists(plan: dict[str, Any], paths: list[str]) -> tuple[list[dict[str, str]], list[dict[str, str]]] | None:
    """The plan's previous and new per-file lists, each proven by its digest, when the previous one covers exactly ``paths``; None otherwise."""
    lists = plan.get("config_file_digests")
    if not isinstance(lists, dict):
        return None
    previous = proven_file_list(lists.get("previous"), plan["recorded"].get("config_digest"))
    new = proven_file_list(lists.get("new"), plan["observed"].get("config_digest"))
    if previous is None or new is None or sorted(item["path"] for item in previous) != sorted(paths):
        return None
    return previous, new


def _per_file_text(previous: list[dict[str, str]], new: list[dict[str, str]]) -> str:
    """Only the previous files whose digest differs, and the previous files the change stopped reading.  Files only in the new list need no restore."""
    now = {item["path"]: item["sha256"] for item in new}
    changed = [f"{item['path']} (sha256 {item['sha256']} before the change, {now[item['path']]} when the change was recorded)" for item in previous if item["path"] in now and now[item["path"]] != item["sha256"]]
    unread = [f"{item['path']} (sha256 {item['sha256']} before the change)" for item in previous if item["path"] not in now]
    text = []
    if changed:
        text.append(f"Put these configuration files of the model server back from your own backup: {'; '.join(changed)}.")
    if unread:
        text.append(f"The change stopped reading these configuration files, so ForgeCommand cannot tell whether they changed. Check them and put them back from your own backup if they differ: {'; '.join(unread)}.")
    if text:
        text.append("ForgeCommand never stores what is in the files.")
    return " ".join(text)


def restore_steps(settings: Settings, plan: dict[str, Any], *, actor: str) -> list[str]:
    """The steps, in order, that put the model server back to what was recorded for this endpoint and then undo the change.  The one builder of
    these words (command results, ``model restore-guide`` and the Fleet page).  It reads the plan and its verified backup, runs nothing and writes
    nothing.  A single file is named only when the plan holds a per-file list for both identities, each proven by its digest."""
    recorded, observed = plan["recorded"], plan["observed"]
    new = {**observed, "build": plan["new_endpoint_entry"]["build"]}
    now, before = plan["sources"], _previous_sources(settings, plan)
    root, endpoint_id = Path(settings.root), plan["endpoint_id"]

    def changed(name: str) -> bool:
        return recorded.get(name) != new.get(name)

    steps: list[str] = []
    notes: list[str] = []
    if before is None:
        steps.append(f"ForgeCommand cannot read the verified backup of the configuration for change {plan['plan_id']}, so it does not know which program and configuration files were declared before the change "
                     "and gives no step for them. Rollback needs that backup too and refuses without it.")
    declared = before or {}
    replaced = {part: declared[part] for part in ("harness", "configuration") if part in declared and declared[part] != now[part]}      # what rollback reads that `model observe` does not
    files = declared.get("configuration")
    text = ""
    if files and recorded.get("config_digest") != observed.get("config_digest"):
        lists = _file_lists(plan, files["paths"])
        if lists is not None:
            text = _per_file_text(*lists)
        else:
            text = (f"Put these configuration files of the model server back from your own backup: {', '.join(files['paths'])}. The digest of this set was {recorded['config_digest']} before the change, "
                    f"and the change recorded {observed['config_digest']}. One digest covers the whole set, so ForgeCommand cannot say which file changed. It never stores what is in the files.")
    if "configuration" in replaced:
        # Rollback checks only the previous files, so a server still reading the new ones could match: say so even when no previous file changed.
        added = sorted(set(now["configuration"]["paths"]) - set(files["paths"]))
        text = (f"{text} The change replaced the configuration files ForgeCommand reads with {describe_source(now['configuration'])}. ForgeCommand cannot tell which files the server reads. "
                f"Before you roll back, make sure the server reads the files declared before the change again ({', '.join(files['paths'])})"
                + (f" and no longer depends on {', '.join(added)}" if added else "") + ". Rollback checks only those previous files, so it can match while the server still reads the new ones. "
                "Until the rollback, `model observe` reads the new files unless you name the previous ones, as the check step below does.").strip()
    if text:
        steps.append(text)
    program = declared.get("harness")
    if program and (changed("harness_digest") or changed("build")):
        if program["kind"] == "container-image":
            text = (f"Put the {program['engine']} container {program['container']} back on the image it ran before: image id {recorded['harness_digest']}, image reference (the recorded build) {recorded['build']}. "
                    f"The change recorded image id {new['harness_digest']} and build {new['build']}.")
        else:
            text = (f"Put the model server program file {program['path']} back to the version it was: sha256 digest {recorded['harness_digest']}, build {recorded['build']}. "
                    f"The change recorded digest {new['harness_digest']} and build {new['build']}.")
        if "harness" in replaced:
            text += (f" The change also replaced the program source with {describe_source(now['harness'])}. Rollback checks {describe_source(program)}. "
                     "Until the rollback, `model observe` reads the new source unless you name the previous one, as the check step below does.")
        steps.append(text)
    if changed("served_model_id"):
        steps.append(f"Make the server serve the model {recorded['served_model_id']!r} again. It served {new['served_model_id']!r} when the change was recorded.")
    elif changed("catalog_digest"):
        steps.append(f"Make the server list the same models it listed before. The digest of its model list was {recorded['catalog_digest']} before the change, and the change recorded {new['catalog_digest']}.")
    for part, source_words, field_name, value_words in (("harness", "program", "harness_digest", "Server program"), ("configuration", "configuration", "config_digest", "Server configuration")):
        if before is not None and part not in before and changed(field_name):
            notes.append(f" The endpoint declared no {source_words} source before this change, so there is no step for it. ForgeCommand does not know where the previous {value_words} value came from. "
                         "Rollback checks it through the source this change added, and reports a difference until that source shows the previous value.")
    model = f" --model {shlex.quote(recorded['served_model_id'])}" if plan.get("model_choice") else ""
    flags = " ".join(_source_flags(part, source) for part, source in replaced.items())
    checked_program = declared.get("harness") or now["harness"]
    from_file = checked_program["kind"] == "file"      # observe reads no build from a file
    expected = "; ".join(f"{words} {recorded[name]}" for name, words in _PREVIOUS_WORDS if recorded.get(name) is not None and not (from_file and name == "build"))
    text = (f"Check what the server shows now: `forgecommand --root {shlex.quote(str(root))} model observe --endpoint {endpoint_id}{model}{' --replace-sources ' + flags if flags else ''}`. "
            "Until you roll back, ForgeCommand still holds the new identity, so this command reports differences.")
    if flags:
        text += " The source flags make it read the sources declared before the change, the same ones rollback checks. It records nothing."
    text += f" Compare the observed values with the previous ones: {expected}."
    if before is not None and not notes:
        text += " After the rollback, run it without --replace-sources and the source flags, and it reports a match." if flags else " It reports a match after the rollback."
    steps.append(text + "".join(notes))
    command = _rollback_command(root, endpoint_id, actor)
    if before is None:
        steps.append(f"The command that undoes the change in ForgeCommand is `{command}`. It refuses while the verified backup is missing.")
    else:
        steps.append(f"When the observed values equal the previous ones, undo the change in ForgeCommand: `{command}`. It checks the server first, and if the server differs it changes nothing.")
    return steps


def restore_guide(settings: Settings, endpoint_id: str) -> dict[str, Any]:
    """``model restore-guide``: read-only; the restore steps for the endpoint's newest applied change that is not rolled back."""
    _endpoint(settings, endpoint_id)
    _details, plan = _find_change(settings, endpoint_id)
    return {"status": "RESTORE_GUIDE", "endpoint_id": endpoint_id, "plan_id": plan["plan_id"], "restore_steps": restore_steps(settings, plan, actor=oc.suggested_actor()), "next": []}


def _change_activated(connection: Any, plan: dict[str, Any]) -> bool:
    """Was the changed identity ever activated as this change's Fleet version, or does the active Fleet (a later version) carry it now?"""
    version = plan["fleet"]["next"]
    if connection.execute("SELECT 1 FROM fleet_activation_events WHERE event_type='ACTIVATED' AND fleet_id=? AND manifest_digest=? LIMIT 1", (version["fleet_id"], version["manifest_digest"])).fetchone():
        return True
    fleet, _reason = load_active_fleet(connection)
    entry = None if fleet is None else fleet.endpoints.get(plan["endpoint_id"])
    new = plan["new_endpoint_entry"]
    return entry is not None and all(entry.get("model" if name == "served_model_id" else name) == new[name] for name in IDENTITY_FIELDS)


def pending_restore_guides(settings: Settings) -> dict[str, list[str]]:
    """For the Fleet page: ``{endpoint id: steps}`` for each endpoint whose newest applied change is neither rolled back nor activated.  An endpoint
    whose records cannot be read (a missing or edited plan) is left out, never a failed read; ``model restore-guide`` says why."""
    guides: dict[str, list[str]] = {}
    for endpoint in settings.inference_endpoints:
        try:
            _details, plan = _find_change(settings, endpoint.endpoint_id)
            with _open(settings) as connection:
                if _change_activated(connection, plan):
                    continue
            guides[endpoint.endpoint_id] = restore_steps(settings, plan, actor=oc.suggested_actor())
        except (ConductorError, OSError, ValueError, KeyError, TypeError, AttributeError, sqlite3.Error):
            continue
    return guides


# ------------------------------------------------------------------------------------------------ the flow
def activation_summary(summary: dict[str, Any]) -> dict[str, Any]:
    return {key: summary.get(key) for key in ("run_id", "result", "roles", "evidence", "records", "activation_plan")}


def _telemetry_choice(settings: Settings, endpoint_id: str, service_unit: str | None, plan_unit: str | None, machine: str | None, machine_service: str | None) -> tuple[str | None, bool, str | None, str | None]:
    """(unit, configured system flag, machine, service): --service-unit, then the machine flags, then the plan's stored unit, then the endpoint's configured source.  All None means unknown telemetry (refused)."""
    if machine is not None or machine_service is not None:
        if machine is None or machine_service is None or service_unit:
            raise refuse("RESTART_TELEMETRY_UNKNOWN", "The restart-telemetry source is ambiguous: a machine and its service must be given together, and not together with a local service unit.",
                          "A qualification with unknown telemetry is never valid, so nothing was changed.",
                          "pass either --service-unit UNIT (a unit on this computer) or both --telemetry-machine MACHINE and --machine-service SERVICE, not a mixture.")
        if not qrun._REMOTE_MACHINE.fullmatch(machine) or not qrun._REMOTE_SERVICE.fullmatch(machine_service):
            raise refuse("RESTART_TELEMETRY_UNKNOWN", f"The machine {machine!r} or its service {machine_service!r} is not a valid name.", "Restart telemetry is read from that machine's report, so nothing was changed.",
                          "use the machine id and service name exactly as the machine lists them (lowercase letters, digits and hyphens, starting with a letter).")
        return None, False, machine, machine_service
    if service_unit:
        return service_unit, False, None, None
    if plan_unit:
        return plan_unit, False, None, None
    source = oc._telemetry_source(settings, endpoint_id)
    if isinstance(source, MachineServiceSource):
        return None, False, source.machine, source.service
    if source is not None:
        return str(source.unit), bool(source.system), None, None
    return None, False, None, None


def _telemetry_flags(unit: str | None, machine: str | None, machine_service: str | None) -> str:
    """The explicit flags for a resume or retry command; empty when the configuration or the stored plan decides."""
    if unit:
        return f" --service-unit {shlex.quote(unit)}"
    if machine is not None or machine_service is not None:
        return f" --telemetry-machine {shlex.quote(str(machine))} --machine-service {shlex.quote(str(machine_service))}"
    return ""


def _service_unit_required(settings: Settings, endpoint_id: str, why: str) -> Exception:
    head, note = oc.service_unit_argument(settings, endpoint_id)
    return refuse("SERVICE_UNIT_REQUIRED", "No restart-telemetry source was given: neither --service-unit nor --telemetry-machine with --machine-service.", why,
                  f"add {head}{note} (and --system-service for a local system unit), or configure the endpoint's telemetry source.")


def run_change(settings: Settings, plan: dict[str, Any], *, actor: str, actor_label: str | None, reason: str, service_unit: str | None, system_service: bool,
               seams: Seams, confirm: bool = True, telemetry_machine: str | None = None, machine_service: str | None = None) -> tuple[int, dict[str, Any]]:
    """Steps 6 and 7 for an interactive terminal: ask, apply, requalify, offer activation.  Resumable: it starts from the journal."""
    directory = model_change_root(settings) / plan["plan_id"]
    root = Path(settings.root)
    done = journal_read(directory)
    result: dict[str, Any] = {"status": "PLANNED", "plan_id": plan["plan_id"], "plan_path": str(directory / "plan.json"), "endpoint_id": plan["endpoint_id"],
                              "differences": plan["differences"], "next": []}
    unit, configured_system, machine, mservice = _telemetry_choice(settings, plan["endpoint_id"], service_unit, plan.get("service_unit"), telemetry_machine, machine_service)
    given_machine = telemetry_machine is not None or machine_service is not None
    explicit = _telemetry_flags(service_unit or (None if given_machine else plan.get("service_unit")), telemetry_machine, machine_service)
    resume = f"forgecommand --root {shlex.quote(str(root))} model change --resume {plan['plan_id']} --actor {shlex.quote(actor_label or actor)} --reason {shlex.quote(reason)}" + (explicit or " " + oc.service_unit_argument(settings, plan["endpoint_id"])[0] + oc.service_unit_argument(settings, plan["endpoint_id"])[1])
    have_source = bool(unit) or machine is not None or mservice is not None
    system_flag = system_service or bool(plan.get("system_service")) or configured_system
    rollback = _rollback_command(root, plan["endpoint_id"], actor_label or actor)
    if "applied" not in done:
        if not have_source:
            raise _service_unit_required(settings, plan["endpoint_id"], "The requalification reads the model server's restarts from its service, and a qualification with unknown telemetry is never valid.")
        for line in plan_lines(plan):
            seams.say(line)
        if not qrun._yes(seams.ask("Update the controller's endpoint configuration and import the next Fleet version? [y/N]")):
            result.update(status="DECLINED", next=[f"Nothing was changed. The plan is kept; to apply it later: `{resume}`."])
            return 0, result
        applied = apply_plan(settings, plan, actor=actor, reason=reason, seams=seams)
        result["applied"] = applied
        seams.say(f"Applied. Fleet {applied['fleet_id']} was imported; Fleet {plan['fleet']['previous']['fleet_id']} is still the active Fleet and this endpoint cannot take work until the new version is qualified and activated.")
    else:
        result["applied"] = done["applied"]
    if "qualified" not in done:
        if not have_source:
            raise _service_unit_required(settings, plan["endpoint_id"], "The requalification reads the model server's restarts from its service.")
        request = qrun.RunRequest(root=root, endpoint_id=plan["endpoint_id"], fleet_id=plan["fleet"]["next"]["fleet_id"], actor=actor, reason=f"requalify after model change {plan['plan_id']}",
                                  service_unit=unit, system_service=system_flag, actor_label=actor_label, telemetry_machine=machine, machine_service=mservice)
        seams.say("Qualifying the changed endpoint against the next Fleet version (this runs a short test suite on the model server) ...")
        try:
            status, summary = qrun.execute(request, seams.qualification)
        except qrun.QualificationRefusal as exc:
            result.update(status="APPLIED_NOT_QUALIFIED", qualification={"refused": oc.bounded_words(exc, qrun.suite.MAX_EVIDENCE_TEXT)}, restore_steps=restore_steps(settings, plan, actor=actor_label or actor),
                          next=[f"The change is recorded but the requalification was refused: {exc}", f"After fixing that, continue with: `{resume}`.", f"Or undo the change (the server must be reverted first): `{rollback}`."])
            return 1, result
        result["qualification"] = activation_summary(summary)
        if status != 0 or summary.get("result") != "PASS" or (summary.get("activation_plan") or {}).get("status") != "PLANNED" or "record_error" in summary:
            result.update(status="APPLIED_NOT_QUALIFIED", restore_steps=restore_steps(settings, plan, actor=actor_label or actor), next=[f"The requalification did not pass every role (result: {summary.get('result')}); nothing was activated. See the evidence file for the reasons.",
                                                              f"Fix the cause, then run again: `{resume}`.", f"Or undo the change (the server must be reverted first): `{rollback}`."])
            return 1, result
        summary_path = Path(summary["evidence"]["path"]).parent / "summary.json"
        journal_append(directory, "qualified", {"summary_path": str(summary_path), "summary_sha256": _sha(summary_path.read_bytes()), "run_id": summary["run_id"]}, seams)
        done = journal_read(directory)
    else:
        saved = Path(done["qualified"]["summary_path"])
        try:
            raw = saved.read_bytes()
            if _sha(raw) != done["qualified"]["summary_sha256"]:
                raise ValueError("digest")
            summary = json.loads(raw)
        except (OSError, ValueError) as exc:
            raise refuse("QUALIFICATION_EVIDENCE_CHANGED", "The saved qualification result cannot be read back exactly.", f"{type(exc).__name__}: it was removed or edited.",
                         "make a new qualification: delete nothing, then run `forgecommand qualification run` for the next Fleet version.") from exc
        result["qualification"] = activation_summary(summary)
    if "activated" not in done:
        request = qrun.RunRequest(root=root, endpoint_id=plan["endpoint_id"], fleet_id=plan["fleet"]["next"]["fleet_id"], actor=actor, reason=f"activate after model change {plan['plan_id']}",
                                  service_unit=unit, system_service=system_flag, actor_label=actor_label, telemetry_machine=machine, machine_service=mservice)
        activation = qrun.offer_activation(request, summary, seams.qualification, ask=seams.ask, say=seams.say)
        result["activation"] = activation
        if activation["status"] == "ACTIVATED":
            journal_append(directory, "activated", {"event_id": activation["event_id"]}, seams)
            result.update(status="ACTIVATED", controller_words=activation["controller_words"], next=activation["next"])
            return 0, result
        result.update(status="APPLIED_NOT_ACTIVATED", restore_steps=restore_steps(settings, plan, actor=actor_label or actor), next=[f"The change is recorded and qualified, but Fleet {plan['fleet']['next']['fleet_id']} is not active. To activate it later run: `{resume}`.",
                                                           f"Or undo the change (the server must be reverted first): `{rollback}`."])
        return (1 if activation["status"] == "REFUSED" else 0), result
    result.update(status="ACTIVATED", next=[])
    return 0, result


# ------------------------------------------------------------------------------------------------ history
def history(settings: Settings, endpoint_id: str | None) -> dict[str, Any]:
    """Applied changes and rollbacks from the audit trail, newest first (read-only)."""
    entries: list[dict[str, Any]] = []
    with _open(settings) as connection:
        rows = connection.execute("SELECT audit_id,occurred_at,actor,event_type,reason,details_json FROM audit_events WHERE event_type IN (?,?) ORDER BY audit_id DESC", (EVENT_APPLIED, EVENT_ROLLBACK)).fetchall()
    for row in rows:
        try:
            details = json.loads(row["details_json"])
        except ValueError:
            continue
        if endpoint_id is not None and details.get("endpoint_id") != endpoint_id:
            continue
        entries.append({"audit_id": int(row["audit_id"]), "occurred_at": row["occurred_at"], "event": "change" if row["event_type"] == EVENT_APPLIED else "rollback", "actor": row["actor"],
                        "reason": row["reason"], "endpoint_id": details.get("endpoint_id"), "plan_id": details.get("plan_id"),
                        "changed": details.get("differences"), "from_model": (details.get("recorded") or {}).get("served_model_id"), "to_model": (details.get("observed") or {}).get("served_model_id"),
                        "previous_fleet_id": (details.get("previous_fleet") or {}).get("fleet_id"), "next_fleet_id": (details.get("next_fleet") or {}).get("fleet_id")})
    return {"endpoint_id": endpoint_id, "count": len(entries), "changes": entries[:50], "next": []}


# ------------------------------------------------------------------------------------------------ rollback
def _find_change(settings: Settings, endpoint_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """The newest applied change for the endpoint, not yet rolled back: ``(audit details, the verified plan)``."""
    with _open(settings) as connection:
        rows = connection.execute("SELECT audit_id,event_type,details_json FROM audit_events WHERE event_type IN (?,?) ORDER BY audit_id DESC", (EVENT_APPLIED, EVENT_ROLLBACK)).fetchall()
    rolled: set[str] = set()
    for row in rows:
        try:
            details = json.loads(row["details_json"])
        except ValueError:
            continue
        if details.get("endpoint_id") != endpoint_id:
            continue
        if row["event_type"] == EVENT_ROLLBACK:
            rolled.add(str(details.get("plan_id")))
            continue
        if str(details.get("plan_id")) in rolled:
            raise refuse("NOTHING_TO_ROLL_BACK", f"The latest change to endpoint {endpoint_id!r} was already rolled back.", "Only the change immediately before the current state can be rolled back, one step.",
                         "make a new change with `forgecommand model change` if the server changed again.")
        plan = load_plan(settings, Path(details["plan_dir"]) / "plan.json")
        if plan["plan_digest"] != details.get("plan_digest"):
            raise refuse("PLAN_TAMPERED", "The saved plan does not match what the audit trail recorded for this change.", "It was edited, so it cannot drive a rollback.", "restore the plan directory from backup, or restore controller.json from its backup by hand.")
        return details, plan
    raise refuse("NOTHING_TO_ROLL_BACK", f"No applied model change is recorded for endpoint {endpoint_id!r}.", "Rollback undoes the most recent guided change.", "see `forgecommand model history`.")


def previous_qualification_problems(connection: Any, settings: Settings, plan: dict[str, Any]) -> list[str]:
    """Why the previous Fleet version's qualification could not be used again right now (empty when it can)."""
    previous = plan["fleet"]["previous"]
    activation = connection.execute("SELECT * FROM fleet_activation_events WHERE event_id=? AND payload_sha256=?", (previous["activation_event_id"], previous["activation_event_digest"])).fetchone()
    manifest_row = connection.execute("SELECT * FROM fleet_manifests WHERE fleet_id=? AND payload_sha256=?", (previous["fleet_id"], previous["manifest_digest"])).fetchone()
    if activation is None or manifest_row is None:
        return ["the previous Fleet version or its activation record is missing"]
    try:
        manifest = FleetManifest.from_object({"schema_version": manifest_row["schema_version"], "object_id": manifest_row["fleet_id"], "payload": json.loads(str(manifest_row["payload_json"])), "payload_sha256": manifest_row["payload_sha256"]})
        snapshot = {str(ref["qualification_id"]): str(ref["payload_sha256"]) for ref in FleetLifecycle._activation_row_valid(activation)["qualification_snapshot"]}
        min_kind = _minimum_kind(connection, settings)
    except (ConfigurationError, KeyError, TypeError, ValueError) as exc:
        return [f"the previous Fleet's records cannot be read back ({type(exc).__name__})"]
    fleet = ActiveFleet(activation, snapshot, manifest)
    now, build, problems = datetime.now(UTC), controller_build(), []
    for entry in manifest.envelope.payload["endpoints"]:
        for role in entry["roles"]:
            record, why = exact_qualification(connection, fleet, entry, role=role, now=now, min_kind=min_kind, controller_build=build,
                                                runtime_adapter=runtime_adapter_of(dispatch_capability_id(settings, str(entry["endpoint_id"]))))
            if record is None:
                problems.append(f"{entry['endpoint_id']} / {role}: {why}")
    return problems


def _minimum_kind(connection: Any, settings: Settings) -> str:
    from .policy_store import live_policies_body
    from .profiles import effective_policy_for
    policies = live_policies_body(settings, connection)
    kind = DEFAULT_MIN_KIND
    for row in connection.execute("SELECT policy_profile FROM repositories ORDER BY repository_id"):
        flag, required = effective_policy_for(policies, str(row["policy_profile"])).qualification_requirement()
        if flag:
            kind = max(kind, required, key=KIND_ORDER.__getitem__)
    return kind


def rollback(settings: Settings, endpoint_id: str, *, actor: str, actor_label: str | None, reason: str, service_unit: str | None, system_service: bool, seams: Seams, telemetry_machine: str | None = None, machine_service: str | None = None) -> tuple[int, dict[str, Any]]:
    """``model rollback``: restore the previous endpoint configuration and Fleet version, verified; previous change only."""
    endpoint = _endpoint(settings, endpoint_id)
    details, plan = _find_change(settings, endpoint_id)
    directory = Path(details["plan_dir"])
    config_path, backup = controller_config_path(settings), directory / "controller.json.before"
    current = _sha(config_path.read_bytes())
    previous = plan["fleet"]["previous"]
    if current == plan["controller_config_digest_after"]:
        restore_needed = True
    elif current == plan["controller_config_digest_before"]:
        restore_needed = False  # an interrupted earlier rollback already restored it
    else:
        raise refuse("CONFIG_CHANGED", "config/controller.json changed after the model change was recorded.", "Restoring the backup would also undo those later edits, and only the immediately previous state can be restored.",
                     "undo the later edits by hand, or keep the current configuration and make a new change.")
    # The verified backup gives the sources declared before the change; the server is checked through them, also after an interrupted rollback.
    sources = rollback_sources(settings, plan)
    profile_restores = []
    for change in plan.get("deployment_profiles") or []:
        if _profile_state(settings, change) == "after":
            profile_backup = directory / ("profile-" + change["name"] + ".before")
            if not profile_backup.exists() or _sha(profile_backup.read_bytes()) != change["digest_before"]:
                raise refuse("BACKUP_UNVERIFIED", f"The backup of deployment profile {change['name']} from the change is missing or does not match its digest.",
                             "A rollback restores only a verified copy.", f"inspect {directory}; nothing was changed.")
            profile_restores.append((change, profile_backup))
    observation = observe(endpoint, sources, seams, model=plan["recorded"]["served_model_id"] if plan.get("model_choice") else None,
                          policy=settings.inference_network_policy)
    if observation.identity is None:
        reasons = "; ".join(f"{item['source']}: {item['reason']}" for item in observation.problems)
        raise refuse("SOURCE_UNREADABLE", "The running server's identity could not be observed.", f"{reasons}. A rollback never trusts an unknown server.", "fix each source named above, then run this again.")
    wrong = differences(plan["recorded"], observation.identity, build_observed=observation.build_observed)
    if wrong:
        return 1, {"status": "REVERT_SERVER_FIRST", "endpoint_id": endpoint_id, "plan_id": plan["plan_id"], "differences": wrong, "restore_steps": restore_steps(settings, plan, actor=actor_label or actor),
                   "next": ["The model server does not show the previous identity, so restoring the previous configuration would record something that is not running. Revert the model server to what it was before the change (the differences above say how it differs), then run `model rollback` again."]}
    with _open(settings) as connection:
        _require_idle(connection)
        head = _head(connection)
        old_head = {"event_id": previous["activation_event_id"], "payload_sha256": previous["activation_event_digest"]}
        manifest = plan["fleet"]["next"]
        if head == old_head:
            mode = "keep"           # the change was never activated: the previous Fleet is still the active one
        else:
            row = connection.execute("SELECT fleet_id,manifest_digest,event_type FROM fleet_activation_events WHERE event_id=?", (head["event_id"],)).fetchone() if head else None
            if row is not None and row["event_type"] == "ACTIVATED" and row["fleet_id"] == manifest["fleet_id"] and row["manifest_digest"] == manifest["manifest_digest"]:
                mode = "activate"   # the changed Fleet version is active: re-activate the previous one
            elif row is not None and row["event_type"] == "ACTIVATED" and row["fleet_id"] == previous["fleet_id"] and row["manifest_digest"] == previous["manifest_digest"] and not restore_needed:
                mode = "done"       # an interrupted earlier rollback already re-activated it
            else:
                raise refuse("FLEET_HEAD_CHANGED", "The active Fleet is neither the one before the change nor the one the change created.", "Only the immediately previous state can be restored.", "see `forgecommand fleet list`; nothing was changed.")
        problems = previous_qualification_problems(connection, settings, plan) if mode == "activate" else []
    facts: dict[str, Any] = {"endpoint_id": endpoint_id, "plan_id": plan["plan_id"], "previous_fleet": previous, "changed_fleet": manifest["fleet_id"], "observed": observation.identity, "mode": mode}
    steps = (["restore config/controller.json from its verified backup"] if restore_needed else []) + [f"restore the deployment profile {change['name']} from its verified backup" for change, _backup in profile_restores] + (
        [f"re-activate Fleet {previous['fleet_id']} (the version active before the change)"] if mode == "activate" else [])
    unit, configured_system, machine, mservice = _telemetry_choice(settings, endpoint_id, service_unit, plan.get("service_unit"), telemetry_machine, machine_service)
    have_source = bool(unit) or machine is not None or mservice is not None
    given_machine = telemetry_machine is not None or machine_service is not None
    if problems:
        facts["previous_qualification_problems"] = problems
        facts["status"] = "NEEDS_REQUALIFICATION"
        seams.say("The server shows the previous identity again, but the previous qualification can no longer be used:")
        for item in problems[:10]:
            seams.say(f"  - {item}")
        if not have_source:
            facts["next"] = [f"Add a restart-telemetry source and run `forgecommand model rollback --endpoint {endpoint_id} --actor {oc.suggested_actor()} --reason \"{oc.REASONS['model_rollback']}\" {_telemetry_flags(None, telemetry_machine, machine_service).strip() or oc.service_unit_argument(settings, endpoint_id)[0]}`{"" if given_machine else oc.service_unit_argument(settings, endpoint_id)[1]} again: it restores the previous configuration, requalifies the previous Fleet version and offers to activate it."]
            return 1, facts
        question = f"Restore the previous endpoint configuration and requalify Fleet {previous['fleet_id']} now? [y/N]"
    else:
        for line in [f"Rolling endpoint {endpoint_id} back to the identity before change {plan['plan_id']}:", f"  - the running server shows the previous identity ({plan['recorded']['served_model_id']!r});"] + [f"  - {item}" for item in steps]:
            seams.say(line)
        question = "Restore the previous endpoint configuration and Fleet version? [y/N]" if mode != "keep" else "Restore the previous endpoint configuration? [y/N]"
    if steps or problems:
        if not qrun._yes(seams.ask(question)):
            facts.update(status="DECLINED", next=["Nothing was changed."])
            return 0, facts
    if restore_needed:
        _require_regular_config(config_path)
        try:
            _atomic_replace(config_path, backup.read_bytes(), config_path.stat())
        except OSError as exc:
            raise refuse("CONFIG_NOT_WRITTEN", "config/controller.json could not be restored.", f"{exc.strerror or type(exc).__name__}; the current file is untouched.",
                         f"check permissions on the config directory and run this again (the verified backup is {backup}).") from exc
        if _sha(config_path.read_bytes()) != plan["controller_config_digest_before"]:
            raise refuse("CONFIG_NOT_WRITTEN", "config/controller.json does not hold the restored content.", "Something changed it at the same time.", f"restore {backup} by hand and run this again.")
        seams.say("The previous endpoint configuration is restored (verified against its backup).")
    for change, profile_backup in profile_restores:
        profile_path = deployment_profile_dir(settings) / change["name"]
        try:
            _atomic_replace(profile_path, profile_backup.read_bytes(), profile_path.stat())
        except OSError as exc:
            raise refuse("PROFILE_NOT_WRITTEN", f"The deployment profile {change['name']} could not be restored.", f"{exc.strerror or type(exc).__name__}; the current file is untouched.",
                         f"check permissions and run this again (the verified backup is {profile_backup}).") from exc
        if _sha(profile_path.read_bytes()) != change["digest_before"]:
            raise refuse("PROFILE_NOT_WRITTEN", f"The deployment profile {change['name']} does not hold the restored content.", "Something changed it at the same time.",
                         f"restore {profile_backup} by hand and run this again.")
        seams.say(f"The deployment profile {change['name']} is restored (verified against its backup).")
    controller = seams.controller_factory(Settings.from_root(settings.root))
    activation: dict[str, Any] | None = None
    if mode == "activate" and not problems:
        activation = _reactivate_previous(controller, plan, actor=actor, reason=reason)
    elif mode == "activate":
        request = qrun.RunRequest(root=Path(settings.root), endpoint_id=endpoint_id, fleet_id=previous["fleet_id"], actor=actor, reason=f"requalify after rollback of {plan['plan_id']}",
                                  service_unit=unit, system_service=system_service or configured_system, actor_label=actor_label, telemetry_machine=machine, machine_service=mservice)
        try:
            status, summary = qrun.execute(request, seams.qualification)
        except qrun.QualificationRefusal as exc:
            facts.update(status="RESTORED_NOT_ACTIVATED", next=[f"The previous configuration is restored but the requalification was refused: {exc}", "Fix that, then run `model rollback` again; it continues from here."])
            return 1, facts
        if status != 0 or summary.get("result") != "PASS":
            facts.update(status="RESTORED_NOT_ACTIVATED", qualification=activation_summary(summary), next=["The previous configuration is restored but the requalification did not pass; nothing was activated. Fix the cause and run `model rollback` again."])
            return 1, facts
        activation = qrun.offer_activation(request, summary, seams.qualification, ask=seams.ask, say=seams.say)
        if activation["status"] != "ACTIVATED":
            facts.update(status="RESTORED_NOT_ACTIVATED", activation=activation, next=["The previous configuration is restored but Fleet " + previous["fleet_id"] + " is not active, so this endpoint cannot take work. Run `model rollback` again to continue."])
            return (1 if activation["status"] == "REFUSED" else 0), facts
    with controller.db.transaction() as connection:
        if _audit_exists(connection, EVENT_ROLLBACK, plan["plan_id"]) is None:
            controller.db.audit(connection, actor=actor, event_type=EVENT_ROLLBACK, reason=reason, controller_version=__version__, policy_version=POLICY_VERSION, correlation={"outcome_class": "SUCCEEDED"},
                                details={"plan_id": plan["plan_id"], "plan_digest": plan["plan_digest"], "endpoint_id": endpoint_id, "recorded": plan["observed"], "observed": plan["recorded"],
                                         "previous_fleet": {"fleet_id": manifest["fleet_id"], "manifest_digest": manifest["manifest_digest"]}, "next_fleet": previous, "mode": mode,
                                         "config_digest": plan["controller_config_digest_before"], "activation": None if activation is None else activation.get("event_id")})
    facts.update(status="ROLLED_BACK", activation=activation, **qrun.controller_state_report(controller, settings.root))
    return 0, facts


def _reactivate_previous(controller: Any, plan: dict[str, Any], *, actor: str, reason: str) -> dict[str, Any]:
    """The existing plan, confirm and activate path for the previous Fleet version with its own qualification snapshot (the y/N was the confirmation)."""
    previous = plan["fleet"]["previous"]
    with controller.db.transaction(immediate=False) as connection:
        activation = connection.execute("SELECT * FROM fleet_activation_events WHERE event_id=?", (previous["activation_event_id"],)).fetchone()
        refs = FleetLifecycle._activation_row_valid(activation)["qualification_snapshot"]
    base = f"rollback-{plan['plan_id']}"
    ids = {"FLEET_ACTIVATION": f"confirm-{base}"}

    def derive(confirmations: list[str]) -> dict[str, Any]:
        return controller.plan_fleet_activation(fleet_id=previous["fleet_id"], manifest_digest=previous["manifest_digest"], qualification_snapshot=refs, confirmation_ids=confirmations)

    drafted = derive(list(ids.values()))
    required = controller.fleet_required_confirmation_types(drafted)
    if set(required) != set(ids):
        ids = {kind: ids.get(kind) or f"confirm-{base}-{kind.lower().replace('_', '-')}" for kind in required}
        drafted = derive([ids[kind] for kind in required])
    directory = model_change_root(controller.settings) / plan["plan_id"]
    path = directory / "rollback-activation-plan.json"
    if not path.exists():
        _write_new(path, json.dumps(drafted, indent=2, sort_keys=True).encode("utf-8"))
    expires = _iso(datetime.now(UTC) + timedelta(hours=24))
    for kind in sorted(ids):
        controller.confirm_fleet_activation(plan=drafted, confirmation_id=ids[kind], confirmation_type=kind, expires_at=expires, actor=actor, reason=f"confirm {kind.lower()} for rollback {plan['plan_id']}")
    event = controller.activate_fleet(event_id=f"activate-{base}", plan=drafted, confirmation=drafted["plan_digest"], actor=actor, reason=f"{reason} (rollback {plan['plan_id']})"[:1000])
    return {"status": "ACTIVATED", "fleet_id": previous["fleet_id"], "event_id": f"activate-{base}", "event": event}
