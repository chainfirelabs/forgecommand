"""Bounded, local Workstation setup.

This deliberately small module is the setup trust boundary.  It imports no
controller/database/runtime code; inspection and planning are pure apart from
their explicitly selected, read-only filesystem and Git reads.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import shlex
import shutil
import secrets
import stat
import subprocess
import tomllib
import ctypes
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .environment_contracts import canonical_json_bytes, payload_sha256
from . import file_names as fn
from .config import DEFAULT_RUNTIME_DIR
from .errors import ConfigurationError

SETUP_VERSION = "1.0"
MAX_SETUP_BYTES = 262_144
_MODES = {"CLEAN", "IMPORT", "REPAIR"}
# A new profile (profile version 1.1) names no reviewer: the environment review adapter is OFF until an administrator configures one explicitly, so a fresh setup assumes no
# model and no tool.  Profile version 1.0 bound one particular external reviewer; a profile already on disk in that form (legacy persisted data) is still accepted when READ,
# so an existing installation, its manifests and its qualification records keep validating, and `setup inspect --profile <that file>` reproduces it exactly.
_WORKSTATION_REVIEW_ADAPTER = {"schema_version": "1.0", "enabled": False}
_LEGACY_REVIEW_ADAPTER_V1_0 = {
    "schema_version": "1.1", "enabled": True, "transport": "codex_cli",
    "capability_id": "codex-sol-reviewer", "endpoint_id": "codex-sol",
    "executable": "codex", "model": "gpt-5.6-sol",
    "reasoning_effort": "high", "timeout_seconds": 120,
}
_PROFILE_VERSIONS = {"1.0": _LEGACY_REVIEW_ADAPTER_V1_0, "1.1": _WORKSTATION_REVIEW_ADAPTER}
_MUTATIONS = {"WRITE_FILE"}
_JOURNAL_EVENTS = {
    "APPLY_STARTED", "MUTATION_INTENT", "BACKUP_DURABLE", "MUTATION_APPLIED",
    "APPLY_COMPLETE", "APPLY_ALREADY_COMPLETE", "ROLLBACK_INTENT",
    "ROLLBACK_APPLIED", "ROLLBACK_COMPLETE", "ROLLBACK_ALREADY_COMPLETE",
    "ROLLED_BACK", "ROLLBACK_INCOMPLETE", "SUPERSEDED_BY_RESET",
}
# A complete rollback, or a reset that removed what an apply record lists, ends that apply: the same plan may be applied again (the record stays as evidence).
_REAPPLY_EVENTS = {"ROLLBACK_COMPLETE", "ROLLBACK_ALREADY_COMPLETE", "ROLLED_BACK", "SUPERSEDED_BY_RESET"}
_KINDS = {
    "WorkstationDeploymentProfile",
    "WorkstationSetupInspection",
    "WorkstationSetupPlan",
    "WorkstationSetupApplyRecord",
}


_NO_PARENT = "managed parent does not exist"


def _error(message: str) -> ConfigurationError:
    return ConfigurationError("setup: " + message)


def _absolute(value: str | Path, label: str) -> Path:
    path = Path(value).expanduser()
    if not path.is_absolute():
        raise _error(f"{label} must be an absolute path")
    # normpath never traverses the filesystem.  Do not use resolve here: it
    # would hide a symlink before the no-follow checks below can reject it.
    return Path(os.path.normpath(str(path)))


def _inside(path: Path, root: Path, label: str) -> None:
    try:
        path.relative_to(root)
    except ValueError as exc:
        raise _error(f"{label} escapes its declared root") from exc


# Setup writes are deliberately descriptor based.  The paths in a plan are
# only names used to derive a component list; no mutation follows a pathname
# after that derivation.  This is important because the operator normally
# runs setup in a writable home directory where a parent can otherwise change
# between validation and rename.
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_NOTIFY_SEND = "/usr/bin/notify-send"


def _descriptor_flags() -> int:
    """The setup trust boundary is unavailable without kernel no-follow IO."""
    if not _NOFOLLOW or not _DIRECTORY:
        raise _error("platform lacks required descriptor-safe filesystem flags")
    return os.O_RDONLY | _DIRECTORY | _NOFOLLOW


def _split_relative(relative: str) -> list[str]:
    if not relative or relative.startswith("/"):
        raise _error("managed path must be relative to its retained root")
    parts = relative.split("/")
    if any(not part or part in {".", ".."} or "\x00" in part for part in parts):
        raise _error("unsafe managed path component")
    return parts


def _open_absolute_dir(path: Path, *, create: bool) -> int:
    """Open an absolute directory one no-follow component at a time.

    The returned descriptor is an authority handle and remains valid even if
    an ancestor is renamed after this function returns.
    """
    path = _absolute(path, "managed root")
    try:
        fd = os.open(path.anchor, _descriptor_flags())
    except OSError as exc:
        raise _error(f"cannot open managed root: {path}") from exc
    try:
        for part in path.parts[1:]:
            try:
                child = os.open(part, _descriptor_flags(), dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise _error(f"managed root does not exist: {path}")
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                try:
                    child = os.open(part, _descriptor_flags(), dir_fd=fd)
                except OSError as exc:
                    raise _error(f"cannot open managed root: {path}") from exc
            except OSError as exc:
                raise _error(f"cannot open managed root: {path}") from exc
            os.close(fd)
            fd = child
        return fd
    except Exception:
        os.close(fd)
        raise


def _open_absolute_parent(path: Path, label: str, *, missing_ok: bool) -> tuple[int, str] | None:
    """Retain the trusted parent of an explicit absolute leaf.

    This is the inspection counterpart to `_managed_parent`: every existing
    component is opened relative to the descriptor for its parent, with both
    directory and no-follow requirements.  In particular, no prior `stat`,
    `lstat`, `exists`, or pathname open authorizes the eventual file read.
    """
    path = _absolute(path, label)
    parts = path.parts[1:]
    if not parts:
        raise _error(f"{label} must name a file")
    try:
        fd = os.open(path.anchor, _descriptor_flags())
    except OSError as exc:
        raise _error(f"cannot open {label} parent") from exc
    try:
        for part in parts[:-1]:
            try:
                child = os.open(part, _descriptor_flags(), dir_fd=fd)
            except FileNotFoundError:
                if missing_ok:
                    os.close(fd)
                    return None
                raise _error(f"{label} does not exist")
            except OSError as exc:
                raise _error(f"cannot open {label} parent") from exc
            os.close(fd)
            fd = child
        return fd, parts[-1]
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _read_explicit(path: Path, label: str, *, missing_ok: bool) -> tuple[bytes | None, os.stat_result | None]:
    """Read one explicit regular file through its retained parent descriptor."""
    parent = _open_absolute_parent(path, label, missing_ok=missing_ok)
    if parent is None:
        return None, None
    fd, name = parent
    try:
        return _read_at(fd, name, label)
    finally:
        os.close(fd)


def _notification_backend_fact() -> dict[str, str]:
    """A no-follow metadata observation; setup never executes this binary."""
    try:
        fd = os.open(_NOTIFY_SEND, os.O_RDONLY | os.O_CLOEXEC | _NOFOLLOW | _NONBLOCK)
    except OSError:
        return {"path": _NOTIFY_SEND, "status": "UNAVAILABLE"}
    try:
        info = os.fstat(fd)
        available = stat.S_ISREG(info.st_mode) and info.st_uid == 0 and bool(info.st_mode & stat.S_IXUSR) and not bool(info.st_mode & 0o022)
        return {"path": _NOTIFY_SEND, "status": "AVAILABLE" if available else "UNAVAILABLE"}
    finally:
        os.close(fd)


def _observe_explicit_dir(path: Path, label: str) -> bool:
    """Validate an explicitly selected directory without creating it."""
    try:
        fd = _open_absolute_dir(path, create=False)
    except ConfigurationError as exc:
        if str(exc).endswith(f"does not exist: {path}"):
            return False
        raise
    os.close(fd)
    return True


def _walk_dir(root_fd: int, components: list[str], *, create: bool) -> int:
    fd = os.dup(root_fd)
    try:
        for part in components:
            try:
                child = os.open(part, _descriptor_flags(), dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise _error(_NO_PARENT)
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(part, _descriptor_flags(), dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except Exception:
        os.close(fd)
        raise


def _read_at(parent_fd: int, name: str, label: str) -> tuple[bytes | None, os.stat_result | None]:
    try:
        # Open nonblocking before fstat so an explicitly selected FIFO cannot
        # hold inspection hostage while it is being rejected as non-regular.
        fd = os.open(name, os.O_RDONLY | _NOFOLLOW | _NONBLOCK, dir_fd=parent_fd)
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        raise _error(f"cannot open {label}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_SETUP_BYTES:
            raise _error(f"{label} is not a bounded regular file")
        chunks: list[bytes] = []
        left = MAX_SETUP_BYTES + 1
        while left:
            chunk = os.read(fd, left)
            if not chunk:
                break
            chunks.append(chunk); left -= len(chunk)
        data = b"".join(chunks)
        if len(data) > MAX_SETUP_BYTES:
            raise _error(f"{label} exceeds byte bound")
        return data, info
    finally:
        os.close(fd)


def _same_file(info: os.stat_result | None, expected: os.stat_result | None) -> bool:
    return info is not None and expected is not None and (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_size, info.st_mtime_ns) == (expected.st_dev, expected.st_ino, expected.st_uid, expected.st_mode, expected.st_size, expected.st_mtime_ns)


def _write_all(fd: int, data: bytes) -> None:
    offset = 0
    while offset < len(data):
        count = os.write(fd, data[offset:])
        if count <= 0:
            raise OSError("short setup write")
        offset += count
    os.fsync(fd)


def _stage(parent_fd: int, data: bytes, *, mode: int = 0o600) -> str:
    name = ".setup-stage-" + secrets.token_hex(16)
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, mode, dir_fd=parent_fd)
    try:
        _write_all(fd, data)
    finally:
        os.close(fd)
    return name


def _replace_checked(parent_fd: int, name: str, data: bytes, expected: bytes | None, expected_info: os.stat_result | None, *, mode: int = 0o600) -> None:
    """Install data only if the final target is still exactly the read target.

    New leaves are installed with link(2), which is no-replace. Existing
    leaves use renameat2 exchange and verify the displaced inode before
    deleting it.  A late replacement is exchanged back and raises, leaving
    the interloper intact; there is no check-then-overwrite fallback.
    """
    stage = _stage(parent_fd, data, mode=mode)
    try:
        current, current_info = _read_at(parent_fd, name, "managed target")
        if expected is None:
            if current is not None:
                raise _error("a file this plan was going to create appeared after the plan was made, so setup stopped without replacing it (the file is left as it is). Setup puts back anything it had already written for this plan and reports it. Make a new plan: run `forgecommand setup wizard --resume` (or `forgecommand setup inspect`, then `forgecommand setup plan`, then `forgecommand setup apply`, yourself) so the plan sees the file that is there now")
            try:
                os.link(stage, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd, follow_symlinks=False)
            except FileExistsError as exc:
                raise _error("a file this plan was going to create appeared after the plan was made, so setup stopped without replacing it (the file is left as it is). Setup puts back anything it had already written for this plan and reports it. Make a new plan: run `forgecommand setup wizard --resume` (or `forgecommand setup inspect`, then `forgecommand setup plan`, then `forgecommand setup apply`, yourself) so the plan sees the file that is there now") from exc
            os.unlink(stage, dir_fd=parent_fd); stage = ""
            os.fsync(parent_fd)
            return
        if current != expected or not _same_file(current_info, expected_info):
            raise _error("a file this plan was going to change was edited after the plan was made, so setup stopped without overwriting your edit (the file is left as it is). Setup puts back anything it had already written for this plan and reports it. Make a new plan: run `forgecommand setup wizard --resume` (or `forgecommand setup inspect`, then `forgecommand setup plan`, then `forgecommand setup apply`, yourself) so the plan starts from the file as it is now")
        try:
            renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
        except AttributeError as exc:
            raise _error("safe atomic replacement is unavailable") from exc
        renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        renameat2.restype = ctypes.c_int
        # RENAME_EXCHANGE: retaining the displaced leaf lets us authenticate
        # the final race boundary before either side is removed.
        if renameat2(parent_fd, stage.encode(), parent_fd, name.encode(), 2) != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
        displaced, displaced_info = _read_at(parent_fd, stage, "displaced target")
        if displaced != expected or not _same_file(displaced_info, expected_info):
            if renameat2(parent_fd, stage.encode(), parent_fd, name.encode(), 2) != 0:
                raise _error("late target race could not be restored")
            os.fsync(parent_fd)
            raise _error("a file this plan was going to change was edited after the plan was made, so setup stopped without overwriting your edit (the file is left as it is). Setup puts back anything it had already written for this plan and reports it. Make a new plan: run `forgecommand setup wizard --resume` (or `forgecommand setup inspect`, then `forgecommand setup plan`, then `forgecommand setup apply`, yourself) so the plan starts from the file as it is now")
        os.unlink(stage, dir_fd=parent_fd); stage = ""
        os.fsync(parent_fd)
    finally:
        if stage:
            try:
                os.unlink(stage, dir_fd=parent_fd)
                os.fsync(parent_fd)
            except FileNotFoundError:
                pass


def _json(value: Any, kind: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _error(f"{kind} must be an object")
    return value


def envelope(kind: str, object_id: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    if kind not in _KINDS or not isinstance(object_id, str) or not object_id:
        raise _error("invalid canonical setup envelope")
    body = dict(payload)
    return {"schema_version": SETUP_VERSION, "object_id": object_id, "payload": body,
            "payload_sha256": payload_sha256(body)}


def validate_envelope(value: Any, kind: str) -> dict[str, Any]:
    body = _json(value, kind)
    if set(body) != {"schema_version", "object_id", "payload", "payload_sha256"}:
        raise _error(f"{kind} envelope fields are exact")
    version = body["schema_version"]
    if not isinstance(version, str) or version.split(".", 1)[0] != "1":
        raise _error(f"unsupported future {kind} schema")
    if version != SETUP_VERSION or not isinstance(body["object_id"], str) or not body["object_id"]:
        raise _error(f"invalid {kind} envelope")
    if not isinstance(body["payload"], dict) or body["payload_sha256"] != payload_sha256(body["payload"]):
        raise _error(f"invalid {kind} payload digest")
    return body


ROOT_ENVIRONMENT_VARIABLE = "FORGECOMMAND_ROOT"
PRODUCT_DIRECTORY = "forgecommand"
SETUP_STATE_DIRECTORY = "forgecommand-setup"


def _state_home(env: Mapping[str, str]) -> Path:
    """``$XDG_STATE_HOME`` when it is an absolute path (as the XDG specification requires), else ``~/.local/state``."""
    home = _absolute(env.get("HOME", str(Path.home())), "HOME")
    configured = env.get("XDG_STATE_HOME")
    if configured and Path(configured).expanduser().is_absolute():
        return _absolute(configured, "XDG_STATE_HOME")
    return home / ".local" / "state"


def default_controller_root(env: Mapping[str, str] | None = None) -> Path:
    """The installed controller root: ``$XDG_STATE_HOME/forgecommand`` or ``~/.local/state/forgecommand``."""
    return _state_home(os.environ if env is None else env) / PRODUCT_DIRECTORY


CONTAINER_ENVIRONMENT_VARIABLE = "FORGECOMMAND_CONTAINER"
CONTAINER_SETUP_STATE_DIRECTORY = "setup-state"


COMPOSE_PROJECT_VARIABLE = "FORGECOMMAND_COMPOSE_PROJECT"
_DEFAULT_COMPOSE_PROJECT = "forgecommand"
WORKER_LISTEN_VARIABLE = "FORGECOMMAND_WORKER_LISTEN"
AGENT_PROGRAM_VARIABLE = "FORGECOMMAND_AGENT_PROGRAM"
WORKER_ADDRESS_VARIABLE = "FORGECOMMAND_WORKER_ADDRESS"
_COMPOSE_PROJECT_NAME = re.compile(r"[a-z0-9][a-z0-9_-]*")


def host_compose_command(env: Mapping[str, str] | None = None) -> str:
    """FC-41.3a2 (r1-S4): the ``docker compose`` prefix of every command printed for the person at the host.

    FC-COMPOSE-ENV: it is plain ``docker compose``, with no ``-p`` and no ``-f``.  Compose with any ``-f`` ignores the repository-root ``.env`` that
    ``sh deploy/compose/settings.sh apply`` writes (COMPOSE_FILE, COMPOSE_PROJECT_NAME, image, listener, agent program), so the project and the files come from that
    ``.env`` and a printed command can never silently drop a setting.  ``env`` is accepted so callers keep one signature.
    """
    del env
    return "docker compose"


KUBERNETES_ENVIRONMENT_VARIABLE = "FORGECOMMAND_KUBERNETES"
KUBERNETES_HOST_RESUME_COMMAND = "forgecommand setup kubernetes --resume"


def host_resume_command(env: Mapping[str, str] | None = None) -> str:
    """The host command that continues the wizard inside the running container.

    FC-41.4 (D3, r1-S2): in the Kubernetes install (``kubernetes_mode``) it is one plain sentence naming the host half of the setup, and no ``kubectl``, ``helm``,
    ``docker`` or ``systemctl`` text: the host half decides the exact command itself from the one named action the wizard recorded, so pod output never supplies argv.
    """
    if kubernetes_mode(env):
        return f"on your machine run `{KUBERNETES_HOST_RESUME_COMMAND}`"
    return f"{host_compose_command(env)} exec forgecommand forgecommand setup wizard --resume"


def kubernetes_mode(env: Mapping[str, str] | None = None) -> bool:
    """FC-41.4 (D3): True only when ``FORGECOMMAND_KUBERNETES`` is exactly ``1``, which the Helm chart's StatefulSet sets in the controller pod.

    The same rule as ``container_mode``: one explicit signal, nothing read from the machine.  The pod also sets ``FORGECOMMAND_CONTAINER=1`` (it runs the image), so wherever a
    host command would be printed this is asked first and wins; unset, empty, ``true`` or any other value leaves container mode and the ordinary install exactly as before.
    """
    return (os.environ if env is None else env).get(KUBERNETES_ENVIRONMENT_VARIABLE) == "1"


def container_mode(env: Mapping[str, str] | None = None) -> bool:
    """FC-41.3a1 (D2): True only when ``FORGECOMMAND_CONTAINER`` is exactly ``1``, which the controller image's Dockerfile sets.

    One explicit signal and nothing else: no ``/.dockerenv``, no cgroup file, no hostname is read, so a machine that is not the image never
    changes behaviour by accident.  Unset, empty, ``true`` or any other value means the ordinary install, exactly as before.
    """
    return (os.environ if env is None else env).get(CONTAINER_ENVIRONMENT_VARIABLE) == "1"


def default_setup_state_root(env: Mapping[str, str] | None = None) -> Path:
    """Setup evidence and the desktop-notification cursor: ``$XDG_STATE_HOME/forgecommand-setup``.

    In container mode (D3) it is ``$FORGECOMMAND_ROOT/setup-state`` instead, on the state volume, so the resume record survives a restart of
    the container (the image's ``HOME`` is a temporary directory that is lost).  This only works out the path; the wizard creates the folder
    with mode 0700 when it first saves its record.  A container with no absolute ``FORGECOMMAND_ROOT`` is refused, never guessed.
    """
    env = os.environ if env is None else env
    if container_mode(env):
        configured = env.get(ROOT_ENVIRONMENT_VARIABLE)
        if not configured:
            raise _error(f"{ROOT_ENVIRONMENT_VARIABLE} must be set to the state volume's folder in a container")
        return _absolute(configured, ROOT_ENVIRONMENT_VARIABLE) / CONTAINER_SETUP_STATE_DIRECTORY
    return _state_home(env) / SETUP_STATE_DIRECTORY


def xdg_paths(env: Mapping[str, str] | None = None) -> tuple[Path, Path]:
    """Default setup ``(config_root, state_root)``.

    The controller reads ``<root>/config``, so the configuration directory is the child of the controller root
    (``$FORGECOMMAND_ROOT`` when set, else the installed default).  Setup evidence and the desktop-notification
    cursor live beside it in ``forgecommand-setup``.
    """
    env = os.environ if env is None else env
    configured = env.get(ROOT_ENVIRONMENT_VARIABLE)
    root = _absolute(configured, ROOT_ENVIRONMENT_VARIABLE) if configured else default_controller_root(env)
    return root / "config", default_setup_state_root(env)


PROFILE_ID = "forgecommand-workstation"
LAUNCHER_TEMPLATE_ID = "forgecommand-user-launcher-v1"
UNIT_TEMPLATE_ID = "forgecommand-user-unit-v1"
# The unit template's digest in profiles stored before the unit gained its restart policy; such a profile still validates (its recorded plans can be re-planned).
_EARLIER_UNIT_TEMPLATE_SHA256 = {"be105929f19cc164b48812bea4de5e9f44b2faefce4f05c3430eb82d9541b4b2"}
LAUNCHER_NAME = "forgecommand"
UNIT_NAME = "forgecommand-workstation.service"


def default_artifact_paths(home: Path, unit_base: Path) -> tuple[Path, Path]:
    """Default launcher and unit paths: ``~/.local/bin/forgecommand`` and ``forgecommand-workstation.service``."""
    return home / ".local/bin" / LAUNCHER_NAME, unit_base / UNIT_NAME


def service_artifact_paths(env: Mapping[str, str] | None = None) -> tuple[Path, Path]:
    """The ``(launcher, unit)`` paths a setup with no path overrides writes to, from ``HOME`` and ``XDG_CONFIG_HOME`` (the ones ``setup inspect`` records)."""
    source_env = os.environ if env is None else env
    home = _absolute(source_env.get("HOME", str(Path.home())), "HOME")
    unit_base = _absolute(source_env.get("XDG_CONFIG_HOME") or str(home / ".config"), "XDG_CONFIG_HOME") / "systemd/user"
    return default_artifact_paths(home, unit_base)


def deployment_profile(*, profile_id: str = PROFILE_ID, **_ignored: object) -> dict[str, Any]:
    """Return the portable profile.  Host facts deliberately do not belong here."""
    payload: dict[str, Any] = {
        "kind": "WorkstationDeploymentProfile", "profile_id": profile_id,
        "distribution": "WORKSTATION", "platform": "LINUX", "service_manager": "systemd",
        "unit_scope": "USER", "supported_schema_versions": ["1.0"], "rollout_mode": "SHADOW",
        "loopback_host": "127.0.0.1", "loopback_port": 8765,
        "template_ids": {"launcher": LAUNCHER_TEMPLATE_ID, "unit": UNIT_TEMPLATE_ID},
        "template_sha256": {"launcher": "2e78df6371311135875e547a27d0eda6fe63410a0545836ff53c6a29e1787f10", "unit": "31a7115f777ddaf41726b5737c07d0c39fec85c4c546042ebe33861361274f48"},
        "resource_ids": {"launcher": LAUNCHER_TEMPLATE_ID, "unit": UNIT_TEMPLATE_ID},
        "resource_sha256": {"launcher": "2e78df6371311135875e547a27d0eda6fe63410a0545836ff53c6a29e1787f10", "unit": "31a7115f777ddaf41726b5737c07d0c39fec85c4c546042ebe33861361274f48"},
        "compatibility": {"schema_version": "1.0", "profile_version": "1.1", "min_conductor_version": "0.1.0", "api_version": "1.0"},
        # No reviewer is assumed (the adapter is off); configure one explicitly in controller.json.  A reviewer never enters the worker capability registry or receives task authority.
        "environment_review_adapter": dict(_WORKSTATION_REVIEW_ADAPTER),
        "target_roles": ["controller_config", "repository_registry", "policy", "retry_policy", "deployment_profile", "user_launcher", "user_unit"],
        "modes": ["CLEAN", "IMPORT", "REPAIR"], "replacement_policy": "BACKUP_AND_REPLACE",
        "deferred_capabilities": ["endpoint_activation", "qualification", "service_activation", "model_runtime", "package_installation"],
    }
    return envelope("WorkstationDeploymentProfile", profile_id, payload)


def _profile(value: Any) -> dict[str, Any]:
    env = validate_envelope(value, "WorkstationDeploymentProfile")
    p = env["payload"]
    expected = {"kind", "profile_id", "distribution", "platform", "service_manager", "unit_scope", "supported_schema_versions", "rollout_mode", "loopback_host", "loopback_port", "template_ids", "template_sha256", "resource_ids", "resource_sha256", "compatibility", "environment_review_adapter", "target_roles", "modes", "replacement_policy", "deferred_capabilities"}
    if set(p) != expected or p["kind"] != "WorkstationDeploymentProfile" or p["profile_id"] != env["object_id"]:
        raise _error("invalid deployment profile payload")
    if env["object_id"] != PROFILE_ID or p["profile_id"] != PROFILE_ID:
        raise _error("deployment profile id is fixed")
    if (p["distribution"], p["platform"], p["service_manager"], p["unit_scope"], p["rollout_mode"]) != ("WORKSTATION", "LINUX", "systemd", "USER", "SHADOW"):
        raise _error("invalid portable Workstation profile")
    if p["loopback_host"] != "127.0.0.1" or p["loopback_port"] != 8765:
        raise _error("Workstation ForgeCommand is loopback-only, and the profile's own dashboard port is the default 8765; choose another with `forgecommand setup inspect --dashboard-port PORT`, not in the profile")
    version = p["compatibility"].get("profile_version") if isinstance(p.get("compatibility"), dict) else None
    if version not in _PROFILE_VERSIONS or p["environment_review_adapter"] != _PROFILE_VERSIONS[version]:
        raise _error("invalid Workstation environment review adapter")
    if p["supported_schema_versions"] != ["1.0"] or p["modes"] != ["CLEAN", "IMPORT", "REPAIR"] or p["replacement_policy"] != "BACKUP_AND_REPLACE":
        raise _error("invalid deployment profile version or modes")
    if (not isinstance(p["template_ids"], dict)
            or set(p["template_ids"]) != {"launcher", "unit"}
            or any(not isinstance(v, str) or not v or len(v) > 128 or any(c.isspace() for c in v)
                   for v in p["template_ids"].values())):
        raise _error("invalid deployment template IDs")
    for field in ("template_sha256", "resource_sha256"):
        values = p[field]
        if not isinstance(values, dict) or set(values) != set(p["template_ids"] if field == "template_sha256" else p["resource_ids"]):
            raise _error("invalid deployment resource digests")
        if any(not isinstance(v, str) or len(v) != 64 or any(c not in "0123456789abcdef" for c in v) for v in values.values()):
            raise _error("invalid deployment resource digest")
    if (not isinstance(p["resource_ids"], dict) or set(p["resource_ids"]) != {"launcher", "unit"}
            or any(not isinstance(v, str) or not v or len(v) > 128 or any(c.isspace() for c in v) for v in p["resource_ids"].values())):
        raise _error("invalid deployment resource IDs")
    if p["template_ids"] != {"launcher": LAUNCHER_TEMPLATE_ID, "unit": UNIT_TEMPLATE_ID} or p["resource_ids"] != p["template_ids"]:
        raise _error("deployment template and resource IDs are fixed")
    template_root = Path(__file__).parent / "templates"
    expected_bytes = {"launcher": template_root / "forgecommand-workstation.launcher.in", "unit": template_root / "forgecommand-workstation.service.in"}
    for key, path in expected_bytes.items():
        try:
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError as exc:
            raise _error("packaged deployment template is unavailable") from exc
        accepted = {actual} | (_EARLIER_UNIT_TEMPLATE_SHA256 if key == "unit" else set())   # a profile an earlier release stored names the unit it was made with
        if p["template_sha256"][key] not in accepted or p["resource_sha256"][key] not in accepted:
            raise _error("deployment resource attestation does not match packaged bytes")
    compatibility = p["compatibility"]
    if (not isinstance(compatibility, dict) or set(compatibility) != {"schema_version", "profile_version", "min_conductor_version", "api_version"}
            or compatibility not in ({"schema_version": "1.0", "profile_version": version, "min_conductor_version": "0.1.0", "api_version": "1.0"} for version in _PROFILE_VERSIONS)):
        raise _error("invalid deployment compatibility metadata")
    if (not isinstance(p["target_roles"], list) or len(p["target_roles"]) != 7
            or len(set(p["target_roles"])) != 7
            or any(not isinstance(v, str) or not v or len(v) > 64 for v in p["target_roles"])):
        raise _error("invalid deployment target roles")
    if (not isinstance(p["deferred_capabilities"], list) or len(p["deferred_capabilities"]) != 5
            or len(set(p["deferred_capabilities"])) != 5
            or any(not isinstance(v, str) or not v or len(v) > 64 for v in p["deferred_capabilities"])):
        raise _error("invalid deferred capabilities")
    return env


def checkout_git_state(checkout: Path) -> dict[str, Any]:
    # Retain the explicitly selected checkout and give Git only that stable
    # descriptor path.  A rename/symlink replacement of the pathname after
    # this point cannot retarget Git's observation.
    try:
        checkout_fd = _open_absolute_dir(checkout, create=False)
    except ConfigurationError as exc:
        raise _error("repository root is not a directory") from exc
    executable = shutil.which("git")
    if executable is None or not Path(executable).is_absolute():
        os.close(checkout_fd)
        raise _error("Git executable is unavailable")
    command_env = {"PATH": str(Path(executable).parent), "LANG": "C", "LC_ALL": "C",
                   "GIT_OPTIONAL_LOCKS": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                   "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/false",
                   "GIT_CONFIG_COUNT": "5", "GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "false",
                   "GIT_CONFIG_KEY_1": "core.hooksPath", "GIT_CONFIG_VALUE_1": "/dev/null",
                   "GIT_CONFIG_KEY_2": "core.attributesFile", "GIT_CONFIG_VALUE_2": "/dev/null",
                   "GIT_CONFIG_KEY_3": "credential.helper", "GIT_CONFIG_VALUE_3": "",
                   "GIT_CONFIG_KEY_4": "filter.lfs.process", "GIT_CONFIG_VALUE_4": ""}
    def run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([str(Path(executable)), "-C", f"/proc/self/fd/{checkout_fd}", *args], check=False,
            text=True, capture_output=True, timeout=5, env=command_env, pass_fds=(checkout_fd,))
    try:
        head = run("rev-parse", "HEAD")
        sha = head.stdout.strip()
        if head.returncode or len(sha) not in (40, 64) or any(c not in "0123456789abcdef" for c in sha):
            raise _error(f"repository has no exact HEAD: {checkout}")
        ref = run("symbolic-ref", "--quiet", "HEAD")
        # Never hide untracked paths: environment preparation treats every
        # worktree change as evidence that the immutable checkout fact is stale.
        status = run("status", "--porcelain=v1", "--untracked-files=normal")
        if status.returncode:
            raise _error(f"cannot read repository status: {checkout}")
        return {"path": str(checkout), "head_sha": sha, "head_ref": ref.stdout.strip() if not ref.returncode else None,
                "dirty": bool(status.stdout.strip())}
    finally:
        os.close(checkout_fd)


_API_LISTEN = re.compile(r"^(127\.0\.0\.1|\[::1\]):([0-9]{1,5})$")
# Kept identical to service._ORIGIN (this module imports no controller code); a test asserts the two agree.
_API_ORIGIN = re.compile(r"^https?://(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?$")
MAX_API_ORIGINS = 16


def validate_api_listen(value: object, *, web_tls: object = None) -> str:
    """The authenticated listener stays on this host: a proxy on the private network sits in front of it.  Only when the controller serves https itself (``web_tls`` mode ``own``, FC-WEB-HTTPS)
    may it bind one specific private or link-local address of this machine instead, because then the listener is TLS or does not exist; plain HTTP never leaves this machine on a host install."""
    text = value.strip() if isinstance(value, str) else ""
    match = _API_LISTEN.fullmatch(text)
    if match is None and web_tls == "own":
        host, _, port_text = text.rpartition(":")
        try:
            address = ipaddress.ip_address(host[1:-1] if host.startswith("[") and host.endswith("]") else host)
        except ValueError:
            address = None
        if (address is not None and port_text.isdigit() and not (isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None)
                and not address.is_unspecified and not address.is_multicast and not address.is_global and not address.is_reserved
                and (address.version == 4 or host.startswith("[")) and 1 <= int(port_text) <= 65535 and int(port_text) != 8765):
            return text
    if match is None or not 1 <= int(match.group(2)) <= 65535 or int(match.group(2)) == 8765:
        raise _error(f"api_listen {str(value)[:80]!r} was refused: the authenticated listener must bind this machine only, as 127.0.0.1:PORT or [::1]:PORT "
                     "with a port other than 8765 (the read-only port), because a proxy on the private network sits in front of it. "
                     "Choose a loopback address, for example 127.0.0.1:8766. (A private address of this machine is accepted only when the controller serves https itself: "
                     "controller.json web_tls mode own.)")
    return text


def normalize_api_origin(origin: object) -> str:
    """One browser origin in the form a browser sends it (lowercase scheme and host, no default port), or a refusal.  The one check the setter, the settings load and ``serve`` share.
    Refused: ``*``, ``null``, any scheme but http or https, credentials, a path (even ``/``), a query, a fragment, an empty host, a port above 65535."""
    head, separator, tail = origin.partition("://") if isinstance(origin, str) else ("", "", "")
    if not isinstance(origin, str) or origin in {"null", "*"} or not _API_ORIGIN.fullmatch(head.lower() + separator + tail) or len(origin) > 255:
        raise _error(f"api_allow_origins entry {str(origin)[:80]!r} is not an origin. Use exactly scheme://host[:port], for example "
                     "http://controller.example.lan or https://ops.example.internal; wildcards, 'null', paths and credentials are refused")
    scheme, rest = head.lower(), tail.lower()
    host, port = (rest.rsplit(":", 1) if ":" in rest and not rest.endswith("]") else (rest, ""))
    if port and (not 1 <= int(port) <= 65535):
        raise _error(f"api_allow_origins entry {origin[:80]!r} has a port outside 1 to 65535. Use scheme://host[:port] with a real port")
    if port and port == {"http": "80", "https": "443"}[scheme]:
        port = ""
    return f"{scheme}://{host}" + (f":{port}" if port else "")


_ORIGIN_TAIL = re.compile(r"(https?://[^/?#]*)([/?#].*)", re.IGNORECASE | re.DOTALL)


def typed_origin(text: object) -> tuple[str, bool]:
    """One dashboard address as a person types it, as (the browser form, whether a trailing slash was taken off), or a refusal.  A browser shows the address with
    a final ``/``; exactly one, with nothing after it, is taken off.  Any other path, query or fragment is refused by naming the part to remove and the form to type.
    Only the places where a person types an address use this; what is saved, loaded and served still goes through ``normalize_api_origin`` alone."""
    typed = text.strip() if isinstance(text, str) else ""
    head, separator, rest = typed.partition("://")
    slash = bool(separator) and rest.endswith("/") and not any(mark in rest[:-1] for mark in "/?#")
    try:
        return normalize_api_origin(typed[:-1] if slash else typed), slash
    except ConfigurationError:
        found = _ORIGIN_TAIL.fullmatch(typed)
        if found is not None:
            try:
                corrected = normalize_api_origin(found.group(1))
            except ConfigurationError:
                corrected = None
            if corrected is not None:
                raise _error(f"api_allow_origins entry {typed[:80]!r} is refused. Remove {found.group(2)[:60]}: type {corrected}") from None
        return normalize_api_origin(typed), False


def validate_api_allow_origins(value: object) -> list[str]:
    """The list as the browser form of each entry; more than ``MAX_API_ORIGINS`` or a repeat is refused."""
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise _error("api_allow_origins must be a list of origins such as https://ops.example.internal")
    origins = list(value)
    if len(origins) > MAX_API_ORIGINS:
        raise _error(f"api_allow_origins lists more than {MAX_API_ORIGINS} origins; keep only the browser origins that need the dashboard")
    checked = [normalize_api_origin(origin) for origin in origins]
    if len(set(checked)) != len(checked):
        raise _error("api_allow_origins lists the same origin twice")
    return checked


MAX_TRUSTED_PROXIES = 32


def normalize_trusted_proxy(entry: object) -> str:
    """One trusted-proxy entry: an IPv4 or IPv6 address, or a network in CIDR form, or a refusal.  The one check the setter and the settings load share.
    Refused: a hostname, an empty or malformed value, and a network that holds every address (0.0.0.0/0 or ::/0)."""
    import ipaddress
    text = entry.strip() if isinstance(entry, str) else ""
    hint = "Give an address or a network such as 192.0.2.10, 192.0.2.0/24 or 2001:db8::/32 (not a name)."
    if not text or len(text) > 64:
        raise _error(f"trusted_proxies entry {str(entry)[:80]!r} is empty or too long. {hint}")
    try:
        if "/" in text:
            network = ipaddress.ip_network(text, strict=False)
            if network.prefixlen == 0:
                raise _error(f"trusted_proxies entry {text!r} would trust every address, which defeats the check. Name only the gateway or Ingress network, for example 192.0.2.0/24")
            return str(network)
        return str(ipaddress.ip_address(text))
    except ValueError:
        raise _error(f"trusted_proxies entry {text[:80]!r} is not an IP address or network. {hint}") from None


def validate_trusted_proxies(value: object) -> list[str]:
    """The list in its normal form; more than ``MAX_TRUSTED_PROXIES`` or a repeat is refused."""
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise _error("trusted_proxies must be a list of addresses or networks such as 192.0.2.0/24")
    if len(value) > MAX_TRUSTED_PROXIES:
        raise _error(f"trusted_proxies lists more than {MAX_TRUSTED_PROXIES} entries; keep only the gateways that forward to the controller")
    checked = [normalize_trusted_proxy(item) for item in value]
    if len(set(checked)) != len(checked):
        raise _error("trusted_proxies lists the same entry twice")
    return checked


def _web_tls_mode(config_root: Path) -> str | None:
    """``own`` when controller.json under ``config_root`` turns the web address on, else None (an absent, unreadable or any other value is off: a plain refusal follows for a non-loopback address)."""
    try:
        data, _ = _read_explicit(_target(config_root, "controller.json"), "controller.json", missing_ok=True)
        body = json.loads(data.decode("utf-8")) if data else None
    except (ConfigurationError, OSError, ValueError):
        return None
    setting = body.get("web_tls") if isinstance(body, dict) else None
    return "own" if isinstance(setting, dict) and setting.get("mode") == "own" else None


DEFAULT_DASHBOARD_PORT = 8765


def validate_dashboard_port(value: object, *others: object) -> int:
    """The port of the service's loopback dashboard: a whole number from 1024 to 65535 (an unprivileged port) that no other listener of the same service names."""
    if isinstance(value, bool) or not isinstance(value, int) or not 1024 <= value <= 65535:
        named = {other.rpartition(":")[2] for other in others if isinstance(other, str)}
        example = next(port for port in range(8800, 8900) if str(port) not in named)      # never a port another listener of the service names
        raise _error(f"the dashboard port {str(value)[:40]!r} was refused: give a whole number from 1024 to 65535, for example `--dashboard-port {example}`")
    for other in others:
        if isinstance(other, str) and other.rpartition(":")[2] == str(value):
            raise _error(f"the dashboard port {value} was refused: another listener of this service already uses {other}. Choose a different dashboard port")
    return value


def _port_is_busy(port: int) -> bool:
    """True when something already holds the loopback port (a bind that fails with 'address in use'; nothing connects to it, so nothing it serves is touched)."""
    import errno
    import socket
    try:
        socket.create_server(("127.0.0.1", port)).close()      # (reuses the address, so a port only lingering after a stop is free)
    except OSError as exc:
        return exc.errno == errno.EADDRINUSE
    return False


def port_is_busy(port: int) -> bool:
    """``_port_is_busy`` under the name the listener commands use."""
    return _port_is_busy(port)


def _free_dashboard_port(refused: int, *others: object) -> int | None:
    """Issues row 151: a port to suggest after ``refused`` was refused as busy: from 8800 up, never ``refused``, the default port, a port another listener of the
    service names, or a port in use now.  None when none of the ports tried is free."""
    named = {other.rpartition(":")[2] for other in others if isinstance(other, str)}
    for candidate in range(8800, 8832):
        if candidate not in (refused, DEFAULT_DASHBOARD_PORT) and str(candidate) not in named and not _port_is_busy(candidate):
            return candidate
    return None


def _unit_already_names_port(unit: Path, port: int) -> bool:
    """True when the service's own unit already serves this port, so a listener on it is the service itself (a resume or an upgrade)."""
    try:
        return f"--port {port} " in unit.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return False


def _dashboard_port_input(dashboard_port: object, api_listen: object, worker_listen: object, unit: Path | None = None) -> dict[str, Any]:
    """Optional dashboard-port input.  The default port adds no key, so older inspections, plans and unit digests do not change."""
    if dashboard_port is None:
        return {}
    port = validate_dashboard_port(dashboard_port, api_listen, worker_listen)
    if unit is not None and _port_is_busy(port) and not _unit_already_names_port(unit, port):
        free = _free_dashboard_port(port, api_listen, worker_listen)
        raise _error(f"the dashboard port {port} was refused: it is already in use by another program on this machine, so the service could not start on it. "
                     + (f"Choose a different dashboard port, for example `--dashboard-port {free}`" if free is not None else
                        "Choose a free dashboard port from 1024 to 65535; none of the ports setup tried was free"))
    return {} if port == DEFAULT_DASHBOARD_PORT else {"dashboard_port": port}


web_tls_mode = _web_tls_mode     # for ``setup api-listener``, which checks an address the way inspect will
absolute_path = _absolute        # for ``setup inspect``, which reads the configuration folder it was given
read_explicit = _read_explicit   # for ``setup inspect``, which reads the controller configuration


def _api_inputs(api_listen: object, api_allow_origins: object, web_tls: str | None = None) -> dict[str, Any]:
    """Optional authenticated-listener inputs.  Absent values add no key, so older inspections and plans keep their digests."""
    extra: dict[str, Any] = {}
    origins = [] if api_allow_origins is None else validate_api_allow_origins(api_allow_origins)
    if api_listen is None or api_listen == "":
        if origins:
            raise _error("api_allow_origins needs api_listen: origins only matter when the authenticated listener is enabled. "
                         "Add --api-listen 127.0.0.1:8766, or remove the origins")
        return extra
    extra["api_listen"] = validate_api_listen(api_listen, web_tls=web_tls)
    if web_tls == "own":
        extra["web_tls"] = "own"       # recorded only when the setting is on, so an install without it keeps every plan digest
    if origins:
        extra["api_allow_origins"] = origins
    return extra


_WORKER_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._:-]{0,251}[A-Za-z0-9])?")


def validate_worker_inputs(worker_listen: object, worker_names: object, worker_allow_unspecified: object) -> dict[str, Any]:
    """Optional worker-listener inputs (FC-44e): the address the controller listens on for enrolled machines, and the names its certificate carries.
    Absent values add no key, so older inspections, plans and unit digests do not change."""
    from .errors import ConductorError
    from .worker_listener import parse_worker_listen
    names = [] if worker_names is None else list(worker_names)
    if worker_listen is None or worker_listen == "":
        if names or worker_allow_unspecified:
            raise _error("worker_names and worker_allow_unspecified need worker_listen: they only matter when the worker listener is enabled. "
                         "Add the listener address (for example 192.0.2.10:9443), or remove them")
        return {}
    if not isinstance(worker_listen, str):
        raise _error("worker_listen must be text such as 192.0.2.10:9443")
    allow = bool(worker_allow_unspecified)
    try:
        host, port = parse_worker_listen(worker_listen, allow_unspecified=allow)
    except ConductorError as exc:
        raise _error(str(exc)) from exc
    if not names:
        raise _error("the worker listener needs at least one name or address its certificate must carry (the one workers connect to), for example 192.0.2.10")
    if len(names) > 8 or len(set(names)) != len(names) or any(not isinstance(name, str) or not _WORKER_NAME.fullmatch(name) for name in names):
        raise _error("worker_names must be up to eight different host names or addresses (letters, digits, dots, dashes, colons), for example worker.example.test")
    shown = f"[{host}]" if ":" in host else host
    extra: dict[str, Any] = {"worker_listen": f"{shown}:{port}", "worker_names": names}
    if allow:
        extra["worker_allow_unspecified"] = True
    return extra


def _inputs(*, config_root: str | Path | None, state_root: str | Path | None,
            repository_roots: list[str | Path] | None, endpoint_file: str | Path | None,
            launcher_path: str | Path | None, unit_path: str | Path | None,
            env: Mapping[str, str] | None = None, omp_executable: str | Path | None = None,
            omp_configuration_root: str | Path | None = None, git_executable: str | Path | None = None, api_listen: str | None = None,
            api_allow_origins: list[str] | tuple[str, ...] | None = None, worker_listen: str | None = None,
            worker_names: list[str] | tuple[str, ...] | None = None, worker_allow_unspecified: bool = False, dashboard_port: int | None = None) -> dict[str, Any]:
    default_config, default_state = xdg_paths(env)
    source_env = os.environ if env is None else env
    home = _absolute(source_env.get("HOME", str(Path.home())), "HOME")
    config = _absolute(config_root or default_config, "config_root")
    state = _absolute(state_root or default_state, "state_root")
    unit_base = _absolute(source_env.get("XDG_CONFIG_HOME") or str(home / ".config"), "XDG_CONFIG_HOME") / "systemd/user"
    default_launcher, default_unit = default_artifact_paths(home, unit_base)
    launcher = _absolute(launcher_path or default_launcher, "launcher_path")
    unit = _absolute(unit_path or default_unit, "unit_path")
    roots = [_absolute(item, "repository_root") for item in (repository_roots or [])]
    if len(set(map(str, roots))) != len(roots) or any(a != b and (str(a).startswith(str(b) + "/") or str(b).startswith(str(a) + "/")) for a in roots for b in roots):
        raise _error("repository roots must be unique and non-overlapping")
    for root in roots:
        if root.name == ".git" or "/.git/" in str(root): raise _error("repository root cannot contain .git")
    # Explicit user-owned paths only; package command itself is never replaced.
    _inside(launcher, home, "launcher")
    _inside(unit, _absolute(source_env.get("XDG_CONFIG_HOME") or str(home / ".config"), "XDG_CONFIG_HOME"), "unit")
    if any("\x00" in str(value) or "\n" in str(value) for value in (config, state, launcher, unit)):
        raise _error("control characters are not allowed in setup paths")
    endpoint = None if endpoint_file is None else _absolute(endpoint_file, "endpoint_file")
    targets = _declared_targets({"config_root": str(config), "launcher_path": str(launcher), "unit_path": str(unit)})
    if len({str(x) for x in targets}) != len(targets): raise _error("setup targets must be unique")
    # Do this before *any* Git or target read.  Config/state and selected
    # repositories are authority roots, never files to be discovered through.
    sensitive = [config, state, *roots]
    for value in sensitive:
        if str(value) in {"/", "/etc", "/usr", "/var", "/bin", "/sbin", "/proc", "/sys", "/dev"}:
            raise _error("broad or system root is not allowed")
    for index, left in enumerate(sensitive):
        for right in sensitive[index + 1:]:
            if left == right or str(left).startswith(str(right) + "/") or str(right).startswith(str(left) + "/"):
                raise _error("config/state/repository roots must not intersect")
    if endpoint is not None:
        if endpoint in targets or any(str(endpoint).startswith(str(root) + "/.git") or endpoint == root / ".git" for root in roots):
            raise _error("endpoint cannot equal a target or reside in .git")
        if any(str(endpoint).startswith(str(root) + "/") for root in (config, state)):
            raise _error("endpoint cannot reside in a mutable setup root")
    omp = {}
    for name, value in ((AGENT_PROGRAM_INPUT, omp_executable), (AGENT_FOLDER_INPUT, omp_configuration_root)):
        if value is None or str(value) == "":
            omp[name] = None
            continue
        if any(ord(ch) < 32 or ch == "\x7f" for ch in str(value)):
            raise _error(f"{name} must not contain control characters")
        omp[name] = str(_absolute(value, name))
    git = resolve_git_executable(git_executable, source_env)
    return {"home": str(home), "xdg_config_home": str(_absolute(source_env.get("XDG_CONFIG_HOME") or str(home / ".config"), "XDG_CONFIG_HOME")), "config_root": str(config), "state_root": str(state), "repository_roots": [str(x) for x in roots],
            "endpoint_file": None if endpoint is None else str(endpoint), "launcher_path": str(launcher), "unit_path": str(unit),
            "omp_executable": omp["omp_executable"], "omp_configuration_root": omp["omp_configuration_root"],
            "git_executable": git,
            "uid": os.getuid(), **_api_inputs(api_listen, api_allow_origins, _web_tls_mode(config) if api_listen else None),
            **validate_worker_inputs(worker_listen, worker_names, worker_allow_unspecified),
            **_dashboard_port_input(dashboard_port, api_listen, worker_listen, unit)}


_GIT_MISSING = ("Git was not found on this user's PATH. The controller runs git for every repository it manages, and its service does not "
                "inherit this PATH, so it cannot work without a known git program. Install Git, or put it on PATH, then choose retry.")


def resolve_git_executable(value: str | Path | None, env: Mapping[str, str] | None = None) -> str:
    """The absolute, executable git program the service will use: the given path, else the one on the setup user's PATH."""
    if value is None or str(value) == "":
        source = os.environ if env is None else env
        found = shutil.which("git", path=source.get("PATH", os.environ.get("PATH", os.defpath)))
        if not found:
            raise _error(_GIT_MISSING)
        value = found
    if any(ord(ch) < 32 or ch == "\x7f" for ch in str(value)):
        raise _error("git_executable must not contain control characters")
    path = _absolute(value, "git_executable")
    if not (path.is_file() and os.access(path, os.X_OK)):
        raise _error(f"git_executable {path} is not a program that can be run. The controller runs git for every repository; "
                     "install Git, or put it on PATH, then choose retry.")
    return str(path)


AGENT_PROGRAM_INPUT = "omp_executable"   # the inspection input that names the agent program, and its key in controller.json; one literal for the places that need it
AGENT_FOLDER_INPUT = "omp_configuration_root"   # the same for the agent program's configuration folder


def _service_path(inputs: Mapping[str, Any]) -> str:
    """PATH for the service: the directories of the programs setup resolved, then the system ones.  Never inherited."""
    git = resolve_git_executable(inputs.get("git_executable"))
    programs = [git, inputs.get(AGENT_PROGRAM_INPUT), sys.executable]
    directories: list[str] = []
    for item in (*(str(Path(p).parent) for p in programs if p), "/usr/bin", "/bin"):
        if not item.startswith("/") or ":" in item or any(ord(ch) < 32 or ch == "\x7f" for ch in item):
            raise _error(f"the directory {item!r} cannot be put on the service PATH (it must be absolute and contain no ':' or control characters)")
        if item not in directories:
            directories.append(item)
    return ":".join(directories)


_STAMP_NOW: object = object()


def inspect(profile: Any, *, config_root: str | Path | None = None, state_root: str | Path | None = None,
            repository_roots: list[str | Path] | None = None, endpoint_file: str | Path | None = None,
            launcher_path: str | Path | None = None, unit_path: str | Path | None = None,
            env: Mapping[str, str] | None = None, omp_executable: str | Path | None = None,
            omp_configuration_root: str | Path | None = None, git_executable: str | Path | None = None, api_listen: str | None = None,
            api_allow_origins: list[str] | tuple[str, ...] | None = None, worker_listen: str | None = None,
            worker_names: list[str] | tuple[str, ...] | None = None, worker_allow_unspecified: bool = False, dashboard_port: int | None = None,
            recorded_at: str | None | object = _STAMP_NOW) -> dict[str, Any]:
    """Read only declared roots/files; endpoint TOML is syntax/digest only.  A new inspection records the moment it was made (ISO 8601 with its UTC offset), which
    names its plan, apply record and journal files; ``recorded_at`` carries an earlier moment forward (re-inspection of a plan) and None leaves it out (an inspection made before it existed)."""
    prof = _profile(profile)
    inputs = _inputs(config_root=config_root, state_root=state_root, repository_roots=repository_roots,
                     endpoint_file=endpoint_file, launcher_path=launcher_path, unit_path=unit_path, env=env,
                     omp_executable=omp_executable, omp_configuration_root=omp_configuration_root, git_executable=git_executable,
                     api_listen=api_listen, api_allow_origins=api_allow_origins,
                     worker_listen=worker_listen, worker_names=worker_names, worker_allow_unspecified=worker_allow_unspecified, dashboard_port=dashboard_port)
    repos = [checkout_git_state(_absolute(item, "repository_root")) for item in inputs["repository_roots"]]
    endpoint: dict[str, Any] = {"activation": "DEFERRED", "qualification": "UNKNOWN", "dispatch_eligible": False, "path": None, "sha256": None}
    if inputs["endpoint_file"] is not None:
        path = _absolute(inputs["endpoint_file"], "endpoint_file")
        data, _ = _read_explicit(path, "endpoint TOML", missing_ok=False)
        if data is None:  # `_read_explicit` only returns this for missing_ok.
            raise _error("endpoint TOML does not exist")
        try:
            parsed = tomllib.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            raise _error("endpoint TOML is invalid") from exc
        if not isinstance(parsed, dict):
            raise _error("endpoint TOML must be an object")
        endpoint = {"activation": "DEFERRED", "qualification": "UNKNOWN", "dispatch_eligible": False, "path": str(path),
                    "sha256": hashlib.sha256(data).hexdigest()}
    # Roots are reported without creating them.  Their existence is not an
    # apply precondition: a failed clean apply may have created empty parents,
    # while a symlink/special file remains a hard failure at every use.
    roots: dict[str, Any] = {}
    for name in ("config_root", "state_root"):
        path = _absolute(inputs[name], name)
        _observe_explicit_dir(path, name)
        roots[name] = {"path": str(path)}
    # Bind every eventual write target to its observed bytes and owner.  This
    # is still read-only, but lets apply reject a changed target before making
    # any backup or directory.  The paths are derived only from explicit
    # profile fields; no discovery is performed.
    targets: dict[str, Any] = {}
    target_bytes: dict[str, bytes] = {}
    for path in _declared_targets(inputs):
        data, info = _read_explicit(path, "declared target", missing_ok=True)
        if data is not None:
            target_bytes[str(path)] = data
        targets[str(path)] = {
            "exists": data is not None,
            "sha256": None if data is None else hashlib.sha256(data).hexdigest(),
            "uid": None if info is None else info.st_uid,
            "semantic_sha256": None,
        }
    # IMPORT has a fixed, local eight-file ownership boundary.  Parse its
    # complete existing set while the bytes are still held by descriptor-safe
    # inspection; planning subsequently uses only these immutable projections.
    if len(target_bytes) == len(targets):
        try:
            semantic_digests = _import_target_semantics(prof, inputs, target_bytes)
        except ConfigurationError:
            semantic_digests = {}
        for path, digest in semantic_digests.items():
            targets[path]["semantic_sha256"] = digest
    payload = {"kind": "WorkstationSetupInspection", "profile": prof, "inputs": inputs, "repositories": repos,
               "endpoint": endpoint, "service": {"status": "NOT_PROBED"}, "notification_backend": _notification_backend_fact(),
               "roots": roots, "targets": targets}
    if recorded_at is _STAMP_NOW:
        recorded_at = fn.moment_text(fn.current_moment())
    if recorded_at is not None:
        fn.parse_moment(str(recorded_at))
        payload["recorded_at"] = str(recorded_at)
    return envelope("WorkstationSetupInspection", "inspection-" + payload_sha256(payload)[:24], payload)


def _inspection(value: Any) -> dict[str, Any]:
    env = validate_envelope(value, "WorkstationSetupInspection")
    p = env["payload"]
    base_keys = {"kind", "profile", "inputs", "repositories", "endpoint", "service", "notification_backend", "roots", "targets"}
    if set(p) not in (base_keys, base_keys | {"recorded_at"}) or p["kind"] != "WorkstationSetupInspection":
        raise _error("invalid inspection payload")
    if "recorded_at" in p:
        fn.parse_moment(p["recorded_at"])
    _profile(p["profile"])
    inputs = p["inputs"]
    base_inputs = {"home", "xdg_config_home", "config_root", "state_root", "repository_roots", "endpoint_file", "launcher_path", "unit_path", "omp_executable", "omp_configuration_root", "uid"}
    optional_keys = {"git_executable", "dashboard_port"}   # absent from an inspection made before the service PATH was set
    worker_keys = {"worker_listen", "worker_names", "worker_allow_unspecified"}
    if (not isinstance(inputs, dict) or not base_inputs <= set(inputs) <= base_inputs | optional_keys | {"api_listen", "api_allow_origins", "web_tls"} | worker_keys
            or ("api_allow_origins" in inputs and "api_listen" not in inputs) or ("web_tls" in inputs and ("api_listen" not in inputs or inputs["web_tls"] != "own"))
            or (set(inputs) & worker_keys and not {"worker_listen", "worker_names"} <= set(inputs))
            or ("worker_allow_unspecified" in inputs and inputs["worker_allow_unspecified"] is not True)):
        raise _error("invalid inspection inputs")
    if "worker_listen" in inputs and validate_worker_inputs(inputs["worker_listen"], inputs["worker_names"], inputs.get("worker_allow_unspecified")) != {
            key: inputs[key] for key in worker_keys if key in inputs}:
        raise _error("invalid inspection inputs: the worker listener inputs are not in their canonical form")
    if "dashboard_port" in inputs and (validate_dashboard_port(inputs["dashboard_port"], inputs.get("api_listen"), inputs.get("worker_listen")) == DEFAULT_DASHBOARD_PORT):
        raise _error("invalid inspection inputs: dashboard_port is recorded only when it is not the default")
    if "api_listen" in inputs:
        validate_api_listen(inputs["api_listen"], web_tls=inputs.get("web_tls"))
    if "api_allow_origins" in inputs:
        if not inputs["api_allow_origins"]:
            raise _error("invalid inspection inputs: api_allow_origins is present but empty")
        validate_api_allow_origins(inputs["api_allow_origins"])
    for key in ("home", "xdg_config_home", "config_root", "state_root", "launcher_path", "unit_path"):
        if not isinstance(inputs[key], str) or not inputs[key].startswith("/") or "\x00" in inputs[key] or "\n" in inputs[key]:
            raise _error("invalid inspection input path")
    if inputs["endpoint_file"] is not None and (not isinstance(inputs["endpoint_file"], str) or not inputs["endpoint_file"].startswith("/")):
        raise _error("invalid endpoint input")
    for key in ("omp_executable", "omp_configuration_root"):
        if inputs[key] is not None and (not isinstance(inputs[key], str) or not inputs[key].startswith("/")
                                         or any(ord(ch) < 32 or ch == "\x7f" for ch in inputs[key])):
            raise _error(f"invalid inspection input {key}")
    if "git_executable" in inputs:
        if not isinstance(inputs["git_executable"], str):
            raise _error("invalid inspection input git_executable")
        resolve_git_executable(inputs["git_executable"])   # absolute, and runnable now, or the plan is refused
    if (not isinstance(inputs["repository_roots"], list) or any(not isinstance(x, str) or not x.startswith("/") for x in inputs["repository_roots"])
            or not isinstance(inputs["uid"], int) or isinstance(inputs["uid"], bool) or inputs["uid"] < 0):
        raise _error("invalid repository roots or uid")
    repos = p["repositories"]
    if not isinstance(repos, list): raise _error("invalid repository facts")
    for repo in repos:
        if (not isinstance(repo, dict) or set(repo) != {"path", "head_sha", "head_ref", "dirty"}
                or not isinstance(repo["path"], str) or not repo["path"].startswith("/")
                or not isinstance(repo["head_sha"], str) or len(repo["head_sha"]) not in (40, 64)
                or any(c not in "0123456789abcdef" for c in repo["head_sha"])
                or (repo["head_ref"] is not None and (not isinstance(repo["head_ref"], str) or not repo["head_ref"]))
                or not isinstance(repo["dirty"], bool)):
            raise _error("invalid repository fact")
    endpoint = p["endpoint"]
    if (not isinstance(endpoint, dict) or set(endpoint) != {"activation", "qualification", "dispatch_eligible", "path", "sha256"}
            or endpoint["activation"] != "DEFERRED" or endpoint["qualification"] != "UNKNOWN"
            or endpoint["dispatch_eligible"] is not False
            or (endpoint["path"] is not None and (not isinstance(endpoint["path"], str) or not endpoint["path"].startswith("/")))
            or (endpoint["sha256"] is not None and (not isinstance(endpoint["sha256"], str) or len(endpoint["sha256"]) != 64 or any(c not in "0123456789abcdef" for c in endpoint["sha256"])) )):
        raise _error("invalid endpoint fact")
    if not isinstance(p["service"], dict) or p["service"] != {"status": "NOT_PROBED"}:
        raise _error("invalid service fact")
    if p["notification_backend"] not in ({"path": _NOTIFY_SEND, "status": "AVAILABLE"}, {"path": _NOTIFY_SEND, "status": "UNAVAILABLE"}):
        raise _error("invalid notification backend fact")
    for name in ("config_root", "state_root"):
        root = p["roots"].get(name) if isinstance(p["roots"], dict) else None
        if not isinstance(root, dict) or set(root) != {"path"} or not isinstance(root["path"], str) or not root["path"].startswith("/"):
            raise _error("invalid inspection root")
    if not isinstance(p["targets"], dict): raise _error("invalid inspection targets")
    for path, fact in p["targets"].items():
        if not isinstance(path, str) or not path.startswith("/") or not isinstance(fact, dict) or set(fact) != {"exists", "sha256", "uid", "semantic_sha256"} or not isinstance(fact["exists"], bool):
            raise _error("invalid target fact")
        if fact["sha256"] is not None and (not isinstance(fact["sha256"], str) or len(fact["sha256"]) != 64 or any(c not in "0123456789abcdef" for c in fact["sha256"])):
            raise _error("invalid target digest")
        if fact["uid"] is not None and (not isinstance(fact["uid"], int) or isinstance(fact["uid"], bool) or fact["uid"] < 0):
            raise _error("invalid target uid")
        if fact["semantic_sha256"] is not None and (not isinstance(fact["semantic_sha256"], str) or len(fact["semantic_sha256"]) != 64 or any(c not in "0123456789abcdef" for c in fact["semantic_sha256"])):
            raise _error("invalid target semantic digest")
    return env


def _target(root: Path, relative: str) -> Path:
    value = _absolute(root / relative, "target")
    _inside(value, root, "target")
    return value


BETA_POLICY_RELATIVE = "deployment-profiles/beta-2.0-local.json"


def beta_execution_policy_text() -> str:
    """The shipped execution policy (the six fixed routing profiles that task routing reads), as the text setup writes.

    Policy only: it carries no endpoint, model or role section, so the planning and review bridge and a model change never act on example values."""
    from importlib.resources import files
    raw = files("forgecommand").joinpath("data", "beta-2.0-execution-policy.json").read_text(encoding="utf-8")
    return json.dumps(json.loads(raw), sort_keys=True, separators=(",", ":")) + "\n"


def default_policy_profiles() -> dict[str, Any]:
    """The policy profile definitions a fresh install starts with (the controller's default workspace profile), from package data.

    Setup writes them into policies.json so that `forgecommand repo add` finds the profile the controller names by default."""
    from importlib.resources import files
    return json.loads(files("forgecommand").joinpath("data", "default-policy-profiles.json").read_text(encoding="utf-8"))


def _managed_policies() -> dict[str, Any]:
    return {"schema_version": "1.0", "version": "workstation-v1", "profiles": default_policy_profiles()}


def _declared_targets(inputs: Mapping[str, Any]) -> list[Path]:
    config_root = _absolute(inputs["config_root"], "config_root")
    return [
        _target(config_root, "controller.json"),
        _target(config_root, "repositories.json"),
        _target(config_root, "policies.json"),
        _target(config_root, "retry-policy.json"),
        _target(config_root, "deployment-profiles/" + PROFILE_ID + ".json"),
        _target(config_root, BETA_POLICY_RELATIVE),
        _absolute(inputs["launcher_path"], "launcher_path"),
        _absolute(inputs["unit_path"], "unit_path"),
    ]


def _import_target_semantics(profile: Mapping[str, Any], inputs: Mapping[str, Any], target_bytes: Mapping[str, bytes]) -> dict[str, str]:
    """Purely validate the supported managed IMPORT forms.

    The eight files are controller-owned workstation artifacts, not an
    extensible import format.  JSON whitespace/key ordering is harmless, but
    every parsed semantic value must equal the profile-derived managed form.
    Launcher and unit input are parsed as fixed line structures and never
    evaluated by a shell or service manager.
    """
    config_root = _absolute(inputs["config_root"], "config_root")
    expected_json: dict[Path, dict[str, Any]] = {
        _target(config_root, "controller.json"): _workstation_controller_settings(profile, inputs),
        _target(config_root, "repositories.json"): {"schema_version": "1.0", "version": "workstation-v1", "repositories": {}},
        _target(config_root, "policies.json"): _managed_policies(),
        _target(config_root, "retry-policy.json"): {"schema_version": "1.0", "version": "workstation-v1", "rules": {}},
        _target(config_root, "deployment-profiles/" + PROFILE_ID + ".json"): _profile(profile),
        _target(config_root, BETA_POLICY_RELATIVE): json.loads(beta_execution_policy_text()),
    }
    expected_text: dict[Path, str] = {
        _absolute(inputs["launcher_path"], "launcher_path"): launcher_script(),
        _absolute(inputs["unit_path"], "unit_path"): render_user_unit(profile, inputs),
    }
    expected_paths = {str(path) for path in (*expected_json, *expected_text)}
    if set(target_bytes) != expected_paths:
        raise _error("IMPORT target set is incomplete")
    result: dict[str, str] = {}
    for path, expected in expected_json.items():
        raw = target_bytes[str(path)]
        if len(raw) > MAX_SETUP_BYTES:
            raise _error("IMPORT JSON target exceeds bound")
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _error("IMPORT JSON target is invalid") from exc
        if isinstance(value, dict) and path == _target(config_root, BETA_POLICY_RELATIVE):
            value = {key: value.get(key) for key in expected}   # an existing routing policy may carry more sections; its policy must be the shipped one
        if path == _target(config_root, "policies.json") and value == {**expected, "profiles": {}}:
            value = expected   # an install made before setup wrote the default profile: the empty form still imports
        if not isinstance(value, dict) or value != expected:
            raise _error("IMPORT JSON target does not match managed semantics")
        result[str(path)] = hashlib.sha256(canonical_json_bytes({"path": str(path), "value": value})).hexdigest()
    for path, expected in expected_text.items():
        raw = target_bytes[str(path)]
        if len(raw) > MAX_SETUP_BYTES:
            raise _error("IMPORT text target exceeds bound")
        try:
            value = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise _error("IMPORT text target is invalid") from exc
        older = "\n".join(line for line in expected.split("\n") if not line.startswith(("Environment=PATH=", 'Environment="PATH=')))
        if value != expected and value != older:   # a unit written before the service PATH was set still imports
            raise _error("IMPORT launcher or unit does not match managed structure")
        value = expected   # the older form is accepted as the current one, as with policies.json
        result[str(path)] = hashlib.sha256(canonical_json_bytes({"path": str(path), "value": value})).hexdigest()
    return result


_RUNTIME_DIR = DEFAULT_RUNTIME_DIR   # the controller default (config.py owns the name)
CONTROL_SOCKET_MAX_PATH = 100   # kept equal to the limit service.build_control_socket_server enforces (the Unix socket address limit is about 107)


def _user_runtime_dir() -> Path:
    """The systemd user runtime directory that ``%t`` expands to for a user unit: ``$XDG_RUNTIME_DIR`` or ``/run/user/<uid>``."""
    return Path(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.geteuid()}")


def control_socket_argument(controller_root: Path) -> str:
    """The ``--control-socket`` value for the unit.

    A root short enough keeps ``<root>/.runtime/state/control.sock`` (so those units are unchanged).  A longer root would exceed the Unix
    socket address limit, so the socket goes in the user's runtime directory as ``%t/forgecommand-<16 hex of sha256(root)>.sock``;
    systemd expands ``%t`` to ``$XDG_RUNTIME_DIR`` (0700, the same user), so the same-user guarantee holds.  ``%t`` is deliberately not
    ``%%``-escaped.  Refuses, writing nothing, when no short usable location exists.
    """
    default = controller_root / _RUNTIME_DIR / "state" / "control.sock"
    if len(str(default)) <= CONTROL_SOCKET_MAX_PATH:
        return str(default)
    name = "forgecommand-" + hashlib.sha256(str(controller_root).encode("utf-8")).hexdigest()[:16] + ".sock"
    runtime = _user_runtime_dir()
    why = ""
    try:
        info = runtime.stat()
        if not stat.S_ISDIR(info.st_mode):
            why = "is not a directory"
        elif info.st_uid != os.geteuid():
            why = "is not owned by you"
        elif info.st_mode & 0o022:
            why = "can be written by other users"
        elif len(str(runtime / name)) > CONTROL_SOCKET_MAX_PATH:
            why = "is itself too long for a socket path"
    except OSError:
        why = "does not exist"
    if why:
        raise _error(f"The controller root is long, so its control socket (normally {default}, {len(str(default))} characters; the operating system allows "
                     f"{CONTROL_SOCKET_MAX_PATH}) belongs in your user runtime directory {runtime}, which {why}. Without a socket the service would "
                     "fail to start. Start setup from a signed-in session of the user that will run the service (or run `loginctl enable-linger` "
                     "for that user and sign in again), or choose a shorter controller root, then run setup again. Nothing was written.")
    return "%t/" + name


def render_user_unit(profile: Any, inputs: Mapping[str, Any]) -> str:
    _profile(profile)
    def unit_arg(value: object) -> str:
        value = str(value)
        if not value or any(ord(ch) < 32 or ch in "\x7f\n\r" for ch in value):
            raise _error("systemd argument contains a control character")
        # systemd parses quotes itself; do not route these through a shell.
        # `%` starts a unit specifier and `$` an environment substitution, both
        # expanded by systemd even inside quotes; double them so a path is literal.
        escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
        return escaped if all(not ch.isspace() and ch != '"' for ch in value) else '"' + escaped + '"'
    state = unit_arg(inputs["state_root"])
    controller_root = _absolute(inputs["config_root"], "config root").parent
    # The control socket is created 0600 and answers the same operating-system user only (service.build_control_socket_server); the
    # controller writes the path it bound to control-socket.json, which `forgecommand repo add` reads.
    control_socket = control_socket_argument(controller_root)
    socket_argument = control_socket if control_socket.startswith("%t/") else unit_arg(control_socket)   # the %t specifier stays unescaped
    service_path = unit_arg("PATH=" + _service_path(inputs))
    # Optional authenticated listener (Stage 15): loopback only, fronted by a proxy on the private network.
    # Absent inputs render exactly the original unit, so existing plans and digests do not change.
    api_arguments: list[str] = []
    if inputs.get("api_listen") is not None:
        api_arguments += ["--api-listen", unit_arg(validate_api_listen(inputs["api_listen"], web_tls=inputs.get("web_tls")))]
        if inputs.get("web_tls") == "own":      # a private address is only valid with own; the flag keeps serve from ever binding it as plain HTTP if web_tls is later turned off
            api_arguments += ["--api-require-tls"]
        for origin in validate_api_allow_origins(inputs.get("api_allow_origins") or []):
            api_arguments += ["--api-allow-origin", unit_arg(origin)]
    elif inputs.get("api_allow_origins"):
        raise _error("api_allow_origins needs api_listen")
    # Optional worker listener (FC-44e): enrolled machines connect out to it over mutual TLS.  Absent inputs add nothing.
    worker_arguments: list[str] = []
    if inputs.get("worker_listen") is not None:
        validated = validate_worker_inputs(inputs["worker_listen"], inputs.get("worker_names"), inputs.get("worker_allow_unspecified"))
        worker_arguments += ["--worker-listen", unit_arg(validated["worker_listen"])]
        for name in validated["worker_names"]:
            worker_arguments += ["--worker-name", unit_arg(name)]
        if validated.get("worker_allow_unspecified"):
            worker_arguments.append("--worker-allow-unspecified-bind")
    elif inputs.get("worker_names") or inputs.get("worker_allow_unspecified"):
        raise _error("worker_names needs worker_listen")
    # Deliberately no activation: applying this file does not call systemctl.
    return "\n".join(("[Unit]", "Description=ForgeCommand (loopback)", "StartLimitIntervalSec=300", "StartLimitBurst=5", "", "[Service]",
        # Settings owns a `config/` child.  config_root is that child, so the
        # service root must be its parent rather than the config directory.
        # ECO-D-115 S3: a unit with an authenticated listener says it is a service (FORGECOMMAND_SERVICE_UNIT=1), so a listener the TLS rule refuses stays closed
        # while the controller and its loopback page keep running; an unmarked hand-run with the same arguments stops with an error instead.
        "Type=simple", "Environment=" + service_path, *(["Environment=FORGECOMMAND_SERVICE_UNIT=1"] if api_arguments else []), "ExecStart=" + " ".join((unit_arg(inputs["launcher_path"]), "--root", unit_arg(controller_root), "serve", "--host", "127.0.0.1", "--port", str(inputs.get("dashboard_port", DEFAULT_DASHBOARD_PORT)), "--desktop-notifications", "--desktop-state-root", state, "--control-socket", socket_argument, *api_arguments, *worker_arguments)),
        # A systemd *user* manager can provide PrivateTmp/ProtectSystem/ProtectHome only by
        # running the service inside a user namespace.  Hosts that restrict unprivileged user
        # namespaces (Ubuntu's apparmor_restrict_unprivileged_userns) then confine the whole
        # service and forbid the nested bubblewrap sandbox that isolates every controller
        # check, so verification would always fail closed.  Untrusted worker-authored code is
        # isolated per check instead; the trusted controller keeps NoNewPrivileges.
        # A controller that dies (crash, kill) is started again after five seconds; five starts within five minutes stop the retrying, so a controller that cannot start
        # is not restarted forever.  A stop by the person (systemctl --user stop) is never restarted.
        "NoNewPrivileges=yes", "Restart=on-failure", "RestartSec=5", "", "[Install]", "WantedBy=default.target", ""))


def _workstation_controller_settings(profile: Mapping[str, Any], inputs: Mapping[str, Any]) -> dict[str, Any]:
    """The generated profile alone enables local review, by endpoint ID only."""
    checked = _profile(profile)
    # The controller refuses to load without these two paths and there is no safe
    # default for them, so the plan fails now rather than emitting a skeleton the
    # controller would reject later.
    if not inputs.get("omp_executable") or not inputs.get("omp_configuration_root"):
        raise _error("controller.json needs both omp_executable (the OMP program workers launch) and "
                     "omp_configuration_root (the directory holding the worker OMP configuration), but this inspection "
                     "does not provide them. Re-run `setup inspect` with --omp-executable and --omp-configuration-root "
                     "(absolute paths on this host), then plan again")
    # The sandboxed ACP transport is stated explicitly: a missing block is a
    # configuration error, never an implicit downgrade to the legacy launch.
    return {"schema_version": "1.0", "rollout_mode": "SHADOW",
            "omp_executable": inputs["omp_executable"], "omp_configuration_root": inputs["omp_configuration_root"],
            "environment_review_adapter": checked["payload"]["environment_review_adapter"],
            "omp_execution": {"schema_version": "1.0", "transport": "acp", "protocol_version": 1,
                              "sandbox": "bubblewrap", "command_policy": "beta-2.0-v1"}}


def launcher_script() -> str:
    interpreter = str(Path(sys.executable))
    if not interpreter.startswith("/") or any(ord(ch) < 32 for ch in interpreter):
        raise _error("Python executable is not a safe absolute path")
    # The interpreter path is data, never shell syntax: quote it for sh(1).
    return "#!/bin/sh\nexec " + shlex.quote(interpreter) + " -B -P -m forgecommand.cli \"$@\"\n"


_SCOPES = {"ALL", "SERVICE"}


def _evidence_name(kind: str, subject: str, inspected: Mapping[str, Any]) -> str:
    """The file name of a plan's evidence: readable and bound to the inspection digest (``<kind>_<mode>_<date>_<time>_<digest12>.json``).  An inspection made before
    it recorded its moment keeps the earlier plain ``<digest>.json`` name, so its plans re-derive exactly as they were written."""
    moment = inspected["payload"].get("recorded_at")
    if moment is None:
        return inspected["payload_sha256"] + ".json"
    return fn.record_name(kind, subject.lower(), inspected["payload_sha256"], fn.parse_moment(moment))


def refuse_replacing_configured_files(inspection_value: Any) -> None:
    """Fail closed before a full-scope REPAIR plan: REPAIR regenerates the managed files from the skeleton, so it would drop declared endpoints and
    registered repositories.  Reads the two existing files; an unreadable or unparseable one also refuses.  Nothing is written."""
    inputs = _inspection(inspection_value)["payload"]["inputs"]
    config_root = _absolute(inputs["config_root"], "config_root")
    use = ("Use `forgecommand setup setting ...` for controller settings and `forgecommand setup endpoint ...` for model servers, "
           "or `forgecommand setup plan --mode REPAIR --only service` to rewrite only the launcher and service unit.")
    counts = []
    for name, section in (("controller.json", None), ("repositories.json", "repositories")):
        path = _target(config_root, name)
        try:
            body = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            continue
        except (OSError, ValueError) as exc:
            raise _error(f"REPAIR would replace {path}, but it cannot be read as JSON ({type(exc).__name__}), so what it holds cannot be checked and could be lost. "
                         f"Fix or restore that file first. {use}") from exc
        if not isinstance(body, dict):
            raise _error(f"REPAIR would replace {path}, but it is not a JSON object, so what it holds cannot be checked and could be lost. Fix or restore that file first. {use}")
        if section is None:
            pool = body.get("inference_endpoints")
            found = pool.get("endpoints") if isinstance(pool, dict) else None
            if found is None and pool is not None:
                raise _error(f"REPAIR would replace {path}, but its inference_endpoints section is not readable, so the endpoints it declares cannot be counted. {use}")
            if found:
                counts.append(f"{len(found)} configured model server endpoint(s)")
        else:
            found = body.get(section)
            if found is not None and not isinstance(found, dict):
                raise _error(f"REPAIR would replace {path}, but its repositories section is not readable, so the repositories it holds cannot be counted. {use}")
            if found:
                counts.append(f"{len(found)} registered repositor{'y' if len(found) == 1 else 'ies'}")
    if counts:
        raise _error("A full REPAIR would replace the configured files with an empty skeleton and lose " + " and ".join(counts) + ". Nothing was written. " + use)


def plan(inspection_value: Any, *, mode: str, scope: str = "ALL", _legacy: bool = False) -> dict[str, Any]:
    """Plan setup.  ``_legacy`` re-derives a plan written before backup names
    were bound to the before-image and before ``scope`` was recorded; it is only
    used to keep such plans verifiable."""
    inspected = _inspection(inspection_value)
    if mode not in _MODES:
        raise _error("setup mode must be CLEAN, IMPORT, or REPAIR")
    if scope not in _SCOPES:
        raise _error("setup scope must be ALL or SERVICE (the launcher and unit only); no other scope exists")
    if scope == "SERVICE" and mode != "REPAIR":
        raise _error("a service-only setup (launcher and unit) must use REPAIR mode; it never touches configuration files")
    p = inspected["payload"]; profile, inputs = p["profile"], p["inputs"]
    existing = {path for path, fact in p["targets"].items() if fact.get("exists")}
    all_targets = {str(path) for path in _declared_targets(inputs)}
    if scope == "ALL":
        if mode == "CLEAN" and existing:
            raise _error("CLEAN requires every managed target to be absent")
        if mode == "IMPORT" and existing != all_targets:
            raise _error("IMPORT requires a complete existing managed configuration")
        if mode == "REPAIR" and not existing:
            raise _error("REPAIR requires an existing managed artifact")
    config_root, state_root = _absolute(inputs["config_root"], "config_root"), _absolute(inputs["state_root"], "state_root")
    launcher_target, unit_target = _absolute(inputs["launcher_path"], "launcher_path"), _absolute(inputs["unit_path"], "unit_path")
    contents = {launcher_target: launcher_script(), unit_target: render_user_unit(profile, inputs)} if scope == "SERVICE" else {
        _target(config_root, "controller.json"): json.dumps(_workstation_controller_settings(profile, inputs), sort_keys=True, separators=(",", ":")) + "\n",
        _target(config_root, "repositories.json"): json.dumps({"schema_version": "1.0", "version": "workstation-v1", "repositories": {}}, sort_keys=True, separators=(",", ":")) + "\n",
        _target(config_root, "policies.json"): json.dumps(_managed_policies(), sort_keys=True, separators=(",", ":")) + "\n",
        _target(config_root, "retry-policy.json"): json.dumps({"schema_version": "1.0", "version": "workstation-v1", "rules": {}}, sort_keys=True, separators=(",", ":")) + "\n",
        _target(config_root, "deployment-profiles/" + PROFILE_ID + ".json"): json.dumps(profile, sort_keys=True, separators=(",", ":")) + "\n",
        _target(config_root, BETA_POLICY_RELATIVE): beta_execution_policy_text(),
        launcher_target: launcher_script(),
        unit_target: render_user_unit(profile, inputs),
    }
    if mode == "IMPORT":
        expected_semantics = _import_target_semantics(
            profile, inputs, {str(path): content.encode("utf-8") for path, content in contents.items()},
        )
        if any(p["targets"].get(path, {}).get("semantic_sha256") != digest for path, digest in expected_semantics.items()):
            raise _error("IMPORT target semantics are not exact")
    actions = []; unchanged = []
    for index, (path, content) in enumerate(sorted(contents.items(), key=lambda item: str(item[0]))):
        # config children and state-only journal artifacts are the only targets;
        # launcher and unit are explicit profile fields, never discovered.
        if path not in {_absolute(inputs["launcher_path"], "launcher_path"), _absolute(inputs["unit_path"], "unit_path")}:
            _inside(path, config_root, "configuration target")
        if mode == "IMPORT":
            continue
        if mode == "REPAIR" and scope == "ALL" and str(path) not in existing and path != _target(config_root, BETA_POLICY_RELATIVE):
            continue   # (the routing policy is also added to an earlier setup that never wrote it)
        content_digest = hashlib.sha256(content.encode()).hexdigest()
        fact = p["targets"].get(str(path), {})
        if path == _target(config_root, BETA_POLICY_RELATIVE) and fact.get("exists"):
            # Written only when missing: an existing routing policy (perhaps with endpoint sections another reader uses) is never replaced.
            unchanged.append(str(path))
            continue
        if not _legacy and fact.get("exists") and fact.get("sha256") == content_digest:
            # Already exactly the planned bytes: no mutation and no backup.
            unchanged.append(str(path))
            continue
        name = hashlib.sha256(str(path).encode()).hexdigest()
        if not _legacy:
            # Bind the backup to the before-image so a later apply of a changed
            # target never collides with, overwrites, or deletes an earlier one.
            name += "-" + (fact["sha256"] if fact.get("exists") else "absent")
        actions.append({"action": "WRITE_FILE", "path": str(path), "sha256": content_digest,
                        "content": content, "backup": str(_target(state_root, "setup/backups/" + name)), "index": index})
    inspect_digest = inspected["payload_sha256"]
    payload = {"kind": "WorkstationSetupPlan", "mode": mode, "inspection": inspected,
        "inspection_digest": inspect_digest, "preconditions": {"mode": mode, "inspection_digest": inspect_digest, "uid": inputs["uid"], "repositories": p["repositories"], "endpoint": p["endpoint"], "notification_backend": p["notification_backend"], "targets": p["targets"]},
        "mutations": actions, "confirmations": ["PLAN_DIGEST", "CONFIGURATION_WRITE", "USER_LAUNCHER", "USER_SYSTEMD_UNIT"],
        "deferred_actions": ["endpoint qualification", "service activation", "model/runtime probing", "package installation"],
        "journal_path": str(_target(state_root, "setup/journal/" + _evidence_name("setup-journal", mode, inspected))),
        "apply_record_path": str(_target(state_root, "setup/applies/" + _evidence_name("setup-apply", mode, inspected))),
        "rollback": {"kind": "declared-artifacts-only", "refuses_post_apply_edits": True}}
    if not _legacy:
        payload["scope"] = scope
        payload["unchanged"] = unchanged
    return envelope("WorkstationSetupPlan", "plan-" + payload_sha256(payload)[:24], payload)


def _plan(value: Any) -> dict[str, Any]:
    env = validate_envelope(value, "WorkstationSetupPlan"); p = env["payload"]
    required = {"kind", "mode", "inspection", "inspection_digest", "preconditions", "mutations", "confirmations", "deferred_actions", "journal_path", "apply_record_path", "rollback"}
    # Plans from before scope/unchanged were recorded carry neither key and are
    # verified against the original derivation (one backup name per target).
    legacy = "scope" not in p and "unchanged" not in p
    if set(p) != (required if legacy else required | {"scope", "unchanged"}) or p["kind"] != "WorkstationSetupPlan" or p["mode"] not in _MODES:
        raise _error("invalid setup plan")
    inspected = _inspection(p["inspection"])
    if not isinstance(p["preconditions"], dict) or set(p["preconditions"]) != {"mode", "inspection_digest", "uid", "repositories", "endpoint", "notification_backend", "targets"}:
        raise _error("invalid plan preconditions")
    if p["inspection_digest"] != inspected["payload_sha256"] or p["preconditions"].get("inspection_digest") != p["inspection_digest"]:
        raise _error("plan inspection binding is invalid")
    if p["preconditions"].get("notification_backend") != inspected["payload"]["notification_backend"]:
        raise _error("plan notification backend binding is invalid")
    if p["preconditions"]["mode"] != p["mode"] or not isinstance(p["preconditions"]["uid"], int) or isinstance(p["preconditions"]["uid"], bool) or p["preconditions"]["uid"] < 0:
        raise _error("invalid plan preconditions")
    if not isinstance(p["mutations"], list) or any(
            not isinstance(x, dict) or set(x) != {"action", "path", "sha256", "content", "backup", "index"}
            or x["action"] not in _MUTATIONS
            or not isinstance(x["path"], str) or not x["path"].startswith("/")
            or not isinstance(x["backup"], str) or not x["backup"].startswith("/")
            or not isinstance(x["sha256"], str) or len(x["sha256"]) != 64 or any(c not in "0123456789abcdef" for c in x["sha256"])
            or not isinstance(x["content"], str) or len(x["content"].encode()) > MAX_SETUP_BYTES
            or not isinstance(x["index"], int) or isinstance(x["index"], bool) or x["index"] < 0
            for x in p["mutations"]):
        raise _error("plan has an unlisted mutation")
    if p["confirmations"] != ["PLAN_DIGEST", "CONFIGURATION_WRITE", "USER_LAUNCHER", "USER_SYSTEMD_UNIT"]:
        raise _error("invalid plan confirmations")
    if p["deferred_actions"] != ["endpoint qualification", "service activation", "model/runtime probing", "package installation"]:
        raise _error("invalid deferred actions")
    if (not isinstance(p["journal_path"], str) or not p["journal_path"].startswith("/")
            or not isinstance(p["apply_record_path"], str) or not p["apply_record_path"].startswith("/")):
        raise _error("invalid plan evidence paths")
    if p["rollback"] != {"kind": "declared-artifacts-only", "refuses_post_apply_edits": True}:
        raise _error("invalid plan rollback")
    # Re-derive the mutation set from the signed inspection/profile.  A plan
    # digest confirms operator intent; it must not turn arbitrary extra paths
    # into an accepted setup mutation.
    expected = plan(p["inspection"], mode=p["mode"], scope="ALL" if legacy else p["scope"], _legacy=legacy)["payload"]
    if p["mutations"] != expected["mutations"]:
        raise _error("plan mutations do not match declared setup targets")
    for field in (() if legacy else ("scope", "unchanged")) + ("journal_path", "apply_record_path", "rollback", "confirmations", "deferred_actions", "preconditions"):
        if p[field] != expected[field]:
            raise _error(f"plan {field} is not canonical")
    return env


def _record_binding(p: Mapping[str, Any]) -> dict[str, str]:
    """What an apply record also holds when its plan's inspection recorded a moment: the inspection digest its file name carries and that moment."""
    moment = p["inspection"]["payload"].get("recorded_at")
    return {} if moment is None else {"inspection_digest": p["inspection_digest"], "recorded_at": moment, "facts_digest": _facts_digest(p["inspection"]),
                                                     "plan_facts": plan_facts(p)}


def plan_facts(p: Mapping[str, Any]) -> str:
    """The digest of what a plan would do, without the moments and file names that make each new plan's digest differ: the same observed facts and the same
    mode, scope, mutations and preconditions give the same value, so the same choices made again are recognised as the same plan."""
    skipped = {"inspection", "inspection_digest", "journal_path", "apply_record_path"}
    conditions = {key: value for key, value in p["preconditions"].items() if key != "inspection_digest"}
    return payload_sha256({**{key: value for key, value in p.items() if key not in skipped}, "preconditions": conditions, "facts": _facts_digest(p["inspection"])})


def _facts_digest(inspected: Mapping[str, Any]) -> str:
    """The digest of what an inspection observed, without the moment it was made: two inspections of the same facts share it (an inspection that never recorded a
    moment has it as its own digest)."""
    return payload_sha256({key: value for key, value in inspected["payload"].items() if key != "recorded_at"})


def _apply_record(value: Any) -> dict[str, Any]:
    env = validate_envelope(value, "WorkstationSetupApplyRecord")
    p = env["payload"]
    required = {"kind", "plan_digest", "status", "artifacts", "journal_path", "rollback", "actor", "confirmation_ids"}
    if set(p) not in (required, required | {"inspection_digest", "recorded_at", "facts_digest", "plan_facts"}) or p["kind"] != "WorkstationSetupApplyRecord" or p["status"] != "APPLIED":
        raise _error("invalid apply record")
    if not isinstance(p["plan_digest"], str) or len(p["plan_digest"]) != 64 or not isinstance(p["artifacts"], list) or not isinstance(p["actor"], str) or not isinstance(p["confirmation_ids"], list):
        raise _error("invalid apply record binding")
    for item in p["artifacts"]:
        if not isinstance(item, dict) or set(item) != {"path", "backup", "previous_sha256", "applied_sha256"}:
            raise _error("invalid apply artifact")
    return env


@dataclass
class _Roots:
    config: int
    state: int
    home: int
    xdg: int

    def close(self) -> None:
        for fd in (self.config, self.state, self.home, self.xdg):
            os.close(fd)


def _retained_roots(inputs: Mapping[str, Any]) -> _Roots:
    return _Roots(
        _open_absolute_dir(_absolute(inputs["config_root"], "config root"), create=True),
        _open_absolute_dir(_absolute(inputs["state_root"], "state root"), create=True),
        _open_absolute_dir(_absolute(inputs["home"], "home"), create=False),
        _open_absolute_dir(_absolute(inputs["xdg_config_home"], "XDG config home"), create=True),
    )


def _relative(path: Path, root: Path, label: str) -> str:
    _inside(path, root, label)
    return str(path.relative_to(root))


def _managed_parent(roots: _Roots, inputs: Mapping[str, Any], path: Path, *, create: bool = True) -> tuple[int, str]:
    config = _absolute(inputs["config_root"], "config root")
    state = _absolute(inputs["state_root"], "state root")
    home = _absolute(inputs["home"], "home")
    xdg = _absolute(inputs["xdg_config_home"], "XDG config home")
    for root, fd, label in ((config, roots.config, "config target"), (state, roots.state, "state target"),
                            (xdg, roots.xdg, "unit target"), (home, roots.home, "launcher target")):
        try:
            rel = _relative(path, root, label)
        except ConfigurationError:
            continue
        parts = _split_relative(rel)
        return _walk_dir(fd, parts[:-1], create=create), parts[-1]
    raise _error("managed path is outside retained roots")


def _immutable_at(parent_fd: int, name: str, data: bytes, label: str) -> None:
    current, _ = _read_at(parent_fd, name, label)
    if current is not None:
        if current != data:
            raise _error(f"immutable {label} conflicts with persisted evidence")
        return
    _replace_checked(parent_fd, name, data, None, None)


def _journal_event(roots: _Roots, inputs: Mapping[str, Any], plan_digest: str, seq: int,
                   event: str, payload: Mapping[str, Any], previous: str | None) -> str:
    body = {"kind": "WorkstationSetupJournalEvent", "plan_digest": plan_digest, "sequence": seq,
            "event": event, "previous_sha256": previous, "payload": dict(payload)}
    if seq == 0:
        body["recorded_at"] = fn.moment_text(fn.current_moment())      # the first event carries the full digest and the moment (its folder's name is only a label)
    data = canonical_json_bytes(body)
    parent = _journal_dir(roots, plan_digest, create=True)
    try:
        _immutable_at(parent, f"{seq:08d}-{event}.json", data, "journal event")
        return hashlib.sha256(data).hexdigest()
    finally:
        os.close(parent)


def _unreadable_record(path_name: str, what: str) -> ConfigurationError:
    return _error(f"the saved setup {what} {path_name} matches this setup by name but cannot be read as a valid record, so nothing was used or changed. "
                  "It matters because treating damaged evidence as missing could apply or recover the wrong thing. "
                  "Next: choose Start over (S) in the setup wizard (it sets that file aside), then run setup again")


def _journal_first_digest(parent: int, name: str) -> tuple[str, None] | None:
    """The plan digest inside the first event of the journal folder ``name`` (None when it is gone); a link, a non-folder, or a folder whose first event is
    missing or invalid fails closed."""
    try:
        folder = _walk_dir(parent, [name], create=False)
    except ConfigurationError:
        return None
    except OSError as exc:
        raise _error("a journal entry is not a plain folder") from exc
    try:
        for entry in sorted(os.listdir(folder)):
            if entry.startswith("00000000-") and entry.endswith(".json"):
                data, _ = _read_at(folder, entry, "journal event")
                try:
                    inside = json.loads(data or b"")["plan_digest"]
                except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
                    raise _unreadable_record(name, "journal folder") from exc
                if not isinstance(inside, str):
                    raise _unreadable_record(name, "journal folder")
                return inside, None
        raise _unreadable_record(name, "journal folder")
    finally:
        os.close(folder)


def _journal_dir(roots: _Roots, plan_digest: str, *, create: bool) -> int:
    """A descriptor for the journal folder of ``plan_digest``: the one whose first event holds that digest (older plain-digest names included), or, when
    ``create``, a new ``setup-journal_events_<date>_<time>_<digest12>`` folder.  A missing folder without ``create`` raises like any missing managed parent."""
    journal = _walk_dir(roots.state, ["setup", "journal"], create=create)
    try:
        found = fn.find_record(journal, plan_digest, lambda name: _journal_first_digest(journal, name), suffix="")
        if found is None:
            if not create:
                raise _error(_NO_PARENT)
            name = fn.record_name("setup-journal", "events", plan_digest, fn.current_moment(), "")
            try:
                os.mkdir(name, 0o700, dir_fd=journal)
            except FileExistsError:
                pass
            return _walk_dir(journal, [name], create=False)
        return _walk_dir(journal, [found[0]], create=False)
    finally:
        os.close(journal)


def _persisted_plan(roots: _Roots, inputs: Mapping[str, Any], plan_env: Mapping[str, Any]) -> None:
    digest = str(plan_env["payload_sha256"])
    parent, _leaf = _managed_parent(roots, inputs, _absolute(inputs["state_root"], "state root") / "setup/plans/x")
    try:
        data = canonical_json_bytes(plan_env)
        found = fn.find_record(parent, digest, lambda name: _plan_digest_at(parent, name))
        if found is not None:
            _immutable_at(parent, found[0], data, "plan")
            return
        moment = plan_env["payload"]["inspection"]["payload"].get("recorded_at")
        when = fn.parse_moment(moment) if moment else fn.current_moment()
        name = fn.record_name("setup-plan", str(plan_env["payload"]["mode"]).lower(), digest, when) if moment else digest + ".json"
        _immutable_at(parent, name, data, "plan")
    finally:
        os.close(parent)


def _plan_digest_at(parent: int, name: str) -> tuple[str, bytes] | None:
    """``(digest inside, bytes)`` of the saved plan file ``name``; None when it is gone; an unsafe, unreadable or digest-less file fails closed."""
    data, _ = _read_at(parent, name, "persisted plan")
    if data is None:
        return None
    try:
        inside = json.loads(data)["payload_sha256"]
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise _unreadable_record(name, "plan") from exc
    if not isinstance(inside, str):
        raise _unreadable_record(name, "plan")
    return inside, data


def saved_plan_bytes(directory_fd: int, digest: str) -> bytes | None:
    """The bytes of the saved plan ``digest`` in the ``setup/plans`` folder open as ``directory_fd``: found under its readable name or the older plain
    ``<digest>.json`` and accepted only when the digest inside equals ``digest``.  None when there is none; two claimants or an unsafe entry raise."""
    found = fn.find_record(directory_fd, digest, lambda name: _plan_digest_at(directory_fd, name))
    return None if found is None else found[1]


def saved_plan_file(state_root: Any, digest: str) -> Path | None:
    """The path of the saved plan ``digest`` under ``<state_root>/setup/plans`` (found by the digest inside, never by name), or None when there is none or it cannot be read safely."""
    try:
        parent = _open_absolute_dir(Path(state_root) / "setup" / "plans", create=False)
    except ConfigurationError:
        return None
    try:
        found = fn.find_record(parent, digest, lambda name: _plan_digest_at(parent, name))
    except (ConfigurationError, fn.FileNameError):
        return None
    finally:
        os.close(parent)
    return None if found is None else Path(state_root) / "setup" / "plans" / found[0]


def _read_saved_plan(roots: _Roots, inputs: Mapping[str, Any], digest: str) -> bytes | None:
    """The saved plan ``digest`` (plain or readable name; the digest inside must match), or None.  A missing ``setup/plans`` raises like any missing managed parent."""
    parent, _leaf = _managed_parent(roots, inputs, _absolute(inputs["state_root"], "state root") / "setup/plans/x", create=False)
    try:
        return saved_plan_bytes(parent, digest)
    finally:
        os.close(parent)


def _superseded_payload_ok(payload: Mapping[str, Any]) -> bool:
    removed = payload.get("removed")
    return (set(payload) == {"reset_plan_digest", "removed"} and isinstance(payload["reset_plan_digest"], str)
            and re.fullmatch(r"[0-9a-f]{64}", payload["reset_plan_digest"]) is not None
            and isinstance(removed, list) and bool(removed) and all(isinstance(item, str) and item.startswith("/") for item in removed))


def _journal_chain(roots: _Roots, inputs: Mapping[str, Any], plan_digest: str) -> list[tuple[dict[str, Any], str]]:
    """Read the complete immutable event chain through the retained state FD.

    Recovery deliberately does not use the convenience outcome file.  It is a
    compatibility summary, while these individually immutable events are the
    authority for deciding whether a half-written leaf can be touched.
    """
    try:
        parent = _journal_dir(roots, plan_digest, create=False)
    except ConfigurationError as exc:
        if str(exc).endswith(_NO_PARENT):
            return []       # no journal yet; an unreadable matched folder is not "no journal" and raises
        raise
    try:
        names = os.listdir(parent)
        events: list[tuple[dict[str, Any], str]] = []
        for name in names:
            matched = re.fullmatch(r"([0-9]{8})-([A-Z_]+)\.json", name)
            if matched is None:
                raise _error("journal directory contains an unsafe entry")
            data, _ = _read_at(parent, name, "journal event")
            if data is None:
                raise _error("journal event disappeared")
            try:
                body = json.loads(data)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise _error("journal event is invalid") from exc
            if (not isinstance(body, dict) or set(body) not in ({"kind", "plan_digest", "sequence", "event", "previous_sha256", "payload"},
                                                                     {"kind", "plan_digest", "sequence", "event", "previous_sha256", "payload", "recorded_at"})
                    or body["kind"] != "WorkstationSetupJournalEvent" or body["plan_digest"] != plan_digest
                    or body["event"] not in _JOURNAL_EVENTS or body["event"] != matched.group(2)
                    or not isinstance(body["sequence"], int) or isinstance(body["sequence"], bool)
                    or body["sequence"] != int(matched.group(1))
                    or (body["previous_sha256"] is not None and (not isinstance(body["previous_sha256"], str)
                        or not re.fullmatch(r"[0-9a-f]{64}", body["previous_sha256"])))
                    or not isinstance(body["payload"], dict) or canonical_json_bytes(body) != data):
                raise _error("journal event is not canonical")
            if body["event"] == "SUPERSEDED_BY_RESET" and not _superseded_payload_ok(body["payload"]):
                raise _error("journal event is not canonical")
            events.append((body, hashlib.sha256(data).hexdigest()))
        events.sort(key=lambda value: value[0]["sequence"])
        previous: str | None = None
        last_sequence = -1
        for body, digest in events:
            if body["sequence"] <= last_sequence or body["previous_sha256"] != previous:
                raise _error("journal event chain is broken")
            previous, last_sequence = digest, body["sequence"]
        return events
    finally:
        os.close(parent)


def _event_cursor(events: list[tuple[dict[str, Any], str]]) -> tuple[int, str | None]:
    if not events:
        return 0, None
    return events[-1][0]["sequence"] + 1, events[-1][1]


def _current_apply_events(events: list[tuple[dict[str, Any], str]]) -> list[tuple[dict[str, Any], str]]:
    """Select the latest deliberate apply epoch without severing its hash link."""
    starts = [index for index, (body, _) in enumerate(events) if body["event"] == "APPLY_STARTED"]
    return events[starts[-1]:] if starts else events


def supersede_by_reset(state_root: str | Path, plan_digest: str, removed: list[str], reset_plan_digest: str) -> str:
    """Append ``SUPERSEDED_BY_RESET`` to the immutable journal of setup plan ``plan_digest`` after ``setup reset`` removed ``removed`` (paths its apply record lists).

    The event is chained like every other (next sequence, ``previous_sha256`` of the last event) and ends the current apply: the same plan may then be applied
    again.  The apply record and every earlier journal file are never touched.  Returns ``APPENDED``; ``ALREADY_SUPERSEDED`` when the current apply already ended
    (a rollback, or a reset, whether the same or an earlier one: nothing is appended twice); ``IN_PROGRESS`` when a rollback is under way (it resumes on its own);
    ``NO_JOURNAL`` when the plan has no journal to append to.  A journal that does not validate raises, and the record keeps refusing.
    """
    if (not isinstance(plan_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", plan_digest)
            or not isinstance(reset_plan_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", reset_plan_digest)):
        raise _error("supersede needs the setup plan digest and the reset plan digest")
    payload = {"reset_plan_digest": reset_plan_digest, "removed": sorted({str(item) for item in removed})}
    if not _superseded_payload_ok(payload):
        raise _error("supersede needs the absolute paths reset removed")
    root = _absolute(state_root, "state root")
    # Only the state root is needed to reach setup/journal; the other roots are the same directory so no other path is opened.
    state_fd = _open_absolute_dir(root, create=False)
    roots = _Roots(os.dup(state_fd), state_fd, os.dup(state_fd), os.dup(state_fd))
    inputs = {"config_root": str(root), "state_root": str(root), "home": str(root), "xdg_config_home": str(root)}
    try:
        full = _journal_chain(roots, inputs, plan_digest)
        events = _current_apply_events(full)
        if not events:
            return "NO_JOURNAL"
        names = {body["event"] for body, _ in events}
        if names & {"SUPERSEDED_BY_RESET", "ROLLBACK_COMPLETE", "ROLLBACK_ALREADY_COMPLETE", "ROLLED_BACK"}:
            return "ALREADY_SUPERSEDED"
        if any(name.startswith("ROLLBACK_") for name in names):
            return "IN_PROGRESS"
        seq, chain = _event_cursor(full)
        _journal_event(roots, inputs, plan_digest, seq, "SUPERSEDED_BY_RESET", payload, chain)
        return "APPENDED"
    finally:
        roots.close()


def apply_rolled_back(state_root: str | Path, plan_digest: str) -> bool:
    """True when a rollback of the current apply of setup plan ``plan_digest`` was started or finished (issues row 149).  The apply record stays as evidence, but
    it is no longer what setup last wrote, so nothing may start from it again.  A journal that cannot be read counts as rolled back; no journal at all does not."""
    if not isinstance(plan_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", plan_digest):
        return True
    try:
        root = _absolute(state_root, "state root")
        state_fd = _open_absolute_dir(root, create=False)
    except (ConfigurationError, OSError):
        return True
    # Only the state root is needed to reach setup/journal, as in supersede_by_reset.
    roots = _Roots(os.dup(state_fd), state_fd, os.dup(state_fd), os.dup(state_fd))
    inputs = {"config_root": str(root), "state_root": str(root), "home": str(root), "xdg_config_home": str(root)}
    try:
        events = _current_apply_events(_journal_chain(roots, inputs, plan_digest))
    except (ConfigurationError, OSError):
        return True
    finally:
        roots.close()
    return any(body["event"].startswith("ROLLBACK_") or body["event"] == "ROLLED_BACK" for body, _ in events)


def _persisted_recovery_evidence(roots: _Roots, inputs: Mapping[str, Any], plan_env: Mapping[str, Any]) -> tuple[dict[str, Any] | None, list[tuple[dict[str, Any], str]]]:
    """Authenticate saved plan/record before *any* ordinary stale-plan gate."""
    digest = str(plan_env["payload_sha256"])
    saved = _read_saved_plan(roots, inputs, digest)
    if saved is None:
        return None, []
    if saved != canonical_json_bytes(plan_env):
        raise _error("persisted canonical plan conflicts with supplied plan")
    try:
        decoded = json.loads(saved)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _error("persisted plan is invalid") from exc
    if _plan(decoded) != plan_env:
        raise _error("persisted plan is not exactly valid")
    record_path = _absolute(plan_env["payload"]["apply_record_path"], "apply record")
    try:
        parent = _managed_parent(roots, inputs, record_path, create=False)
    except ConfigurationError as exc:
        # A process can die after persisting its plan (or APPLY_STARTED) but
        # before the apply-record directory exists.  This is a normal
        # no-record recovery state; every other descriptor/path failure is
        # still evidence ambiguity and remains fatal.
        if str(exc) != "setup: managed parent does not exist":
            raise
        saved_record = None
    else:
        record_parent, record_name = parent
        try:
            saved_record, _ = _read_at(record_parent, record_name, "persisted apply record")
        finally:
            os.close(record_parent)
    record: dict[str, Any] | None = None
    if saved_record is not None:
        try:
            decoded_record = json.loads(saved_record)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _error("persisted apply record is invalid") from exc
        record = _apply_record(decoded_record)
        if (saved_record != canonical_json_bytes(record)
                or record["payload"]["plan_digest"] != digest
                or record["payload"]["journal_path"] != plan_env["payload"]["journal_path"]):
            raise _error("persisted apply record is not exact plan evidence")
    return record, _journal_chain(roots, inputs, digest)


def _digest(data: bytes | None) -> str | None:
    return None if data is None else hashlib.sha256(data).hexdigest()


def _artifact_from_mutation(item: Mapping[str, Any], previous: bytes | None) -> dict[str, Any]:
    return {"path": item["path"], "backup": item["backup"], "previous_sha256": _digest(previous), "applied_sha256": item["sha256"]}


def _terminal_outcome(roots: _Roots, inputs: Mapping[str, Any], digest: str, status: str,
                      completed: list[dict[str, Any]], errors: list[str], last: str | None) -> None:
    # A deliberate reapply may validly have more than one terminal lifecycle
    # under the same immutable plan digest.  Bind each outcome to its final
    # event rather than overwriting (or silently accepting) older evidence.
    if last is None:
        raise _error("terminal outcome lacks a journal chain")
    _write_outcome(roots, inputs, digest, "after-" + last[:12], canonical_json_bytes({"plan_digest": digest, "status": status,
        "completed": completed, "rollback_errors": errors, "last_event_sha256": last}), last)


def _write_outcome(roots: _Roots, inputs: Mapping[str, Any], digest: str, subject: str, data: bytes, last: str) -> None:
    """Write the immutable outcome summary ``setup-outcome_<subject>_<date>_<time>_<digest12>.json`` beside the journal folders.  One already written for the
    same plan and the same last event (older plain names included) is compared, never duplicated."""
    parent = _walk_dir(roots.state, ["setup", "journal"], create=True)
    try:
        legacy = (digest + "-outcome-" + last + ".json") if subject.startswith("after-") else (digest + "-outcome.json")
        prefix, tail = "setup-outcome_" + subject + "_", "_" + digest[:12] + ".json"
        for name in sorted(os.listdir(parent)):
            if name == legacy or (name.startswith(prefix) and name.endswith(tail)):
                _immutable_at(parent, name, data, "journal outcome")
                return
        _immutable_at(parent, fn.record_name("setup-outcome", subject, digest, fn.current_moment()), data, "journal outcome")
    finally:
        os.close(parent)


def _restore_artifact(roots: _Roots, inputs: Mapping[str, Any], artifact: Mapping[str, Any]) -> None:
    target, backup = _absolute(artifact["path"], "artifact"), _absolute(artifact["backup"], "backup")
    parent, name = _managed_parent(roots, inputs, target, create=False)
    backup_parent, backup_name = _managed_parent(roots, inputs, backup, create=False)
    try:
        current, current_info = _read_at(parent, name, "applied artifact")
        old, _ = _read_at(backup_parent, backup_name, "backup")
        if current is None or _digest(current) != artifact["applied_sha256"]:
            raise _error("rollback refuses post-apply edit")
        if artifact["previous_sha256"] is None:
            if old is not None:
                raise _error("rollback has unexpected backup")
            os.unlink(name, dir_fd=parent); os.fsync(parent)
        else:
            if old is None or _digest(old) != artifact["previous_sha256"]:
                raise _error("backup digest does not match apply record")
            _replace_checked(parent, name, old, current, current_info,
                             mode=0o755 if str(target) == inputs["launcher_path"] else 0o600)
    finally:
        os.close(parent); os.close(backup_parent)


def _resume_rollback(roots: _Roots, inputs: Mapping[str, Any], plan_env: Mapping[str, Any],
                     artifacts: list[dict[str, Any]], events: list[tuple[dict[str, Any], str]]) -> dict[str, Any]:
    """Finish an interrupted rollback, accepting only its durable mixed state."""
    digest = plan_env["payload_sha256"]
    intents: set[str] = set()
    applied: set[str] = set()
    saw_rollback = False
    for body, _ in events:
        if body["event"] in {"ROLLBACK_INTENT", "ROLLBACK_APPLIED"}:
            path = body["payload"].get("path")
            if not isinstance(path, str) or path not in {a["path"] for a in artifacts}:
                raise _error("rollback journal declares an arbitrary artifact")
            saw_rollback = True
            if body["event"] == "ROLLBACK_INTENT":
                if path in intents: raise _error("duplicate rollback intent")
                intents.add(path)
            else:
                if path not in intents or path in applied: raise _error("rollback applied without intent")
                applied.add(path)
    if not saw_rollback:
        raise _error("rollback recovery was not started")
    if any(body["event"] in {"ROLLBACK_COMPLETE", "ROLLBACK_ALREADY_COMPLETE", "ROLLED_BACK"} for body, _ in events):
        # A terminal event is authoritative only if every leaf is already at
        # its exact before-image.  This rejects a forged terminal summary.
        for artifact in artifacts:
            parent, name = _managed_parent(roots, inputs, _absolute(artifact["path"], "artifact"), create=False)
            try: current, _ = _read_at(parent, name, "artifact")
            finally: os.close(parent)
            if artifact["previous_sha256"] is None:
                if current is not None: raise _error("terminal rollback conflicts with filesystem")
            elif _digest(current) != artifact["previous_sha256"]:
                raise _error("terminal rollback conflicts with filesystem")
        return {"status": "ALREADY_ROLLED_BACK", "plan_digest": digest}
    seq, chain = _event_cursor(events)
    # Reverse order is itself evidence: completed leaves must be a suffix of
    # the original mutation list.  We never guess which user edit is which.
    reverse_paths = [item["path"] for item in reversed(artifacts)]
    intent_order = [body["payload"]["path"] for body, _ in events if body["event"] == "ROLLBACK_INTENT"]
    applied_order = [body["payload"]["path"] for body, _ in events if body["event"] == "ROLLBACK_APPLIED"]
    if intent_order != reverse_paths[:len(intent_order)] or applied_order != reverse_paths[:len(applied_order)]:
        raise _error("invalid rollback order")
    for artifact in reversed(artifacts):
        path = artifact["path"]
        parent, name = _managed_parent(roots, inputs, _absolute(path, "artifact"), create=False)
        try: current, _ = _read_at(parent, name, "artifact")
        finally: os.close(parent)
        before = artifact["previous_sha256"]
        current_digest = _digest(current)
        is_before = current is None if before is None else current_digest == before
        is_applied = current_digest == artifact["applied_sha256"]
        if path in applied:
            if not is_before: raise _error("rollback applied event conflicts with filesystem")
            continue
        if path not in intents:
            if not is_applied: raise _error("rollback refuses post-apply edit")
            chain = _journal_event(roots, inputs, digest, seq, "ROLLBACK_INTENT", {"path": path}, chain); seq += 1
        else:
            if is_before:
                chain = _journal_event(roots, inputs, digest, seq, "ROLLBACK_APPLIED", {"path": path}, chain); seq += 1
                continue
            if not is_applied: raise _error("rollback intent conflicts with filesystem")
        _restore_artifact(roots, inputs, artifact)
        chain = _journal_event(roots, inputs, digest, seq, "ROLLBACK_APPLIED", {"path": path}, chain); seq += 1
    chain = _journal_event(roots, inputs, digest, seq, "ROLLBACK_COMPLETE", {}, chain)
    _terminal_outcome(roots, inputs, digest, "ROLLED_BACK", artifacts, [], chain)
    return {"status": "ROLLED_BACK", "plan_digest": digest}


def _resume_apply(roots: _Roots, inputs: Mapping[str, Any], plan_env: Mapping[str, Any], actor: str,
                  confirmations: set[str], events: list[tuple[dict[str, Any], str]]) -> dict[str, Any]:
    """Reconstruct a killed apply from intent/applied evidence and retained FDs."""
    p = plan_env["payload"]; digest = plan_env["payload_sha256"]
    actions = p["mutations"]
    action_by_path = {item["path"]: item for item in actions}
    intents: set[str] = set(); applied: dict[str, dict[str, Any]] = {}; backups: set[str] = set()
    intent_order: list[str] = []; applied_order: list[str] = []
    for body, _ in events:
        event, payload = body["event"], body["payload"]
        if event == "MUTATION_INTENT":
            path = payload.get("path")
            if set(payload) != {"path", "previous_sha256"} or path not in action_by_path or path in intents:
                raise _error("mutation intent is invalid")
            intents.add(path); intent_order.append(path)
        elif event == "BACKUP_DURABLE":
            path = payload.get("path")
            if set(payload) != {"path", "backup"} or path not in intents or path in backups or payload.get("backup") != action_by_path[path]["backup"]:
                raise _error("backup journal is invalid")
            backups.add(path)
        elif event == "MUTATION_APPLIED":
            path = payload.get("path")
            if path not in intents or path in applied or set(payload) != {"path", "backup", "previous_sha256", "applied_sha256"}:
                raise _error("mutation applied without exact intent")
            applied[path] = dict(payload); applied_order.append(path)
        elif event == "APPLY_COMPLETE":
            raise _error("apply complete event exists without persisted apply record")
    if any(body["event"] in {"ROLLED_BACK", "ROLLBACK_INCOMPLETE"} for body, _ in events):
        raise _error("apply journal has a terminal rollback without apply record")
    # Mutations are intentionally a prefix.  This makes the filesystem state
    # unambiguous even when death occurred between rename and its APPLIED log.
    expected_paths = [item["path"] for item in actions]
    if (intent_order != expected_paths[:len(intent_order)]
            or applied_order != expected_paths[:len(applied_order)]):
        raise _error("mutation journal order is not canonical")
    seq, chain = _event_cursor(events)
    completed: list[dict[str, Any]] = []
    for item in actions:
        target, backup = _absolute(item["path"], "mutation target"), _absolute(item["backup"], "backup")
        target_parent, target_name = _managed_parent(roots, inputs, target)
        backup_parent, backup_name = _managed_parent(roots, inputs, backup)
        try:
            current, current_info = _read_at(target_parent, target_name, "declared target")
            fact = p["preconditions"]["targets"].get(str(target))
            if not isinstance(fact, dict): raise _error("missing planned target fact")
            expected_old = fact["sha256"]
            old_matches = (current is None and expected_old is None) or (current is not None and _digest(current) == expected_old and current_info is not None and current_info.st_uid == fact["uid"])
            current_applied = current is not None and _digest(current) == item["sha256"]
            if item["path"] not in intents:
                if not old_matches: raise _error("unrecorded mutation conflicts with filesystem")
                chain = _journal_event(roots, inputs, digest, seq, "MUTATION_INTENT", {"path": str(target), "previous_sha256": expected_old}, chain); seq += 1
            elif not old_matches and not current_applied:
                raise _error("mutation intent conflicts with filesystem")
            old, _ = _read_at(backup_parent, backup_name, "backup")
            if expected_old is None:
                if old is not None: raise _error("unexpected backup for absent target")
            else:
                if old is None:
                    if not old_matches: raise _error("missing backup after applied mutation")
                    _immutable_at(backup_parent, backup_name, current, "backup")
                elif _digest(old) != expected_old:
                    raise _error("backup conflicts with planned before-image")
                if item["path"] not in backups:
                    chain = _journal_event(roots, inputs, digest, seq, "BACKUP_DURABLE", {"path": str(target), "backup": str(backup)}, chain); seq += 1
            artifact = _artifact_from_mutation(item, old if expected_old is not None else None)
            if not current_applied:
                if not old_matches: raise _error("cannot safely resume mutation")
                _replace_checked(target_parent, target_name, item["content"].encode(), current, current_info,
                                 mode=0o755 if str(target) == inputs["launcher_path"] else 0o600)
            if item["path"] in applied and applied[item["path"]] != artifact:
                raise _error("mutation applied evidence conflicts with plan")
            if item["path"] not in applied:
                chain = _journal_event(roots, inputs, digest, seq, "MUTATION_APPLIED", artifact, chain); seq += 1
            completed.append(artifact)
        finally:
            os.close(target_parent); os.close(backup_parent)
    payload = {"kind": "WorkstationSetupApplyRecord", "plan_digest": digest, "status": "APPLIED", "artifacts": completed,
               "journal_path": p["journal_path"], "rollback": p["rollback"], "actor": actor,
               "confirmation_ids": sorted(confirmations), **_record_binding(p)}
    record = envelope("WorkstationSetupApplyRecord", "apply-" + digest[:24], payload)
    parent, name = _managed_parent(roots, inputs, _absolute(p["apply_record_path"], "apply record"))
    try: _immutable_at(parent, name, canonical_json_bytes(record), "apply record")
    finally: os.close(parent)
    chain = _journal_event(roots, inputs, digest, seq, "APPLY_COMPLETE", {"record_digest": record["payload_sha256"]}, chain)
    return {"status": "APPLIED", "record": record}


def _recover_apply_if_present(plan_env: Mapping[str, Any], actor: str, confirmations: set[str]) -> dict[str, Any] | None:
    """Recover before reinspection, stale-plan, or post-apply-edit decisions."""
    inputs = plan_env["payload"]["inspection"]["payload"]["inputs"]
    if not _observe_explicit_dir(_absolute(inputs["state_root"], "state root"), "state root"):
        return None
    roots = _retained_roots(inputs)
    try:
        try:
            saved = _read_saved_plan(roots, inputs, plan_env["payload_sha256"])
        except ConfigurationError as exc:
            # A state root that exists without setup/plans/ (a fresh account, where only the wizard's own
            # plan file is there) has never persisted a plan, so nothing was applied and nothing needs recovery.
            if str(exc) != "setup: managed parent does not exist":
                raise
            saved = None
        if saved is None:
            return None
        record, events = _persisted_recovery_evidence(roots, inputs, plan_env)
        events = _current_apply_events(events)
        if record is None:
            if not events:
                # An immutable plan without an event is a legal death window:
                # no target has yet been authorized for mutation.
                return _resume_apply(roots, inputs, plan_env, actor, confirmations, events)
            if any(body["event"] == "ROLLED_BACK" for body, _ in events):
                # A failed apply completed its own rollback.  Its immutable
                # evidence remains, but a later explicit reapply is allowed.
                return None
            if any(body["event"].startswith("ROLLBACK_") for body, _ in events):
                artifacts = [dict(body["payload"]) for body, _ in events if body["event"] == "MUTATION_APPLIED"]
                if not artifacts:
                    raise _error("rollback evidence exists without an applied mutation")
                return _resume_rollback(roots, inputs, plan_env, artifacts, events)
            return _resume_apply(roots, inputs, plan_env, actor, confirmations, events)
        artifacts = record["payload"]["artifacts"]
        if any(body["event"] in _REAPPLY_EVENTS for body, _ in events):
            # A complete explicit rollback, or a reset that removed what the record lists, permits the original plan
            # to be applied again; the old immutable record remains evidence.
            return None
        if any(body["event"] in {"ROLLBACK_INTENT", "ROLLBACK_APPLIED"} for body, _ in events):
            return _resume_rollback(roots, inputs, plan_env, artifacts, events)
        for artifact in artifacts:
            parent, name = _managed_parent(roots, inputs, _absolute(artifact["path"], "artifact"), create=False)
            try: current, _ = _read_at(parent, name, "artifact")
            finally: os.close(parent)
            if current is None or _digest(current) != artifact["applied_sha256"]:
                state = "missing" if current is None else "changed"
                raise _error(f"setup was applied before, but {artifact['path']} is {state} now (the saved apply record conflicts with what is on disk). "
                             "Setup will not write over it or try again. Use Remove the program (`forgecommand setup reset`, or the wizard's Remove choices), then run setup again.")
        # Death after writing an immutable record but before APPLY_COMPLETE is
        # recoverable; append that missing terminal link exactly once.
        completed_events = [body for body, _ in events if body["event"] == "APPLY_COMPLETE"]
        if completed_events and (len(completed_events) != 1 or completed_events[0]["payload"] != {"record_digest": record["payload_sha256"]}):
            raise _error("apply completion evidence conflicts with persisted record")
        if not completed_events:
            seq, chain = _event_cursor(events)
            _journal_event(roots, inputs, plan_env["payload_sha256"], seq, "APPLY_COMPLETE",
                           {"record_digest": record["payload_sha256"]}, chain)
        return {"status": "ALREADY_APPLIED", "record": record}
    finally:
        roots.close()


def _refuse_earlier_record(plan_env: Mapping[str, Any], inputs: Mapping[str, Any]) -> None:
    """The same refusal when the earlier record sits under another readable name: a record in ``setup/applies`` made from the same observed facts (the same
    ``facts_digest``, or the older plain ``<digest>.json`` name) for a different plan.  The moment in the name no longer makes two such inspections share a path."""
    p = plan_env["payload"]
    state = _absolute(inputs["state_root"], "state root")
    if not _observe_explicit_dir(state, "state root"):
        return
    facts = _facts_digest(p["inspection"])
    try:
        fd = _open_absolute_dir(state / "setup" / "applies", create=False)
    except ConfigurationError:
        return
    try:
        for name in sorted(os.listdir(fd)):
            if not name.endswith(".json"):
                continue
            data, _ = _read_at(fd, name, "apply record")        # a link or a non-regular entry raises: unsafe evidence is never skipped
            try:
                previous = _apply_record(json.loads(data or b""))["payload"]
            except (ConfigurationError, ValueError):
                continue                                        # a regular file that is not a valid apply record is skipped, as reset does
            if previous.get("facts_digest") != facts and name != facts + ".json":
                continue
            same = previous["plan_facts"] == plan_facts(p) if "plan_facts" in previous else previous["plan_digest"] == plan_env["payload_sha256"]
            if not same:
                path = state / "setup" / "applies" / name
                raise _error(f"an earlier setup already left its record at {path} for a different plan, and a record is never replaced, so nothing was written. "
                             "It matters because writing the files now would leave them with no record of what wrote them. "
                             "Next: choose Start over (S) in the setup wizard (it sets the old setup evidence aside), then run setup again")
    finally:
        os.close(fd)


def _refuse_conflicting_record(plan_env: Mapping[str, Any], inputs: Mapping[str, Any]) -> None:
    """Refuse, before anything is written, when the apply record path already holds a record this apply could never replace.

    The record is immutable evidence kept under the inspection digest.  A different plan from the same inspection (for example the same choices made again with a
    new program folder) would write its files and only then fail to write its record, leaving files nobody recorded.
    A record superseded by a reset is still evidence at that path, so it is refused the same way; Start over sets the evidence aside and frees the path."""
    p = plan_env["payload"]
    state = _absolute(inputs["state_root"], "state root")
    record = _absolute(p["apply_record_path"], "apply record")
    if not _observe_explicit_dir(state, "state root"):
        return      # read only from here: nothing is created to look
    try:
        fd = _open_absolute_dir(state, create=False)
        try:
            parent = _walk_dir(fd, _split_relative(_relative(record, state, "apply record"))[:-1], create=False)
        finally:
            os.close(fd)
        try:
            prior, _ = _read_at(parent, record.name, "apply record")
        finally:
            os.close(parent)
        if prior is None:
            return
        try:
            previous = _apply_record(json.loads(prior))["payload"]
        except (json.JSONDecodeError, ConfigurationError):
            return      # an unreadable record keeps its own refusal (existing apply record is unsafe) later in apply
    except ConfigurationError:
        return
    path = p["apply_record_path"]
    if previous["plan_digest"] != plan_env["payload_sha256"]:
        raise _error(f"an earlier setup already left its record at {path} for a different plan, and a record is never replaced, so nothing was written. "
                     "It matters because writing the files now would leave them with no record of what wrote them. "
                     "Next: choose Start over (S) in the setup wizard (it sets the old setup evidence aside), then run setup again")


def apply(plan_value: Any, *, confirmation: str, confirmation_ids: list[str] | tuple[str, ...] | set[str] | None = None,
          actor: str = "local-operator", fail_after: int | None = None) -> dict[str, Any]:
    plan_env = _plan(plan_value); p = plan_env["payload"]
    if confirmation != plan_env["payload_sha256"] or "PLAN_DIGEST" not in p["confirmations"]:
        raise _error("the plan digest was not confirmed, so nothing was written. Run `forgecommand setup apply` again with `--confirm` set to the plan's own payload digest")
    expected_confirmations = set(p["confirmations"])
    supplied_confirmations = set(confirmation_ids or ())
    if supplied_confirmations != expected_confirmations or any(not isinstance(value, str) for value in supplied_confirmations):
        raise _error("exact setup confirmation IDs are required")
    if not isinstance(actor, str) or not actor or len(actor) > 128:
        raise _error("setup actor is invalid")
    if p["preconditions"].get("uid") != os.getuid():
        raise _error("this plan was made by a different operating-system account than the one running it now, so nothing was written. Run the setup again as the account that will own the setup files (`forgecommand setup wizard --resume`), or make a new plan under this account")
    _refuse_conflicting_record(plan_env, p["inspection"]["payload"]["inputs"])
    _refuse_earlier_record(plan_env, p["inspection"]["payload"]["inputs"])
    recovered = _recover_apply_if_present(plan_env, actor, supplied_confirmations)
    if recovered is not None:
        return recovered
    # Global validation/reinspection happens before backups or directories.
    inputs = p["inspection"]["payload"]["inputs"]
    fresh = inspect(p["inspection"]["payload"]["profile"], config_root=inputs["config_root"], state_root=inputs["state_root"],
                    repository_roots=inputs["repository_roots"], endpoint_file=inputs["endpoint_file"], launcher_path=inputs["launcher_path"], unit_path=inputs["unit_path"],
                    omp_executable=inputs["omp_executable"], omp_configuration_root=inputs["omp_configuration_root"], git_executable=inputs.get("git_executable"),
                    api_listen=inputs.get("api_listen"), api_allow_origins=inputs.get("api_allow_origins"), dashboard_port=inputs.get("dashboard_port"),
                    worker_listen=inputs.get("worker_listen"), worker_names=inputs.get("worker_names"),
                    worker_allow_unspecified=bool(inputs.get("worker_allow_unspecified")),
                    env={"HOME": inputs["home"], "XDG_CONFIG_HOME": inputs["xdg_config_home"]},
                    recorded_at=p["inspection"]["payload"].get("recorded_at"))
    if fresh["payload_sha256"] != p["inspection_digest"]:
        # A persisted complete application is idempotent even though a fresh
        # inspection necessarily observes its managed output files.
        # Never create the state root merely to investigate a stale plan.
        # It can only contain a prior apply record if it already exists.
        if not _observe_explicit_dir(_absolute(inputs["state_root"], "state root"), "state root"):
            raise _error("the machine no longer matches what the plan was made from (a path, file or setting changed since you inspected it), so nothing was written. Make a new plan: run `forgecommand setup wizard --resume` (or `forgecommand setup inspect`, then `forgecommand setup plan`, then `forgecommand setup apply`, yourself)")
        retry_roots = _retained_roots(inputs)
        try:
            parent, name = _managed_parent(retry_roots, inputs, _absolute(p["apply_record_path"], "apply record"), create=False)
            try:
                prior, _ = _read_at(parent, name, "apply record")
            finally: os.close(parent)
            if prior is not None:
                old = json.loads(prior); previous = _apply_record(old)["payload"]
                if previous["plan_digest"] == plan_env["payload_sha256"]:
                    matching = True
                    for artifact in previous["artifacts"]:
                        parent, name = _managed_parent(retry_roots, inputs, _absolute(artifact["path"], "artifact"), create=False)
                        try: current, _ = _read_at(parent, name, "artifact")
                        finally: os.close(parent)
                        matching = matching and current is not None and hashlib.sha256(current).hexdigest() == artifact["applied_sha256"]
                    if matching:
                        return {"status": "ALREADY_APPLIED", "record": old}
        except (json.JSONDecodeError, ConfigurationError):
            pass
        finally:
            retry_roots.close()
        raise _error("the machine no longer matches what the plan was made from (a path, file or setting changed since you inspected it), so nothing was written. Make a new plan: run `forgecommand setup wizard --resume` (or `forgecommand setup inspect`, then `forgecommand setup plan`, then `forgecommand setup apply`, yourself)")
    actions = p["mutations"]
    for item in actions:
        target, backup = _absolute(item["path"], "mutation target"), _absolute(item["backup"], "backup")
        if hashlib.sha256(item["content"].encode()).hexdigest() != item["sha256"]:
            raise _error("mutation content digest changed")
        # Retained parent descriptors below are the authoritative race check;
        # do not preflight these names through a pathname here.
    roots = _retained_roots(inputs)
    completed: list[dict[str, Any]] = []
    completed_success = False
    previous_event: str | None = None
    sequence = 0
    record_path = _absolute(p["apply_record_path"], "apply record")
    try:
        _journal_chain(roots, inputs, plan_env["payload_sha256"])       # an unreadable journal folder for this plan refuses here, in its own plain sentence, before anything is written
    except BaseException:
        roots.close()
        raise
    try:
        # Persist the exact envelope before the first mutable operation.  A
        # later rollback authenticates this copy, never a caller-supplied
        # lookalike plan or apply record.
        _persisted_plan(roots, inputs, plan_env)
        # A completed rollback may be followed by a deliberate reapply of
        # this exact plan.  Continue its immutable chain; never reuse a
        # sequence number or create a disconnected second journal.
        sequence, previous_event = _event_cursor(_journal_chain(roots, inputs, plan_env["payload_sha256"]))
        previous_event = _journal_event(roots, inputs, plan_env["payload_sha256"], sequence, "APPLY_STARTED",
                                        {"mutation_count": len(actions)}, previous_event); sequence += 1
        record_parent, record_name = _managed_parent(roots, inputs, record_path)
        try:
            prior, _ = _read_at(record_parent, record_name, "apply record")
        finally:
            os.close(record_parent)
        if prior is not None:
            try:
                old = json.loads(prior); previous = _apply_record(old)["payload"]
            except (json.JSONDecodeError, ConfigurationError) as exc:
                raise _error("existing apply record is unsafe") from exc
            if previous.get("plan_digest") == plan_env["payload_sha256"]:
                same = True
                for artifact in previous["artifacts"]:
                    parent, name = _managed_parent(roots, inputs, _absolute(artifact["path"], "artifact"), create=False)
                    try:
                        current, _ = _read_at(parent, name, "artifact")
                    finally:
                        os.close(parent)
                    same = same and current is not None and hashlib.sha256(current).hexdigest() == artifact["applied_sha256"]
                if same:
                    _journal_event(roots, inputs, plan_env["payload_sha256"], sequence, "APPLY_ALREADY_COMPLETE", {}, previous_event)
                    return {"status": "ALREADY_APPLIED", "record": old}
        for item in actions:
            target, backup = _absolute(item["path"], "mutation target"), _absolute(item["backup"], "backup")
            target_parent, target_name = _managed_parent(roots, inputs, target)
            backup_parent, backup_name = _managed_parent(roots, inputs, backup)
            try:
                # The observed facts from inspection are checked through the
                # very parent descriptor that is retained for the replacement.
                old, old_info = _read_at(target_parent, target_name, "declared target")
                fact = p["preconditions"]["targets"].get(str(target))
                if not isinstance(fact, dict) or bool(old is not None) != fact["exists"] or (
                    old is not None and (hashlib.sha256(old).hexdigest() != fact["sha256"] or old_info is None or old_info.st_uid != fact["uid"])
                ):
                    raise _error("a file this plan was going to change was edited after the plan was made, so setup stopped without overwriting your edit (the file is left as it is). Setup puts back anything it had already written for this plan and reports it. Make a new plan: run `forgecommand setup wizard --resume` (or `forgecommand setup inspect`, then `forgecommand setup plan`, then `forgecommand setup apply`, yourself) so the plan starts from the file as it is now")
                previous_event = _journal_event(roots, inputs, plan_env["payload_sha256"], sequence, "MUTATION_INTENT",
                                                {"path": str(target), "previous_sha256": None if old is None else hashlib.sha256(old).hexdigest()}, previous_event); sequence += 1
                if old is not None:
                    backup_data, _ = _read_at(backup_parent, backup_name, "backup")
                    if backup_data is None:
                        _immutable_at(backup_parent, backup_name, old, "backup")
                    elif backup_data != old:
                        raise _error("declared backup exists with a different digest")
                    previous_event = _journal_event(roots, inputs, plan_env["payload_sha256"], sequence, "BACKUP_DURABLE",
                                                    {"path": str(target), "backup": str(backup)}, previous_event); sequence += 1
                _replace_checked(target_parent, target_name, item["content"].encode(), old, old_info,
                                 mode=0o755 if str(target) == inputs["launcher_path"] else 0o600)
                completed.append({"path": str(target), "backup": str(backup), "previous_sha256": None if old is None else hashlib.sha256(old).hexdigest(), "applied_sha256": item["sha256"]})
                previous_event = _journal_event(roots, inputs, plan_env["payload_sha256"], sequence, "MUTATION_APPLIED",
                                                completed[-1], previous_event); sequence += 1
            finally:
                os.close(target_parent); os.close(backup_parent)
            if fail_after is not None and len(completed) >= fail_after:
                raise RuntimeError("injected setup failure")
        completed_success = True
    except Exception as exc:
        rollback_errors: list[str] = []
        for artifact in reversed(completed):
            target = _absolute(artifact["path"], "target"); backup = _absolute(artifact["backup"], "backup")
            try:
                previous_event = _journal_event(roots, inputs, plan_env["payload_sha256"], sequence,
                                                "ROLLBACK_INTENT", {"path": str(target)}, previous_event); sequence += 1
                parent, name = _managed_parent(roots, inputs, target); backup_parent, backup_name = _managed_parent(roots, inputs, backup, create=False)
                try:
                    current, current_info = _read_at(parent, name, "applied artifact")
                    if current is None or hashlib.sha256(current).hexdigest() != artifact["applied_sha256"]:
                        raise _error("rollback refuses post-apply edit")
                    old, _ = _read_at(backup_parent, backup_name, "backup")
                    if old is None:
                        # No previous leaf: unlink only after the same-parent
                        # final read verified this exact applied artifact.
                        os.unlink(name, dir_fd=parent); os.fsync(parent)
                    else:
                        _replace_checked(parent, name, old, current, current_info,
                                         mode=0o755 if str(target) == inputs["launcher_path"] else 0o600)
                finally:
                    os.close(parent); os.close(backup_parent)
                previous_event = _journal_event(roots, inputs, plan_env["payload_sha256"], sequence,
                                                "ROLLBACK_APPLIED", {"path": str(target)}, previous_event); sequence += 1
            except Exception as rollback_exc:
                rollback_errors.append(f"{target}: {rollback_exc}")
        status = "ROLLBACK_INCOMPLETE" if rollback_errors else "ROLLED_BACK"
        try:
            previous_event = _journal_event(roots, inputs, plan_env["payload_sha256"], sequence, status,
                                            {"completed": completed, "rollback_errors": rollback_errors}, previous_event)
            # Compatibility outcome is immutable and carries the same chain.
            _write_outcome(roots, inputs, plan_env["payload_sha256"], "final", canonical_json_bytes({"plan_digest": plan_env["payload_sha256"], "status": status, "completed": completed, "rollback_errors": rollback_errors, "last_event_sha256": previous_event}), previous_event)
        except Exception as journal_exc:
            rollback_errors.append(f"journal: {journal_exc}")
        if rollback_errors:
            raise _error("apply failed part-way and the rollback is incomplete (rollback incomplete): putting the files back did not fully succeed, so some files may be left changed. Nothing is deleted. Look at the journal in the setup state folder to see which files, then run `forgecommand setup rollback` with --plan set to the setup plan file, --record to the apply record file and --confirm to the record's payload digest, to finish restoring the ones it lists") from exc
        raise _error(f"applying the plan failed part-way ({exc}), and every file it had written was put back as it was, so nothing is left half-done. Fix that cause, then run `forgecommand setup wizard --resume` (or `forgecommand setup apply` with the same plan) again") from exc
    finally:
        # The success path below writes its record while roots are still
        # retained; this branch is only for exceptional exits.
        if not completed_success:
            roots.close()
    payload = {"kind": "WorkstationSetupApplyRecord", "plan_digest": plan_env["payload_sha256"], "status": "APPLIED", "artifacts": completed,
               "journal_path": p["journal_path"], "rollback": p["rollback"], "actor": actor,
               "confirmation_ids": sorted(supplied_confirmations), **_record_binding(p)}
    record = envelope("WorkstationSetupApplyRecord", "apply-" + plan_env["payload_sha256"][:24], payload)
    try:
        parent, name = _managed_parent(roots, inputs, record_path)
        try:
            _immutable_at(parent, name, canonical_json_bytes(record), "apply record")
        finally: os.close(parent)
        previous_event = _journal_event(roots, inputs, plan_env["payload_sha256"], sequence, "APPLY_COMPLETE",
                                        {"record_digest": record["payload_sha256"]}, previous_event)
        return {"status": "APPLIED", "record": record}
    finally:
        roots.close()


def rollback(plan_value: Any, record_value: Any, *, confirmation: str) -> dict[str, Any]:
    plan_env = _plan(plan_value)
    record = _apply_record(record_value); p = record["payload"]
    if confirmation != record["payload_sha256"] or p.get("status") != "APPLIED" or p.get("plan_digest") != plan_env["payload_sha256"] or not isinstance(p.get("artifacts"), list):
        raise _error("apply-record digest confirmation is required")
    inputs = plan_env["payload"]["inspection"]["payload"]["inputs"]
    roots = _retained_roots(inputs)
    try:
        persisted_plan = _read_saved_plan(roots, inputs, plan_env["payload_sha256"])
        if persisted_plan != canonical_json_bytes(plan_env):
            raise _error("rollback plan is not the persisted authenticated plan")
        record_path = _absolute(plan_env["payload"]["apply_record_path"], "apply record")
        parent, name = _managed_parent(roots, inputs, record_path, create=False)
        try:
            persisted_record, _ = _read_at(parent, name, "persisted apply record")
        finally: os.close(parent)
        if persisted_record != canonical_json_bytes(record):
            raise _error("rollback record is not persisted apply evidence")
        allowed = {item["path"]: item for item in plan_env["payload"]["mutations"]}
        if {item.get("path") for item in p["artifacts"]} != set(allowed):
            raise _error("apply record declares an arbitrary artifact")
        events = _current_apply_events(_journal_chain(roots, inputs, plan_env["payload_sha256"]))
        if any(body["event"] in {"ROLLBACK_INTENT", "ROLLBACK_APPLIED"} for body, _ in events):
            return _resume_rollback(roots, inputs, plan_env, p["artifacts"], events)
        if any(body["event"] in {"ROLLBACK_COMPLETE", "ROLLBACK_ALREADY_COMPLETE", "ROLLED_BACK"} for body, _ in events):
            # `_resume_rollback` also authenticates the terminal state.
            synthetic = list(events)
            if not any(body["event"] == "ROLLBACK_INTENT" for body, _ in synthetic):
                raise _error("terminal rollback has no immutable operation chain")
            return _resume_rollback(roots, inputs, plan_env, p["artifacts"], synthetic)
        # Validate every current artifact before changing anything, or prove a
        # completed earlier rollback from its same retained descriptor state.
        before_state = True
        for item in p["artifacts"]:
            target = _absolute(item["path"], "artifact"); backup = _absolute(item["backup"], "backup")
            parent, name = _managed_parent(roots, inputs, target, create=False)
            backup_parent, backup_name = _managed_parent(roots, inputs, backup, create=False)
            try:
                current, current_info = _read_at(parent, name, "artifact")
                old, _ = _read_at(backup_parent, backup_name, "backup")
                if current is not None and hashlib.sha256(current).hexdigest() == item["applied_sha256"]:
                    before_state = False
                elif item["previous_sha256"] is None:
                    before_state = before_state and current is None
                else:
                    before_state = before_state and old is not None and current == old and hashlib.sha256(old).hexdigest() == item["previous_sha256"]
            finally:
                os.close(parent); os.close(backup_parent)
        if before_state:
            seq, chain = _event_cursor(events)
            _journal_event(roots, inputs, plan_env["payload_sha256"], seq, "ROLLBACK_ALREADY_COMPLETE", {}, chain)
            return {"status": "ALREADY_ROLLED_BACK", "plan_digest": p["plan_digest"]}
        for item in p["artifacts"]:
            parent, name = _managed_parent(roots, inputs, _absolute(item["path"], "artifact"), create=False)
            try:
                current, _ = _read_at(parent, name, "artifact")
                if current is None or hashlib.sha256(current).hexdigest() != item["applied_sha256"]:
                    raise _error("refusing rollback after post-apply edit")
            finally: os.close(parent)
    except Exception:
        roots.close()
        raise
    try:
        seq, chain = _event_cursor(events)
        for item in reversed(p["artifacts"]):
            target, backup = _absolute(item["path"], "artifact"), _absolute(item["backup"], "backup")
            planned = allowed[str(target)]
            if planned["backup"] != str(backup): raise _error("apply record backup is not declared by plan")
            parent, name = _managed_parent(roots, inputs, target, create=False)
            backup_parent, backup_name = _managed_parent(roots, inputs, backup, create=False)
            try:
                current, current_info = _read_at(parent, name, "artifact")
                old, _ = _read_at(backup_parent, backup_name, "backup")
                if item["previous_sha256"] is not None and (old is None or hashlib.sha256(old).hexdigest() != item["previous_sha256"]):
                    raise _error("backup digest does not match apply record")
                chain = _journal_event(roots, inputs, plan_env["payload_sha256"], seq, "ROLLBACK_INTENT", {"path": str(target)}, chain); seq += 1
                if old is None:
                    if current is None or hashlib.sha256(current).hexdigest() != item["applied_sha256"]:
                        raise _error("rollback refuses late artifact edit")
                    os.unlink(name, dir_fd=parent); os.fsync(parent)
                else:
                    _replace_checked(parent, name, old, current, current_info,
                                     mode=0o755 if str(target) == inputs["launcher_path"] else 0o600)
                chain = _journal_event(roots, inputs, plan_env["payload_sha256"], seq, "ROLLBACK_APPLIED", {"path": str(target)}, chain); seq += 1
            finally:
                os.close(parent); os.close(backup_parent)
        chain = _journal_event(roots, inputs, plan_env["payload_sha256"], seq, "ROLLBACK_COMPLETE", {}, chain)
        _terminal_outcome(roots, inputs, plan_env["payload_sha256"], "ROLLED_BACK", p["artifacts"], [], chain)
        return {"status": "ROLLED_BACK", "plan_digest": p["plan_digest"]}
    finally:
        roots.close()
