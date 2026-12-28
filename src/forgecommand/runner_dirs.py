"""Private directories for ACP runners (FR-16).

Each ACP runner owns a small directory holding its control socket, inference forwarder socket, token, configuration, and
state.  The directory used to live under a predictable, group-writable name in ``/tmp`` that was never cleaned, so another
local user could pre-create or symlink the namespace and swap the token or socket entries.  Now:

* the base is ``$XDG_RUNTIME_DIR/forgecommand/<namespace>`` when that directory is private to this user, otherwise a
  per-user directory in ``/tmp``;
* every directory on the way is created 0700 and verified with ``lstat`` before use (owner is this user, not a symlink,
  mode exactly 0700); anything else is refused, never repaired or adopted;
* the longest socket path under the runner directory must fit an ``AF_UNIX`` address (``sun_path``), or the next base is
  tried and finally the dispatch is refused in plain language;
* a runner directory is removed only after the caller has proved the runner stopped and its capacity was released.

Nothing here decides *when* a runner is dead; callers reuse the controller's existing proof-of-stop paths.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
from pathlib import Path
from typing import Mapping

from .errors import ConductorError

# An AF_UNIX filesystem address is at most 108 bytes including the terminating NUL.
SUN_PATH_LIMIT = 107
# Every socket the controller binds inside a runner directory; the longest name sets the budget.
SOCKET_NAMES = ("control.sock", "inf.sock")
XDG_SUBDIRECTORY = "forgecommand"
# Where the legacy per-user fallback namespaces live.  Module level so a test suite can point the cross-namespace sweep at a
# scratch directory instead of the machine's real /tmp.
TMP_BASE = Path("/tmp")
TMP_PREFIX = "forgecommand-acp-"
_XDG_NAMESPACE = re.compile(r"[0-9a-f]{12}")
_TMP_NAMESPACE = re.compile(r"forgecommand-acp-(?:[0-9]+-)?[0-9a-f]{12,16}")
# A runner whose OMP natives could not come from the shared read-only cache gets a per-runner copy on DISK (never in the
# memory-backed runtime directory); this file inside the runner directory names it so it is removed with the runner.
NATIVES_SCRATCH_MARKER = "natives-scratch"
NATIVES_SCRATCH_DIRECTORY = "natives-scratch-copies"


class RunnerDirectoryError(ConductorError):
    """The runner directory cannot be made safely."""


def namespace_for(root: str | Path) -> str:
    """Short per-controller namespace (short on purpose: it is part of every socket path)."""
    return hashlib.sha256(str(root).encode("utf-8")).hexdigest()[:12]


def legacy_namespace_for(root: str | Path) -> str:
    """The namespace older releases used under ``/tmp/forgecommand-acp-<namespace>``."""
    return hashlib.sha256(str(root).encode("utf-8")).hexdigest()[:16]


def check_private_directory(path: Path) -> None:
    """Raise unless ``path`` is a real directory owned by this user with mode exactly 0700."""
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise RunnerDirectoryError(f"The runner directory {path} cannot be inspected ({exc.strerror}). No worker was started.") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise RunnerDirectoryError(
            f"{path} is a link or not a directory. Another process may have put it there, so no worker was started. "
            "Inspect it, remove it yourself if it is stale, then retry."
        )
    if info.st_uid != os.geteuid():
        raise RunnerDirectoryError(
            f"{path} is owned by another user (uid {info.st_uid}). Workers keep their tokens and sockets there, so no worker was started. "
            "Remove or rename it as an administrator, then retry."
        )
    if stat.S_IMODE(info.st_mode) != 0o700:
        raise RunnerDirectoryError(
            f"{path} has mode {stat.S_IMODE(info.st_mode):04o} instead of 0700, so other users could reach worker tokens and sockets. "
            "No worker was started; run chmod 700 on it only if you created it, otherwise remove it."
        )


def ensure_private_directory(path: Path) -> None:
    """Create ``path`` 0700 if absent (the parent must exist), then verify it; never adopt a directory that fails the check."""
    created = False
    try:
        os.mkdir(path, 0o700)
        created = True
    except FileExistsError:
        pass
    except OSError as exc:
        raise RunnerDirectoryError(f"The runner directory {path} cannot be created ({exc.strerror}). No worker was started.") from exc
    if created:
        os.chmod(path, 0o700)  # the umask can only remove bits, but make the mode independent of it
    check_private_directory(path)


def socket_path_fits(runner_dir: Path) -> bool:
    return all(len(os.fsencode(str(runner_dir / name))) <= SUN_PATH_LIMIT for name in SOCKET_NAMES)


def _xdg_base(root: str | Path, environ: Mapping[str, str]) -> Path | None:
    value = environ.get("XDG_RUNTIME_DIR")
    if not value or not os.path.isabs(value):
        return None
    runtime = Path(value)
    try:
        check_private_directory(runtime)
    except RunnerDirectoryError:
        return None  # not a private per-user runtime directory: fall back instead of trusting it
    return runtime / XDG_SUBDIRECTORY / namespace_for(root)


def _tmp_base(root: str | Path, tmp_dir: Path) -> Path:
    return tmp_dir / f"{TMP_PREFIX}{os.geteuid()}-{namespace_for(root)}"


def runner_directory(root: str | Path, runner_id: str, *, environ: Mapping[str, str] | None = None, tmp_dir: Path | None = None) -> Path:
    """The path of the runner's directory, with its (verified, private) base created.  The runner directory itself is not created.

    Raises :class:`RunnerDirectoryError` when no safe base exists or the socket path would not fit.
    """
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", str(runner_id)):
        raise RunnerDirectoryError("The runner identifier is not a safe directory name. No worker was started.")
    environ = os.environ if environ is None else environ
    tmp_dir = TMP_BASE if tmp_dir is None else tmp_dir   # F-084: the same base the cross-namespace sweep reads, so a test suite's scratch base holds everything it creates
    problems: list[str] = []
    xdg = _xdg_base(root, environ)
    if xdg is not None:
        candidate = xdg / runner_id
        if socket_path_fits(candidate):
            # An existing namespace that is foreign, linked, or loose is refused, not worked around: it may be hostile.
            ensure_private_directory(xdg.parent)
            ensure_private_directory(xdg)
            return candidate
        else:
            problems.append(f"{candidate} is too long for a Unix socket address ({SUN_PATH_LIMIT} bytes)")
    base = _tmp_base(root, tmp_dir)
    candidate = base / runner_id
    if not socket_path_fits(candidate):
        problems.append(f"{candidate} is too long for a Unix socket address ({SUN_PATH_LIMIT} bytes)")
        raise RunnerDirectoryError(
            "No private directory short enough for the worker's sockets is available. " + "; ".join(problems)
            + ". Start the controller with a shorter root path or an XDG_RUNTIME_DIR, then retry. No worker was started."
        )
    try:
        ensure_private_directory(base)
    except RunnerDirectoryError as exc:
        raise RunnerDirectoryError(str(exc) + (" (" + "; ".join(problems) + ")" if problems else "")) from exc
    return candidate


def namespace_directories(root: str | Path, *, environ: Mapping[str, str] | None = None, tmp_dir: Path | None = None) -> list[Path]:
    """Existing namespace directories that belong to this controller root (new and legacy layouts); nothing is created."""
    environ = os.environ if environ is None else environ
    tmp_dir = TMP_BASE if tmp_dir is None else tmp_dir
    found: list[Path] = []
    xdg = _xdg_base(root, environ)
    candidates = ([xdg] if xdg is not None else []) + [_tmp_base(root, tmp_dir), tmp_dir / f"{TMP_PREFIX}{legacy_namespace_for(root)}"]
    for candidate in candidates:
        try:
            info = os.lstat(candidate)
        except OSError:
            continue
        if stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode) and info.st_uid == os.geteuid():
            found.append(candidate)
    return found


def _is_controller_layout(path: Path, runner_id: str, tmp_dir: Path) -> bool:
    if path.name != runner_id:
        return False
    parent = path.parent
    if parent.parent == tmp_dir and _TMP_NAMESPACE.fullmatch(parent.name):
        return True
    return parent.parent.name == XDG_SUBDIRECTORY and bool(_XDG_NAMESPACE.fullmatch(parent.name))


def remove_natives_scratch(runner_dir: Path, runner_id: str) -> bool:
    """Remove the per-runner on-disk natives copy named by the runner directory's marker (if any).

    Only a real directory named exactly ``<scratch directory>/<runner_id>`` owned by this user is removed; anything else the
    marker points at is ignored.  Returns True when a copy was removed.
    """
    marker = Path(runner_dir) / NATIVES_SCRATCH_MARKER
    try:
        fd = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            text = os.read(fd, 4096).decode("utf-8", "replace").strip()
        finally:
            os.close(fd)
        scratch = Path(text)
        info = os.lstat(scratch)
    except (OSError, ValueError):
        return False
    if (not scratch.is_absolute() or scratch.name != runner_id or scratch.parent.name != NATIVES_SCRATCH_DIRECTORY
            or stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()):
        return False
    _rmtree(scratch)
    return True


def _rmtree(path: Path) -> None:
    """``shutil.rmtree`` that also removes trees holding read-only directories (an extracted cache can be 0555); never follows links."""
    for current, directories, _files in os.walk(path, followlinks=False):
        for name in [""] + directories:
            target = os.path.join(current, name) if name else current
            try:
                info = os.lstat(target)
                if stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode) and info.st_uid == os.geteuid() and (info.st_mode & 0o700) != 0o700:
                    os.chmod(target, 0o700)
            except OSError:
                pass
    shutil.rmtree(path)


def remove_runner_directory(path: str | Path, runner_id: str, *, tmp_dir: Path | None = None) -> bool:
    """Remove one runner directory the caller has already proved idle.  Returns True when something was removed.

    The call refuses (returns False) for anything that is not exactly a controller runner directory: wrong layout, a link,
    another owner, or a loose mode.  It never follows links and never removes the namespace directory unless it is empty.
    The runner's per-runner on-disk natives copy, if it has one, is removed with it.
    """
    runner_dir = Path(path)
    tmp_dir = TMP_BASE if tmp_dir is None else tmp_dir
    if not _is_controller_layout(runner_dir, runner_id, tmp_dir):
        return False
    try:
        info = os.lstat(runner_dir)
        parent_info = os.lstat(runner_dir.parent)
    except OSError:
        return False
    for item in (info, parent_info):
        if stat.S_ISLNK(item.st_mode) or not stat.S_ISDIR(item.st_mode) or item.st_uid != os.geteuid():
            return False
    if stat.S_IMODE(info.st_mode) & 0o077:
        return False
    remove_natives_scratch(runner_dir, runner_id)
    _rmtree(runner_dir)
    try:
        os.rmdir(runner_dir.parent)  # only succeeds when no other runner remains
    except OSError:
        pass
    return True


def all_namespace_directories(*, environ: Mapping[str, str] | None = None, tmp_dir: Path | None = None) -> list[Path]:
    """Every controller namespace directory this user owns (any controller root, throwaway qualification roots included).

    Only real directories owned by this user with the controller's own naming are listed; nothing is created.
    """
    environ = os.environ if environ is None else environ
    tmp_dir = TMP_BASE if tmp_dir is None else tmp_dir
    found: list[Path] = []
    value = environ.get("XDG_RUNTIME_DIR")
    if value and os.path.isabs(value):
        runtime = Path(value)
        try:
            check_private_directory(runtime)
            candidates = sorted((runtime / XDG_SUBDIRECTORY).iterdir())
        except (RunnerDirectoryError, OSError):
            candidates = []
        found.extend(path for path in candidates if _XDG_NAMESPACE.fullmatch(path.name) and _owned_directory(path))
    try:
        tmp_entries = sorted(tmp_dir.iterdir())
    except OSError:
        tmp_entries = []
    found.extend(path for path in tmp_entries if _TMP_NAMESPACE.fullmatch(path.name) and _owned_directory(path))
    return found


def _owned_directory(path: Path) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode) and info.st_uid == os.geteuid()
