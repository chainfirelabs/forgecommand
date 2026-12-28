"""OMP's extracted native modules: one shared, read-only copy on disk instead of one copy per runner (F-044).

The installed OMP is a single compiled program that unpacks its native addons (about 313 MB) into
``$HOME/.omp/natives/<version>/`` on first start (OMP 18 directly, OMP 19 in one ``embedded-<hex>/`` sub-folder of it).  Each runner's HOME is its private state directory, which lives in the
memory-backed runtime directory, so every worker used to put 313 MB into RAM.  OMP does look for an already extracted addon
in that directory before it extracts, and it tolerates a directory it cannot write to (it then loads what is there), so:

* the controller prepares the cache ONCE per OMP build, on disk under ``<runtime>/omp-cache/<build digest>/natives``, by
  running the installed OMP in the same kind of sandbox as a worker (no network, no worktree, no task, no model) with that
  directory as its natives location, then records every extracted file's size and digest;
* every worker sandbox gets that directory bind-mounted READ-ONLY at the path OMP expects, so a worker can neither modify nor
  poison what later workers load;
* if the cache cannot be prepared or no longer matches its record, the runner gets a private per-runner copy on DISK
  (``<runtime>/natives-scratch-copies/<runner id>``, removed with the runner) rather than a copy in the runtime directory.

The sandbox's network isolation and every other mount are unchanged.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import secrets
import shutil
import stat
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from ..errors import ConductorError
from ..runner_dirs import NATIVES_SCRATCH_DIRECTORY, NATIVES_SCRATCH_MARKER, ensure_private_directory

CACHE_DIRECTORY = "omp-cache"
RECORD_NAME = "COMPLETE.json"
RECORD_SCHEMA = "forgecommand-omp-natives/1"
NATIVES_SANDBOX_PATH = "/state/.omp/natives"
PREPARE_TIMEOUT_SECONDS = 180
LOCK_WAIT_SECONDS = 240
RETRY_AFTER_FAILURE_SECONDS = 300
STALE_STAGING_SECONDS = 3600


@dataclass(frozen=True)
class NativesMount:
    """Where a runner's OMP natives come from and how they are mounted into its sandbox."""

    source: Path
    read_only: bool

    def arguments(self) -> tuple[str, ...]:
        return ("--ro-bind" if self.read_only else "--bind", str(self.source), NATIVES_SANDBOX_PATH)

    def prepare(self, runner_dir: Path) -> None:
        """Create a per-runner on-disk copy's directory and name it inside the runner directory, so it is removed with the runner.

        Called right after the runner directory is created; a shared read-only cache needs nothing.
        """
        if self.read_only:
            return
        marker = runner_dir / NATIVES_SCRATCH_MARKER
        fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, str(self.source).encode("utf-8"))
        finally:
            os.close(fd)
        try:
            os.mkdir(self.source, 0o700)
        except OSError as exc:
            raise ConductorError(
                f"The worker's OMP native modules cannot be stored on disk ({exc.strerror}). Starting it anyway would copy about 313 MB "
                f"into the memory-backed runtime directory, so no worker was started. Free disk space under {self.source.parent.parent} and retry."
            ) from exc


def sandbox_command(omp: Path, natives_dir: Path, *, bwrap: str = "/usr/bin/bwrap") -> list[str]:
    """The throwaway sandbox that lets OMP extract its natives: a worker's sandbox without worktree, configuration, network or task."""
    return [
        bwrap, "--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
        "--unshare-cgroup", "--unshare-net", "--cap-drop", "ALL", "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--ro-bind", str(omp.resolve()), "/opt/omp",
        "--tmpfs", "/state", "--bind", str(natives_dir), NATIVES_SANDBOX_PATH, "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--chdir", "/tmp", "--setenv", "HOME", "/state", "--setenv", "PI_CODING_AGENT_DIR", "/state", "--setenv", "PATH", "/usr/bin:/bin",
        "--setenv", "LANG", "C.UTF-8", "--setenv", "LC_ALL", "C.UTF-8",
        "--", "/opt/omp", "--no-extensions", "--no-skills", "--no-rules", "--no-lsp", "--no-pty", "--max-time", "60",
        "--approval-mode", "always-ask", "acp",
    ]


def _default_runner(command: list[str], timeout: float) -> None:
    subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout,
                   env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, check=False)


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _addon_parts(name: object) -> tuple[str, ...] | None:
    """A recorded addon name split into its parts: ``<file>.node`` or ``<sub-folder>/<file>.node``; None for anything else.

    Refuses absolute paths, ``.``/``..`` parts, empty parts, backslashes and NUL, and more than one sub-folder level.
    """
    if not isinstance(name, str) or not name.endswith(".node") or name.startswith("/") or "\\" in name or "\0" in name:
        return None
    parts = tuple(name.split("/"))
    if not 1 <= len(parts) <= 2 or any(part in ("", ".", "..") for part in parts):
        return None
    return parts


def _contains_link(tree: Path) -> bool:
    """Whether anything below ``tree`` is a symbolic link (the walk itself never follows one)."""
    for current, directories, names in os.walk(tree):
        for name in (*directories, *names):
            if stat.S_ISLNK(os.lstat(os.path.join(current, name)).st_mode):
                return True
    return False


_DIGESTS: dict[str, tuple[tuple[int, int], str]] = {}  # per process: hashing a 180 MB program once is enough


class OmpNativesCache:
    """Prepares and hands out the shared read-only natives cache for one OMP executable (one per controller root)."""

    def __init__(self, *, runtime_dir: Path, omp_executable: Path, cache_root: Path | None = None, bwrap: str = "/usr/bin/bwrap",
                 runner: Callable[[list[str], float], None] | None = None, clock: Callable[[], float] = time.monotonic) -> None:
        self.runtime_dir = Path(runtime_dir)
        self.omp = Path(omp_executable)
        self.cache_root = Path(cache_root) if cache_root is not None else self.runtime_dir / CACHE_DIRECTORY
        self.bwrap = bwrap
        self._runner = runner
        self._clock = clock
        self._failed_at: float | None = None
        self.last_problem: str | None = None

    # ------------------------------------------------------------------------------------------------ identity
    def build_digest(self) -> str:
        """SHA-256 of the installed OMP program (memoised on size and modification time)."""
        info = self.omp.stat()
        key = (info.st_size, info.st_mtime_ns)
        remembered = _DIGESTS.get(str(self.omp.resolve()))
        if remembered is None or remembered[0] != key:
            remembered = (key, file_sha256(self.omp))
            _DIGESTS[str(self.omp.resolve())] = remembered
        return remembered[1]

    def _directory(self, digest: str) -> Path:
        return self.cache_root / digest[:32]

    @staticmethod
    def _version(omp_version: str) -> str:
        name = omp_version.split("/", 1)[-1]
        if not name or "/" in name or name.startswith("."):
            raise ConductorError(f"The OMP version {omp_version!r} cannot name a natives cache.")
        return name

    # --------------------------------------------------------------------------------------------- validation
    def _record(self, digest: str, omp_version: str) -> dict[str, Any] | None:
        """The cache record when the cache for this OMP build is complete and still matches the files on disk, else None."""
        base = self._directory(digest)
        natives = base / "natives"
        try:
            for path in (self.cache_root, base, natives):
                info = os.lstat(path)
                if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
                    return None
            record = json.loads((base / RECORD_NAME).read_text(encoding="utf-8"))
            if (record.get("schema") != RECORD_SCHEMA or record.get("omp_sha256") != digest or record.get("omp_version") != omp_version
                    or not record.get("files")):
                return None
            version_dir = natives / self._version(omp_version)
            for name, expected in record["files"].items():
                parts = _addon_parts(name)
                if parts is None:
                    return None
                current = version_dir
                for folder in (None, *parts[:-1]):  # the version folder and at most one sub-folder: real directories, never links
                    current = current if folder is None else current / folder
                    info = os.lstat(current)
                    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                        return None
                info = os.lstat(current / parts[-1])
                if not stat.S_ISREG(info.st_mode) or info.st_size != expected["size"]:
                    return None
            return record
        except (OSError, ValueError, KeyError, TypeError, ConductorError):
            return None

    # -------------------------------------------------------------------------------------------- preparation
    def ensure_prepared(self, omp_version: str) -> Path | None:
        """The prepared, read-only natives directory for the installed OMP build, preparing it once; None when that is not possible."""
        try:
            digest = self.build_digest()
            if self._record(digest, omp_version) is not None:
                return self._directory(digest) / "natives"
            if self._failed_at is not None and self._clock() - self._failed_at < RETRY_AFTER_FAILURE_SECONDS:
                return None
            prepared = self._prepare(digest, omp_version)
            if prepared is None:
                self._failed_at = self._clock()
            return prepared
        except (OSError, ConductorError, subprocess.SubprocessError) as exc:
            self.last_problem = f"{type(exc).__name__}: {exc}"
            self._failed_at = self._clock()
            return None

    def _prepare(self, digest: str, omp_version: str) -> Path | None:
        self.cache_root.parent.mkdir(parents=True, exist_ok=True)
        ensure_private_directory(self.cache_root)  # it makes the folder and sets 0700 itself (a setgid parent would leave a plain mkdir at 2700)
        lock_fd = os.open(self.cache_root / ".prepare.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            deadline = self._clock() + LOCK_WAIT_SECONDS
            while True:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if self._clock() >= deadline:
                        self.last_problem = "another process kept the natives cache busy"
                        return None
                    time.sleep(0.5)
            if self._record(digest, omp_version) is not None:  # another process finished it while this one waited
                return self._directory(digest) / "natives"
            self._remove_stale_staging()
            staging = self.cache_root / f".staging-{os.getpid()}-{secrets.token_hex(4)}"
            natives = staging / "natives"
            os.mkdir(staging, 0o700)
            try:
                version_dir = natives / self._version(omp_version)
                os.makedirs(natives, mode=0o700)
                (self._runner or _default_runner)(sandbox_command(self.omp, natives, bwrap=self.bwrap), PREPARE_TIMEOUT_SECONDS)
                files = {} if _contains_link(natives) else self._extracted_files(version_dir)  # sealing must never follow a link
                if not files:
                    self.last_problem = "OMP did not extract any native addon in the preparation sandbox"
                    return None
                record = {"schema": RECORD_SCHEMA, "omp_sha256": digest, "omp_version": omp_version, "files": files,
                          "prepared_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
                (staging / RECORD_NAME).write_text(json.dumps(record, indent=2, sort_keys=True), encoding="utf-8")
                self._seal(natives)
                final = self._directory(digest)
                if final.exists():  # an incomplete or stale directory for this build: replace it
                    self._unseal(final)
                    shutil.rmtree(final)
                os.rename(staging, final)
                staging = None  # type: ignore[assignment]
                return final / "natives"
            finally:
                if staging is not None:
                    self._unseal(staging)
                    shutil.rmtree(staging, ignore_errors=True)
        finally:
            os.close(lock_fd)

    @staticmethod
    def _extracted_files(version_dir: Path) -> dict[str, dict[str, Any]]:
        """Every extracted addon, named by its path relative to ``natives/<version>/``; empty when the tree cannot be shared.

        OMP 18 unpacks ``<version>/pi_natives.*.node``; OMP 19 unpacks ``<version>/embedded-<hex>/pi_natives.*.node``.  The walk
        goes at most one sub-folder deep and never follows a link: a symbolic link, or an addon that is not a regular file,
        anywhere in that tree refuses the whole cache, so the runner gets its private copy instead.
        """
        files: dict[str, dict[str, Any]] = {}
        try:
            info = os.lstat(version_dir)
            if not stat.S_ISDIR(info.st_mode):
                return {}
            entries = [(entry.name, version_dir / entry.name) for entry in os.scandir(version_dir)]
            for name, path in sorted(entries):
                info = os.lstat(path)
                if stat.S_ISLNK(info.st_mode):
                    return {}
                if stat.S_ISDIR(info.st_mode):
                    entries_below = [(f"{name}/{entry.name}", path / entry.name) for entry in os.scandir(path)]
                    for relative, inner in sorted(entries_below):
                        inner_info = os.lstat(inner)
                        if stat.S_ISLNK(inner_info.st_mode):
                            return {}
                        if inner.suffix == ".node":
                            if not stat.S_ISREG(inner_info.st_mode):
                                return {}
                            if inner_info.st_size > 0 and _addon_parts(relative) is not None:
                                files[relative] = {"size": inner_info.st_size, "sha256": file_sha256(inner)}
                elif path.suffix == ".node":
                    if not stat.S_ISREG(info.st_mode):
                        return {}
                    if info.st_size > 0 and _addon_parts(name) is not None:
                        files[name] = {"size": info.st_size, "sha256": file_sha256(path)}
        except OSError:
            return {}
        return files

    @staticmethod
    def _seal(natives: Path) -> None:
        """Make the prepared tree read-only for everyone (files 0444, directories 0555)."""
        for current, _directories, names in os.walk(natives, topdown=False):
            for name in names:
                os.chmod(os.path.join(current, name), 0o444)
            os.chmod(current, 0o555)

    @staticmethod
    def _unseal(path: Path) -> None:
        for current, directories, _names in os.walk(path):
            os.chmod(current, 0o700)
        os.chmod(path, 0o700)

    def _remove_stale_staging(self) -> None:
        cutoff = time.time() - STALE_STAGING_SECONDS
        try:
            entries = list(self.cache_root.iterdir())
        except OSError:
            return
        for entry in entries:
            if entry.name.startswith(".staging-") and not entry.is_symlink():
                try:
                    if entry.stat().st_mtime < cutoff:
                        self._unseal(entry)
                        shutil.rmtree(entry, ignore_errors=True)
                except OSError:
                    continue

    # ------------------------------------------------------------------------------------------------- mounts
    def mount_for(self, runner_id: str, omp_version: str) -> NativesMount:
        """The natives mount for one runner: the shared read-only cache, or a private on-disk copy when the cache is unavailable."""
        prepared = self.ensure_prepared(omp_version)
        if prepared is not None:
            return NativesMount(prepared, True)
        scratch_root = self.runtime_dir / NATIVES_SCRATCH_DIRECTORY
        try:
            self.runtime_dir.mkdir(parents=True, exist_ok=True)
            ensure_private_directory(scratch_root)  # it makes the folder and sets 0700 itself (a setgid parent would leave a plain mkdir at 2700)
        except (OSError, ConductorError) as exc:
            raise ConductorError(
                f"The worker's OMP native modules cannot be stored on disk ({exc}). Starting it anyway would copy about 313 MB into the "
                f"memory-backed runtime directory, so no worker was started. Free disk space under {self.runtime_dir} and retry."
            ) from exc
        return NativesMount(scratch_root / runner_id, False)
