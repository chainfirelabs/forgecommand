"""Removal of ACP runner directories whose runner has provably ended (F-044).

A runner directory (``runner_dirs``) holds a control token, sockets, configuration, session databases and the supervisor
log.  It normally goes away with the run (``reap_acp_runner_directories``), but a killed controller, a killed
``qualification run`` or an abandoned throwaway qualification root can leave it behind; such directories used to fill the
memory-backed runtime directory.  This module decides, from evidence only, whether a directory is dead, and removes the dead
ones.  Everything else is kept and reported (fail closed).

A directory is removed only when ALL of these hold:

* it belongs to this controller: the database its ``supervisor.json`` names is this controller's database (or lies in this
  controller's own qualification area).  The runtime directory is shared by every controller of the same user, and a test
  or qualification controller leaves directories there that name a database elsewhere; those are reported apart and are
  never removed or counted against this controller (F-084).  A directory that names no usable database stays with this
  controller and is judged as before (unreadable record: UNKNOWN, kept);
* it is a real directory owned by this user with mode 0700, inside a controller namespace (``runner_dirs`` re-checks);
* no running process has the directory in its command line (the detached supervisor and the sandbox that wraps OMP both do,
  so an orphaned worker is noticed even when the supervisor itself is gone);
* the supervisor's exclusive attempt lock is free (it is held for the supervisor's whole life);
* the controller's durable runner record (found through the directory's own ``supervisor.json``) is readable and its
  recorded process identity (pid + boot id + start ticks) is provably absent: the pid is gone, or now belongs to a
  different process, or the directory is old enough that no supervisor was ever launched from it.

The lock is held while the directory is removed, so a supervisor cannot start in a directory that is being deleted.
Nothing outside a runner directory is touched.  The controller's results live in its database, worktrees and result files,
never here; the only diagnostic text that exists nowhere else (the supervisor log and mediated terminal output) is copied,
bounded and redacted, into ``<runtime>/runner-evidence/<runner id>_<YYYY-MM-DD_HH-MM-SS>/`` before the directory is removed, and a directory whose
evidence cannot be saved is kept.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import sqlite3
import stat
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping
from urllib.parse import quote

from .errors import ConductorError
from .file_names import create_person_path, current_moment, moment_text
from .evidence import bounded_redacted
from . import runner_dirs
from .runtime.workspace_view import remove_view, view_directory
from .runner_dirs import all_namespace_directories, ensure_private_directory, remove_runner_directory
from .runtime.acp import process_absent, process_identity

LIVE, DEAD, UNKNOWN = "LIVE", "DEAD", "UNKNOWN"
# A directory younger than this may belong to a dispatch that is still starting its supervisor; it is never judged dead.
STARTUP_GRACE_SECONDS = 600
EVIDENCE_DIRECTORY = "runner-evidence"
QUALIFICATION_DIRECTORY = "qualification"   # the same name as qualification_run.RUN_DIRECTORY
SKILL_FIXTURE_DIRECTORY = "skill-fixtures"  # the same name as skill_fixtures.RUN_DIRECTORY (FC-23.3: a skill fixture check keeps its throwaway roots there, as a qualification run does in the folder above)
MAX_EVIDENCE_ENTRIES = 200            # oldest preserved evidence beyond this is pruned
SUPERVISOR_LOG_TAIL_BYTES = 65536
TERMINAL_LOG_TAIL_BYTES = 32768
MAX_TERMINAL_LOGS = 8
MAX_CONFIG_BYTES = 8 * 1024 * 1024
MAX_WALK_ENTRIES = 200_000
# doctor: more than this much runner data, or this many leftovers, is reported as degraded
DOCTOR_BYTES_LIMIT = 1024 ** 3
DOCTOR_LEFTOVER_LIMIT = 20
_RUNNER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
CLEAN_COMMAND = "forgecommand runners clean"
NOTHING_OF_ITS_OWN = "Nothing of this controller's was left to clean."


def other_controller_reason(item: Mapping[str, Any]) -> str:
    """Why a directory is not this controller's, in plain words."""
    database = item.get("database")
    if item.get("database_exists"):
        return f"it belongs to another ForgeCommand controller, whose database {database} is elsewhere; it is never touched from here"
    return f"it belongs to another ForgeCommand controller, whose database {database} no longer exists; it is never touched from here"


def other_controllers_sentence(items: list[Mapping[str, Any]]) -> str:
    """The one plain-language line that explains directories of other controllers and what the person can do."""
    gone = sum(1 for item in items if not item.get("database_exists"))
    present = len(items) - gone
    where = []
    if gone:
        where.append(f"{gone} whose database no longer exists")
    if present:
        where.append(f"{present} whose database is elsewhere")
    noun = "directory belongs" if len(items) == 1 else "directories belong"
    return (f"{len(items)} {noun} to another ForgeCommand controller ({' and '.join(where)}), often left by a test or qualification run. "
            "This controller never removes them and they do not count against its health; delete them yourself "
            "when no ForgeCommand test or qualification run is using them.")


@dataclass
class Inspection:
    """What is known about one runner directory.  ``lock_fd`` (when set) is the held, exclusive attempt lock."""

    path: Path
    runner_id: str
    verdict: str
    reason: str
    bytes: int = 0
    lock_fd: int | None = field(default=None, repr=False)

    def release(self) -> None:
        if self.lock_fd is not None:
            try:
                os.close(self.lock_fd)  # closing drops the flock
            finally:
                self.lock_fd = None

    def to_object(self) -> dict[str, Any]:
        return {"runner_id": self.runner_id, "path": str(self.path), "verdict": self.verdict, "reason": self.reason, "bytes": self.bytes}


@dataclass
class SweepReport:
    dry_run: bool
    removed: list[dict[str, Any]] = field(default_factory=list)
    kept: list[dict[str, Any]] = field(default_factory=list)
    preserved: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    other_controllers: list[dict[str, Any]] = field(default_factory=list)   # F-084: directories of another controller, never touched

    @property
    def bytes_freed(self) -> int:
        return sum(int(item.get("bytes", 0)) for item in self.removed)

    def to_object(self) -> dict[str, Any]:
        return {
            "dry_run": self.dry_run, "removed_count": len(self.removed), "kept_count": len(self.kept), "bytes_freed": self.bytes_freed,
            "removed": self.removed[:100], "kept": self.kept[:100], "evidence_preserved_for": self.preserved[:100], "problems": self.problems[:20],
            "other_controllers_count": len(self.other_controllers), "other_controllers": self.other_controllers[:100],
            "next": self.next_steps(),
        }

    def next_steps(self) -> list[str]:
        steps: list[str] = []
        unknown = [item for item in self.kept if item["verdict"] == UNKNOWN]
        live = [item for item in self.kept if item["verdict"] == LIVE]
        if self.dry_run and self.removed:
            steps.append(f"Remove them: {CLEAN_COMMAND}")
        if unknown:
            steps.append(f"{len(unknown)} directories were kept because their runner could not be proved gone; look at the reasons above, "
                         "and delete one yourself only when you are sure no worker uses it.")
        if live:
            steps.append(f"{len(live)} directories belong to a running worker and were left alone; run {CLEAN_COMMAND} again after the worker ends.")
        if self.other_controllers:
            steps.append(other_controllers_sentence(self.other_controllers))
        return steps

    @property
    def nothing_of_its_own(self) -> bool:
        """True when this controller owned no runner directory at all (it may still have seen another controller's)."""
        return not (self.removed or self.kept or self.problems)

    def summary(self) -> dict[str, Any]:
        """The bounded form callers (recover, qualification) put into their own result."""
        return {"removed": [item["runner_id"] for item in self.removed][:50], "removed_count": len(self.removed), "bytes_freed": self.bytes_freed,
                "kept": [{"runner_id": item["runner_id"], "verdict": item["verdict"], "reason": item["reason"]} for item in self.kept][:20],
                "kept_count": len(self.kept), "problems": self.problems[:5], "other_controllers_count": len(self.other_controllers)}


def _size(number: int) -> str:
    value = float(number)
    for unit in ("bytes", "KiB", "MiB", "GiB"):
        if value < 1024 or unit == "GiB":
            return f"{int(value)} bytes" if unit == "bytes" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{number} bytes"


def format_report(report: SweepReport) -> str:
    """Plain-language text for ``forgecommand runners clean``: what was removed, what was kept and why, what to do next."""
    verb = "would remove" if report.dry_run else "removed"
    lines = [f"Runner directories: {verb} {len(report.removed)} ({_size(report.bytes_freed)}), kept {len(report.kept)}."]
    for item in report.removed[:20]:
        lines.append(f"  {verb}: {item['runner_id']} ({_size(item['bytes'])}) - {item['reason']}")
    if len(report.removed) > 20:
        lines.append(f"  ... and {len(report.removed) - 20} more")
    for item in report.kept[:20]:
        lines.append(f"  kept: {item['runner_id']} [{item['verdict'].lower()}] - {item['reason']}")
    if len(report.kept) > 20:
        lines.append(f"  ... and {len(report.kept) - 20} more kept")
    for problem in report.problems[:10]:
        lines.append(f"  problem: {problem}")
    for item in report.other_controllers[:20]:
        lines.append(f"  not ours: {item['runner_id']} ({_size(item['bytes'])}) - {other_controller_reason(item)}")
    if len(report.other_controllers) > 20:
        lines.append(f"  ... and {len(report.other_controllers) - 20} more not ours")
    for step in report.next_steps():
        lines.append(f"Next: {step}")
    if report.nothing_of_its_own:
        lines.append(NOTHING_OF_ITS_OWN if report.other_controllers else "No runner directories were found; nothing needs cleaning.")
    return "\n".join(lines)


# ------------------------------------------------------------------------------------------------------------ probes
def tree_bytes(path: Path) -> int:
    """Apparent size of a tree, bounded in work (never follows links); an unreadable part counts as zero."""
    total, seen = 0, 0
    stack = [str(path)]
    while stack and seen < MAX_WALK_ENTRIES:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    seen += 1
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    total += info.st_size
                    if stat.S_ISDIR(info.st_mode):
                        stack.append(entry.path)
        except OSError:
            continue
    return total


PROCESS_SCAN_SECONDS = 20.0


def _scan_process_table() -> bytes | None:
    chunks: list[bytes] = []
    own, uid = str(os.getpid()), os.geteuid()
    try:
        names = os.listdir("/proc")
    except OSError:
        return None
    for name in names:
        if not name.isdigit() or name == own:
            continue
        try:
            # Only this user's processes can hold this user's private directories.  Other users' processes are skipped without
            # opening them: reading a busy foreign process (a model server loading gigabytes) can block for many seconds.
            if os.stat(f"/proc/{name}").st_uid != uid:
                continue
            with open(f"/proc/{name}/cmdline", "rb") as handle:
                chunks.append(handle.read(1 << 16).replace(b"\0", b"\n"))
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue  # gone, or not ours to read
        except OSError:
            return None
    return b"\n".join(chunks)


def _process_table() -> bytes | None:
    """The command lines of this user's processes (own process excluded), or None when they cannot be read in time.

    The scan runs in a helper thread with a deadline so a process that stalls the kernel's /proc read can never hang the sweep;
    a late or failed scan makes every directory UNKNOWN (kept).
    """
    outcome: list[bytes | None] = []
    worker = threading.Thread(target=lambda: outcome.append(_scan_process_table()), name="forgecommand-process-scan", daemon=True)
    worker.start()
    worker.join(PROCESS_SCAN_SECONDS)
    return outcome[0] if outcome else None


def _referenced(path: Path, table: bytes) -> bool:
    return re.search(re.escape(os.fsencode(str(path))) + rb"(?:/|\n|$)", table) is not None


def _read_bounded(path: Path, limit: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError("not a regular file")
        if info.st_size > limit:
            raise OSError("too large")
        return os.read(fd, limit + 1)
    finally:
        os.close(fd)


def _recorded_run(config: Mapping[str, Any], runner_id: str) -> dict[str, Any] | None:
    """The controller's durable record of this runner, read through a read-only connection; raises when unreadable."""
    database = config.get("database")
    if not isinstance(database, str) or not os.path.isabs(database) or not os.path.isfile(database):
        raise OSError("the controller database named by this directory is not available")
    connection = sqlite3.connect(f"file:{quote(database)}?mode=ro", uri=True, timeout=2.0)
    try:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            "SELECT state,pid,boot_id,process_start_ticks FROM runtime_runs WHERE runner_id=?", (runner_id,)).fetchone()
    finally:
        connection.close()
    return None if row is None else dict(row)


def inspect_runner_directory(path: Path, *, table: bytes | None, now: float | None = None, hold_lock: bool = True,
                             grace_seconds: float = STARTUP_GRACE_SECONDS) -> Inspection:
    """Decide LIVE / DEAD / UNKNOWN for one runner directory.  With ``hold_lock`` a DEAD verdict returns with the attempt lock held.

    ``grace_seconds`` is how recently a directory may have changed and still be treated as possibly starting; a caller that has
    itself just proved the run stopped (a confirmed cancellation) passes 0.
    """
    now = time.time() if now is None else now
    runner_id = path.name

    def verdict(kind: str, reason: str, lock_fd: int | None = None) -> Inspection:
        return Inspection(path, runner_id, kind, reason, tree_bytes(path), lock_fd)

    try:
        info = os.lstat(path)
    except OSError as exc:
        return verdict(UNKNOWN, f"it cannot be inspected ({exc.strerror})")
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        return verdict(UNKNOWN, "it is a link or not a directory, so it was not created by the controller; it is never touched")
    if info.st_uid != os.geteuid():
        return verdict(UNKNOWN, "it is owned by another user; it is never touched")
    if stat.S_IMODE(info.st_mode) & 0o077:
        return verdict(UNKNOWN, "its mode is looser than 0700, so it may not be the controller's own; inspect it before removing it")
    if not _RUNNER_NAME.fullmatch(runner_id):
        return verdict(UNKNOWN, "its name is not a runner identifier")
    if table is None:
        return verdict(UNKNOWN, "the process table cannot be read, so a running worker cannot be ruled out")
    if _referenced(path, table):
        return verdict(LIVE, "a running process (the supervisor or its sandbox) still uses this directory")
    # Every file a starting dispatch creates (the supervisor creates its lock last) updates the directory's own time, so a
    # recently changed directory may be mid-start and is judged before anything is probed or locked.
    age = now - info.st_mtime
    if age < grace_seconds:
        return verdict(UNKNOWN, "it changed within the last few minutes, so a dispatch may still be starting its supervisor; it is judged again later")
    lock_fd: int | None = None
    try:
        lock_path = path / "attempt.lock"
        try:
            lock_fd = os.open(lock_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            lock_fd = None
        except OSError as exc:
            return verdict(UNKNOWN, f"its attempt lock cannot be inspected ({exc.strerror})")
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return verdict(LIVE, "a supervisor still holds its attempt lock")
            except OSError as exc:
                return verdict(UNKNOWN, f"its attempt lock cannot be inspected ({exc.strerror})")
        try:
            config = json.loads(_read_bounded(path / "supervisor.json", MAX_CONFIG_BYTES))
        except FileNotFoundError:
            keep = lock_fd if hold_lock else None
            if keep is None and lock_fd is not None:
                os.close(lock_fd)
            lock_fd = None
            return verdict(DEAD, "no supervisor was ever launched from this directory (setup stopped before launch)", keep)
        except (OSError, ValueError) as exc:
            return verdict(UNKNOWN, f"its supervisor configuration cannot be read ({type(exc).__name__}), so the recorded runner identity is unknown")
        if not isinstance(config, dict) or config.get("runner_id") != runner_id:
            return verdict(UNKNOWN, "its supervisor configuration does not name this runner, so the recorded runner identity is unknown")
        try:
            run = _recorded_run(config, runner_id)
        except (OSError, sqlite3.Error) as exc:
            return verdict(UNKNOWN, f"the controller's record of this runner cannot be read ({type(exc).__name__}: {exc})")
        if run is None:
            return verdict(UNKNOWN, "the controller database has no record of this runner, so its process identity is unknown")
        pid, boot_id, ticks = run["pid"], run["boot_id"], run["process_start_ticks"]
        if not isinstance(pid, int) or isinstance(pid, bool):
            reason = "its supervisor never recorded a process, none is running, and the lock is free"
        else:
            observed = process_identity(pid)
            if observed is not None:
                if not boot_id or not ticks:
                    return verdict(UNKNOWN, f"process {pid} exists but the recorded runner identity is incomplete")
                if observed.boot_id == boot_id and observed.start_ticks == ticks:
                    return verdict(LIVE, f"the recorded runner process {pid} is still running")
                reason = f"the recorded runner process {pid} is gone (that number now belongs to a different process)"
            elif process_absent(pid):
                reason = f"the recorded runner process {pid} no longer exists"
            else:
                return verdict(UNKNOWN, f"the state of the recorded runner process {pid} cannot be read")
        keep = lock_fd if hold_lock else None
        if keep is None and lock_fd is not None:
            os.close(lock_fd)
        lock_fd = None
        return verdict(DEAD, reason, keep)
    finally:
        if lock_fd is not None:
            os.close(lock_fd)


# ----------------------------------------------------------------------------------------------------------- evidence
def _tail(path: Path, limit: int) -> tuple[bytes, int] | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size == 0:
            return None
        os.lseek(fd, max(0, info.st_size - limit), os.SEEK_SET)
        return os.read(fd, limit), info.st_size
    finally:
        os.close(fd)


def preserve_evidence(runner_dir: Path, evidence_root: Path, reason: str) -> bool:
    """Copy the supervisor log tail and terminal output tails (bounded, redacted) to ``evidence_root/<runner id>/``.

    Returns True when something was saved.  Raises OSError when saving fails; the caller then keeps the directory.
    """
    runner_id = runner_dir.name
    sources: list[tuple[str, Path, int]] = [("supervisor.log", runner_dir / "supervisor.log", SUPERVISOR_LOG_TAIL_BYTES)]
    try:
        logs = sorted(path for path in (runner_dir / "artifacts").iterdir() if path.suffix == ".log" and not path.is_symlink())
    except OSError:
        logs = []
    sources.extend((f"terminal-{path.name}", path, TERMINAL_LOG_TAIL_BYTES) for path in logs[:MAX_TERMINAL_LOGS])
    copies: list[tuple[str, bytes, int]] = []
    for name, path, limit in sources:
        tail = _tail(path, limit)
        if tail is None:
            continue
        data, original = tail
        text = bounded_redacted(data.decode("utf-8", errors="replace"), maximum_string=limit)
        copies.append((name, str(text).encode("utf-8"), original))
    if not copies:
        return False
    evidence_root.parent.mkdir(parents=True, exist_ok=True)
    ensure_private_directory(evidence_root)  # it makes the folder and sets 0700 itself (a setgid parent would leave a plain mkdir at 2700)
    moment = current_moment()
    target = create_person_path(evidence_root, runner_id, moment, folder=True)      # <runner id>_YYYY-MM-DD_HH-MM-SS, exclusive; the runner id is inside manifest.json (FC-NOFILE N1)
    manifest: dict[str, Any] = {"schema": "forgecommand-runner-evidence/1", "runner_id": runner_id, "removed_because": reason, "at": moment_text(moment), "files": []}
    for name, data, original in copies:
        file_path = target / name
        fd = os.open(file_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        manifest["files"].append({"name": name, "original_bytes": original, "kept_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    (target / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    os.chmod(target / "manifest.json", 0o600)
    _prune_evidence(evidence_root)
    return True


def _prune_evidence(evidence_root: Path) -> None:
    try:
        entries = sorted((entry for entry in evidence_root.iterdir() if entry.is_dir() and not entry.is_symlink()), key=lambda entry: entry.stat().st_mtime)
    except OSError:
        return
    import shutil
    for entry in entries[:max(0, len(entries) - MAX_EVIDENCE_ENTRIES)]:
        shutil.rmtree(entry, ignore_errors=True)


# ------------------------------------------------------------------------------------------------------------ ownership
def _real(path: str) -> str:
    return os.path.realpath(path)


def _inside(path: str, parent: str) -> bool:
    return path == parent or path.startswith(parent.rstrip(os.sep) + os.sep)


def foreign_controller(entry: Path, settings: Any) -> dict[str, Any] | None:
    """Describe ``entry`` when it provably belongs to another controller, else None (F-084).

    A directory is another controller's only when its readable ``supervisor.json`` names an absolute database path that is
    neither this controller's database nor inside this controller's own qualification area (its throwaway roots keep their
    databases there).  Real paths are compared.  A missing, unreadable, or database-less record never moves a directory out
    of this controller's care: it stays here and is judged (and kept, when unprovable) as before.  When this controller's
    own database is unknown, nothing is judged to be foreign.
    """
    own = getattr(settings, "database", None)
    if own is None:
        return None
    try:
        config = json.loads(_read_bounded(entry / "supervisor.json", MAX_CONFIG_BYTES))
    except (OSError, ValueError):
        return None
    database = config.get("database") if isinstance(config, dict) else None
    if not isinstance(database, str) or not os.path.isabs(database):
        return None
    named = _real(database)
    if named == _real(str(own)):
        return None
    runtime = getattr(settings, "runtime_dir", None)
    if runtime is not None and any(_inside(named, _real(str(Path(runtime) / area))) for area in (QUALIFICATION_DIRECTORY, SKILL_FIXTURE_DIRECTORY)):
        return None
    try:
        exists = os.path.isfile(named)
    except OSError:
        exists = False
    return {"runner_id": entry.name, "path": str(entry), "database": database, "database_exists": exists, "bytes": tree_bytes(entry)}


# --------------------------------------------------------------------------------------------------------------- sweep
def _runner_entries(namespaces: Iterable[Path]) -> list[Path]:
    entries: list[Path] = []
    for namespace in namespaces:
        try:
            entries.extend(sorted(namespace.iterdir()))
        except OSError:
            continue
    return entries


def sweep_runner_directories(
    settings: Any, *, dry_run: bool = False, namespaces: Iterable[Path] | None = None, only: Iterable[str] | None = None,
    environ: Mapping[str, str] | None = None, tmp_dir: Path | None = None, now: float | None = None,
    grace_seconds: float = STARTUP_GRACE_SECONDS,
) -> SweepReport:
    """Remove every runner directory whose runner is provably gone; keep and report the rest.

    ``namespaces`` limits the sweep (default: every controller namespace this user owns, including throwaway qualification
    roots); ``only`` limits it to the named runner directories.  ``settings`` supplies the evidence location.
    """
    report = SweepReport(dry_run=dry_run)
    tmp_dir = runner_dirs.TMP_BASE if tmp_dir is None else tmp_dir
    chosen = list(all_namespace_directories(environ=environ, tmp_dir=tmp_dir) if namespaces is None else namespaces)
    wanted = None if only is None else set(only)
    entries = []
    for entry in _runner_entries(chosen):
        if wanted is not None and entry.name not in wanted:
            continue
        foreign = foreign_controller(entry, settings)
        if foreign is not None:
            report.other_controllers.append(foreign)   # F-084: another controller's directory is reported, never inspected or removed
        else:
            entries.append(entry)
    if not entries:
        return report
    table = _process_table()
    evidence_root = Path(settings.runtime_dir) / EVIDENCE_DIRECTORY
    for entry in entries:
        inspection = inspect_runner_directory(entry, table=table, now=now, hold_lock=not dry_run, grace_seconds=grace_seconds)
        try:
            if inspection.verdict != DEAD:
                report.kept.append(inspection.to_object())
                continue
            if dry_run:
                report.removed.append(inspection.to_object())
                continue
            try:
                if preserve_evidence(entry, evidence_root, inspection.reason):
                    report.preserved.append(inspection.runner_id)
            except (OSError, ConductorError) as exc:
                report.kept.append({**inspection.to_object(), "verdict": UNKNOWN,
                                    "reason": f"its diagnostic log could not be saved first ({type(exc).__name__}: {exc}); nothing was removed"})
                continue
            try:
                removed = remove_runner_directory(entry, entry.name, tmp_dir=tmp_dir)
            except OSError as exc:
                report.kept.append({**inspection.to_object(), "verdict": UNKNOWN, "reason": f"it could not be removed ({type(exc).__name__}: {exc})"})
                continue
            if removed:
                report.removed.append(inspection.to_object())
                try:
                    remove_view(view_directory(settings.runtime_dir, entry.name))   # F-076: the worker's disposable copy of its work area
                except (OSError, ValueError, ConductorError):
                    pass
            else:
                report.kept.append({**inspection.to_object(), "verdict": UNKNOWN, "reason": "it is not laid out like a controller runner directory, so it was not removed"})
        finally:
            inspection.release()
    return report


@dataclass
class Usage:
    """Footprint of the runner base directories, for ``doctor``."""

    bytes: int = 0
    directories: int = 0
    dead: int = 0
    live: int = 0
    unknown: int = 0
    namespaces: list[str] = field(default_factory=list)
    other_controllers: int = 0          # F-084: another controller's directories are counted apart and never change health
    other_controllers_bytes: int = 0

    def to_object(self) -> dict[str, Any]:
        return {"bytes": self.bytes, "directory_count": self.directories, "no_live_runner_count": self.dead + self.unknown,
                "dead_count": self.dead, "live_count": self.live, "unproven_count": self.unknown, "namespaces": self.namespaces[:20],
                "other_controller_count": self.other_controllers, "other_controller_bytes": self.other_controllers_bytes}

    @property
    def degraded(self) -> bool:
        return self.bytes > DOCTOR_BYTES_LIMIT or (self.dead + self.unknown) > DOCTOR_LEFTOVER_LIMIT


def runner_usage(settings: Any, *, environ: Mapping[str, str] | None = None, tmp_dir: Path | None = None, now: float | None = None) -> Usage:
    """Read-only: size and liveness of this controller's runner directories (no lock is taken, nothing is changed).

    Directories that name another controller's database are only counted apart (F-084); they never change the verdict."""
    usage = Usage()
    namespaces = all_namespace_directories(environ=environ, tmp_dir=tmp_dir)
    usage.namespaces = [str(namespace) for namespace in namespaces]
    entries = []
    for entry in _runner_entries(namespaces):
        foreign = foreign_controller(entry, settings)
        if foreign is None:
            entries.append(entry)
        else:
            usage.other_controllers += 1
            usage.other_controllers_bytes += foreign["bytes"]
    table = _process_table() if entries else b""
    for entry in entries:
        inspection = inspect_runner_directory(entry, table=table, now=now, hold_lock=False)
        usage.directories += 1
        usage.bytes += inspection.bytes
        if inspection.verdict == LIVE:
            usage.live += 1
        elif inspection.verdict == DEAD:
            usage.dead += 1
        else:
            usage.unknown += 1
    return usage
