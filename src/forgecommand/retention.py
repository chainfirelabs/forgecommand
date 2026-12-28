"""Retention policy and garbage collection (Stage 12C): ``gc plan`` and ``gc apply --confirm``.

``config/retention-policy.json`` is versioned and conservative: every deletion class is disabled
unless an operator enables it.  A plan lists, for each enabled class, what would be deleted and
what is kept and why.  Nothing is deleted unless every gate holds:

* the owning task is terminal (accepted, failed, or canceled);
* a durable successor exists: the work is reachable from a git ref that survives the deletion
  (and a worktree is clean, so no uncommitted result exists only there);
* no publication intent or human approval is still open for the task;
* the item is older than the policy's minimum age.

Backups additionally always keep the newest verified backup and the newest pre-migration backup.
``gc apply`` recomputes the plan, requires its digest, and appends one cleanup-ledger row per
decision.  Unknown or unreadable state is kept, never deleted.
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import shutil
import stat
import subprocess
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Iterator

from . import __version__
from .backups import MANIFEST_NAME, canonical_bytes, verify_backup
from .config import Settings, load_object
from . import work_project_purge
from .database import Database, utc_now
from .documents import Documents
from .errors import ConductorError, ConfigurationError, ConfirmationRequired
from .gitops import GitCoordinator
from .repositories import RepositoryRegistry
from .runner_dirs import namespace_directories, remove_runner_directory
from .runtime.acp import process_absent
from .result_transfer import QUARANTINE_REF_PREFIX, safe_quarantine_ref
from .states import TERMINAL_STATES, TaskState

GC_LOCK_NAME = "gc.lock"
CLASSES = ("worktrees", "quarantine_refs", "result_transfers", "backups")
# Classes added after 1.0 files existed: optional in the file (absent means disabled), so older retention-policy.json files still load.
OPTIONAL_CLASSES = ("runner_directories", "worker_staging", "work_projects")
POLICY_SCHEMA = "1.0"
_DELETABLE_TASK_STATES = {TaskState.ACCEPTED, TaskState.FAILED, TaskState.CANCELED}
_WORKTREE_STATES = {"OBSOLETE", "ABANDONED", "VERIFIED"}
DEFAULT_POLICY: dict[str, Any] = {
    "schema_version": POLICY_SCHEMA, "version": "default",
    "classes": {
        "worktrees": {"enabled": False, "min_age_days": 14},
        "quarantine_refs": {"enabled": False, "min_age_days": 30},
        "result_transfers": {"enabled": False, "min_age_days": 30},
        "backups": {"enabled": False, "min_age_days": 30, "keep_newest_verified": 1, "keep_pre_migration": 1},
        "runner_directories": {"enabled": False, "min_age_days": 1},
        "worker_staging": {"enabled": False, "min_age_days": 1},
        "work_projects": {"enabled": False, "min_age_days": 0},      # (FC-32.1a: the purge date is the project's own, deleted_at plus its retention_days; min_age_days are further days to wait after it, 0 for none)
    },
}


def load_policy(settings: Settings) -> dict[str, Any]:
    path = Path(settings.root) / "config" / "retention-policy.json"
    body = load_object(path) if path.is_file() else json.loads(json.dumps(DEFAULT_POLICY))
    if body.get("schema_version") != POLICY_SCHEMA or not isinstance(body.get("version"), str) or set(body) != {"schema_version", "version", "classes"}:
        raise ConfigurationError("retention-policy.json must have exactly schema_version \"1.0\", a version string, and classes")
    classes = body["classes"]
    if not isinstance(classes, dict) or not set(CLASSES) <= set(classes) or set(classes) - set(CLASSES) - set(OPTIONAL_CLASSES):
        raise ConfigurationError(f"retention-policy.json classes must be exactly: {', '.join(CLASSES)} (and optionally {', '.join(OPTIONAL_CLASSES)})")
    for name, item in classes.items():
        allowed = {"enabled", "min_age_days"} | ({"keep_newest_verified", "keep_pre_migration"} if name == "backups" else set())
        if not isinstance(item, dict) or set(item) != allowed:
            raise ConfigurationError(f"retention-policy.json class {name} must have exactly: {', '.join(sorted(allowed))}")
        if not isinstance(item["enabled"], bool):
            raise ConfigurationError(f"retention-policy.json {name}.enabled must be true or false")
        for key in allowed - {"enabled"}:
            lowest = 0 if (name, key) == ("work_projects", "min_age_days") else 1      # (FC-32.1a: this one class may have no extra days: purge as soon as the date has passed)
            if isinstance(item[key], bool) or not isinstance(item[key], int) or not lowest <= item[key] <= 3650:
                raise ConfigurationError(f"retention-policy.json {name}.{key} must be a whole number from {lowest} to 3650 (backups always keep at least one)")
    for name in OPTIONAL_CLASSES:
        classes.setdefault(name, dict(DEFAULT_POLICY["classes"][name]))
    return body


def _git(args: list[str], cwd: Path, timeout: int = 30) -> tuple[int, str]:
    """The clean-up's Git, through the controller's hardened entry point: no hooks, no global or system configuration, and a repository setting that names a program
    is refused before status or worktree runs (a refusal reads as a failed call, so the worktree is kept)."""
    try:
        completed = GitCoordinator().run_hardened(cwd, *args, check=False, timeout=timeout, input_bytes=b"")
    except (ConductorError, OSError, subprocess.SubprocessError):
        return 127, ""
    return completed.returncode, completed.stdout.decode("utf-8", errors="replace")


run_git = _git      # (public name for tests)


def _reachable_elsewhere(repo: Path, sha: str, *, exclude_prefix: str | None = None) -> bool:
    """Is ``sha`` an ancestor-or-equal of some ref in ``repo`` (other than excluded ones)?"""
    if not sha or len(sha) not in (40, 64) or any(c not in "0123456789abcdef" for c in sha):
        return False
    code, out = _git(["for-each-ref", "--contains", sha, "--format=%(refname)"], repo)
    if code != 0:
        return False
    refs = [line for line in out.splitlines() if line and not (exclude_prefix and line.startswith(exclude_prefix))]
    return bool(refs)


def _digest(*parts: str) -> str:
    return hashlib.sha256("\x00".join(parts).encode("utf-8")).hexdigest()


def _aged(timestamp: str | None, days: int, now: datetime) -> bool:
    try:
        moment = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
    except ValueError:
        return False
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return now - moment >= timedelta(days=days)


def _open_publication(connection: Any, task_id: str) -> bool:
    """True when a publication intent for the task lacks a verified/diverged receipt, or a human approval is pending."""
    try:
        rows = connection.execute(
            "SELECT i.intent_id FROM environment_publication_intents i WHERE i.task_id=? AND NOT EXISTS ("
            "SELECT 1 FROM environment_publication_observations o WHERE o.intent_id=i.intent_id AND o.receipt_state IN ('verified','diverged','VERIFIED','DIVERGED'))",
            (task_id,)).fetchall()
    except Exception:
        return True  # cannot tell: treat as open
    return bool(rows)


def _within(path: Path, base: Path) -> bool:
    try:
        return path.resolve().is_relative_to(base.resolve()) and path.resolve() != base.resolve()
    except OSError:
        return False


def valid_quarantine_ref(ref: Any) -> bool:
    """A reference GC may delete: under the quarantine prefix, a well-formed Git name, and never option-shaped (FR-19)."""
    if not isinstance(ref, str) or not ref.startswith(QUARANTINE_REF_PREFIX) or len(ref) <= len(QUARANTINE_REF_PREFIX) or len(ref) > 256:
        return False
    if any(ord(character) < 0x20 or character in " ~^:?*[\\\x7f" for character in ref):
        return False
    code, _ = _git(["check-ref-format", ref], Path("/"))
    return code == 0


def _ref_value(repo: Path | None, ref: str) -> str:
    if repo is None:
        return ""
    code, out = _git(["rev-parse", "--verify", "-q", ref], repo)
    value = out.strip()
    return value if code == 0 and len(value) in (40, 64) and all(c in "0123456789abcdef" for c in value) else ""


def _plan_rejected_quarantine_ref(row: dict[str, Any], ref: str, min_age: int, now: datetime, registry: RepositoryRegistry,
                                  sibling_states: set[str], add: Any) -> None:
    """Rejected quarantine imports leave an untrusted ref behind; prune it once it is aged and no other transfer of the attempt owns it."""
    if not valid_quarantine_ref(ref):
        add("quarantine_refs", ref, "invalid", "KEEP", "the quarantine reference name is not valid, so it is never deleted", row["task_id"]); return
    if sibling_states - {"REJECTED"}:
        add("quarantine_refs", ref, "shared", "KEEP", "another transfer of the attempt is not rejected, so the reference may still be in use", row["task_id"]); return
    if not _aged(row["rejected_at"] or row["updated_at"], min_age, now):
        add("quarantine_refs", ref, "young", "KEEP", f"younger than {min_age} days", row["task_id"]); return
    try:
        repo = Path(registry.get(row["repository_id"]).local_checkout)
    except Exception:
        add("quarantine_refs", ref, "unknown-repository", "KEEP", "the owning repository checkout is unknown", row["task_id"]); return
    value = _ref_value(repo, ref)
    if not value:
        return  # nothing to prune: the import never created the reference
    add("quarantine_refs", ref, f"rejected:{value}", "DELETE", "rejected transfer; its untrusted quarantine reference is aged and unused",
        row["task_id"], {"repository_checkout": str(repo), "candidate_sha": None, "ref_value": value})


def _collect(settings: Settings, policy: dict[str, Any], now: datetime) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    classes = policy["classes"]
    database = Path(settings.database)
    if not database.is_file():
        return items
    registry = RepositoryRegistry(settings.registry)

    def add(cls: str, subject: str, identity: str, action: str, reason: str, task_id: str | None = None, extra: dict[str, Any] | None = None) -> None:
        items.append({"class": cls, "subject": subject, "subject_digest": _digest(cls, subject, identity), "task_id": task_id,
                      "action": action, "reason": reason, **(extra or {})})

    # Phase 1 (FR-19): read every row and every database-derived gate inside one short read transaction.
    # No git or other subprocess runs while the read snapshot is open; phase 2 below does the slow work.
    worktree_rows: list[dict[str, Any]] = []
    transfer_rows: list[dict[str, Any]] = []
    runner_runs: dict[str, dict[str, Any]] = {}
    busy_runners: set[str] = set()
    staging_jobs: dict[str, dict[str, Any]] = {}
    staging_decided: dict[str, str | None] = {}
    project_rows: list[dict[str, Any]] = []
    with Database(database).transaction(immediate=False) as connection:
        if classes["work_projects"]["enabled"]:
            project_rows = work_project_purge.candidates(connection, now, classes["work_projects"]["min_age_days"])
        if classes["runner_directories"]["enabled"]:
            for row in connection.execute("SELECT runner_id,attempt_id,state,pid,completed_at FROM runtime_runs WHERE runtime_kind='omp-acp'").fetchall():
                runner_runs[row["runner_id"]] = dict(row)
            busy_runners = {row[0] for row in connection.execute("SELECT DISTINCT runner_id FROM terminal_operations WHERE state IN ('PREPARED','RUNNING')").fetchall()}
        if classes["worker_staging"]["enabled"]:
            try:
                staging_dir = Path(settings.runtime_dir) / "worker-staging"
                names = [entry.name for entry in staging_dir.iterdir()] if staging_dir.is_dir() and not staging_dir.is_symlink() else []
            except OSError:
                names = []
            for name in names:
                row = connection.execute("SELECT job_id,state,attempt_id,finished_at,stopped_at,silent_at,released_at FROM worker_jobs WHERE job_id=?", (name,)).fetchone()
                if row is not None:
                    staging_jobs[name] = dict(row)
                    staging_decided[name] = _staging_decided(connection, dict(row), staging_dir / name)

        def task_gate(task_id: str, min_age: int, stamp: str | None) -> str | None:
            row = connection.execute("SELECT state,updated_at FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            if row is None:
                return "task is unknown"
            try:
                state = TaskState(row["state"])
            except ValueError:
                return "task state is unknown"
            if state not in _DELETABLE_TASK_STATES:
                return f"task is {row['state']}, not a deletable terminal state"
            if _open_publication(connection, task_id):
                return "a publication intent or human approval is still open"
            if not _aged(stamp or row["updated_at"], min_age, now) or not _aged(row["updated_at"], min_age, now):
                return f"younger than {min_age} days"
            return None

        if classes["worktrees"]["enabled"]:
            age = classes["worktrees"]["min_age_days"]
            for row in connection.execute("SELECT worktree_id,repository_id,task_id,worktree_path,state,created_at FROM worktrees ORDER BY worktree_id").fetchall():
                blocked = task_gate(row["task_id"], age, row["created_at"])
                if not blocked and connection.execute(
                        "SELECT 1 FROM attempts WHERE task_id=? AND json_extract(verification_json,'$.check_job.state')='RUNNING' LIMIT 1", (row["task_id"],)).fetchone():
                    blocked = "its required checks are still running"          # P6-02: no worktree is removed while its check job runs
                worktree_rows.append({**dict(row), "blocked": blocked})

        if classes["quarantine_refs"]["enabled"] or classes["result_transfers"]["enabled"]:
            for row in connection.execute(
                    "SELECT transfer_id,attempt_id,task_id,state,quarantine_ref,local_candidate_sha,updated_at,rejected_at,"
                    "(SELECT repository_id FROM tasks t WHERE t.task_id=result_transfers.task_id) repository_id FROM result_transfers ORDER BY transfer_id").fetchall():
                entry = dict(row)
                entry["blocked_quarantine"] = task_gate(row["task_id"], classes["quarantine_refs"]["min_age_days"], row["updated_at"]) if classes["quarantine_refs"]["enabled"] else None
                entry["blocked_transfer"] = task_gate(row["task_id"], classes["result_transfers"]["min_age_days"], row["updated_at"]) if classes["result_transfers"]["enabled"] else None
                transfer_rows.append(entry)

    # Phase 2: filesystem and git inspection, outside any database transaction.
    for entry in project_rows:      # (FC-32.1a: ids, dates and numbers only; a deleted project that can still be recovered is only counted among the kept)
        if entry["due"]:
            add("work_projects", entry["work_project_id"], entry["identity"], "DELETE", "deleted work project past its recovery date", None, {"purge_on": entry["purge_on"], "rows": entry["rows"], "purge_identity": entry["identity"], "grace_days": classes["work_projects"]["min_age_days"]})
        else:
            add("work_projects", entry["work_project_id"], "recoverable", "KEEP", "deleted work project still inside its recovery period")
    if classes["worker_staging"]["enabled"]:
        _plan_worker_staging(settings, classes["worker_staging"], now, staging_jobs, staging_decided, add)
    if worktree_rows:
        for row in worktree_rows:
            path = Path(row["worktree_path"])
            if not path.exists():
                continue
            subject = str(path)
            if row["state"] not in _WORKTREE_STATES:
                add("worktrees", subject, row["state"], "KEEP", f"worktree state {row['state']} is kept", row["task_id"]); continue
            if not _within(path, settings.worktrees_dir):
                add("worktrees", subject, "outside", "KEEP", "path is outside the controller worktree directory", row["task_id"]); continue
            if row["blocked"]:
                add("worktrees", subject, row["state"], "KEEP", row["blocked"], row["task_id"]); continue
            code, head = _git(["rev-parse", "HEAD"], path)
            head = head.strip()
            code2, status = _git(["status", "--porcelain", "--untracked-files=all"], path)
            if code != 0 or code2 != 0:
                add("worktrees", subject, "unreadable", "KEEP", "worktree git state cannot be read", row["task_id"]); continue
            if status.strip():
                add("worktrees", subject, head, "KEEP", "worktree has uncommitted changes; it may hold the only copy", row["task_id"]); continue
            if not _reachable_elsewhere(path, head):
                add("worktrees", subject, head, "KEEP", "no durable successor: HEAD is not reachable from any retained ref", row["task_id"]); continue
            try:
                checkout = str(Path(registry.get(row["repository_id"]).local_checkout))
            except Exception:
                add("worktrees", subject, head, "KEEP", "the owning repository checkout is unknown, so the worktree cannot be removed through git", row["task_id"]); continue
            add("worktrees", subject, head, "DELETE", "terminal task, clean worktree, HEAD reachable from a retained ref", row["task_id"],
                {"head": head, "repository_id": row["repository_id"], "repository_checkout": checkout})

    def transfer_durable(row: dict[str, Any]) -> tuple[bool, Path | None]:
        try:
            repo = Path(registry.get(row["repository_id"]).local_checkout)
        except Exception:
            return False, None
        return _reachable_elsewhere(repo, row["local_candidate_sha"] or "", exclude_prefix=QUARANTINE_REF_PREFIX), repo

    if classes["quarantine_refs"]["enabled"]:
        siblings_by_attempt: dict[str, set[str]] = {}
        for row in transfer_rows:
            siblings_by_attempt.setdefault(row["attempt_id"], set()).add(row["state"])
        for row in transfer_rows:
            ref = row["quarantine_ref"]
            if row["state"] == "REJECTED":
                # A rejected import can leave the create-only ref behind without recording it; the name is derived from the attempt.
                _plan_rejected_quarantine_ref(row, ref or safe_quarantine_ref(row["attempt_id"]), classes["quarantine_refs"]["min_age_days"], now,
                                              registry, siblings_by_attempt.get(row["attempt_id"], set()), add)
                continue
            if not ref:
                continue
            subject = ref
            if not valid_quarantine_ref(subject):
                add("quarantine_refs", subject, "invalid", "KEEP", "the recorded reference is not a valid quarantine reference name", row["task_id"]); continue
            if row["state"] != "QUARANTINED":
                add("quarantine_refs", subject, row["state"], "KEEP", f"transfer state {row['state']} is kept as evidence", row["task_id"]); continue
            if row["blocked_quarantine"]:
                add("quarantine_refs", subject, row["local_candidate_sha"] or "", "KEEP", row["blocked_quarantine"], row["task_id"]); continue
            durable, repo = transfer_durable(row)
            if not durable:
                add("quarantine_refs", subject, row["local_candidate_sha"] or "", "KEEP", "no durable successor outside the quarantine ref", row["task_id"]); continue
            add("quarantine_refs", subject, f"{row['local_candidate_sha']}:{_ref_value(repo, subject)}", "DELETE",
                "terminal task; candidate reachable from a retained ref", row["task_id"],
                {"repository_checkout": str(repo), "candidate_sha": row["local_candidate_sha"], "ref_value": _ref_value(repo, subject)})

    if classes["runner_directories"]["enabled"]:
        _plan_runner_directories(settings, classes["runner_directories"], now, runner_runs, busy_runners, add)

    if classes["result_transfers"]["enabled"]:
        base = Path(settings.runtime_dir) / "result-transfers"
        for row in transfer_rows:
            directory = base / row["transfer_id"]
            if not directory.is_dir() or directory.is_symlink():
                continue
            subject = str(directory)
            if row["state"] != "QUARANTINED":
                add("result_transfers", subject, row["state"], "KEEP", f"transfer state {row['state']} is kept as evidence", row["task_id"]); continue
            if row["blocked_transfer"]:
                add("result_transfers", subject, row["state"], "KEEP", row["blocked_transfer"], row["task_id"]); continue
            durable, _repo = transfer_durable(row)
            if not durable:
                add("result_transfers", subject, row["local_candidate_sha"] or "", "KEEP", "no durable successor: the candidate is not preserved elsewhere", row["task_id"]); continue
            add("result_transfers", subject, row["local_candidate_sha"], "DELETE", "terminal task; candidate preserved on a retained ref", row["task_id"])

    if classes["backups"]["enabled"]:
        _collect_backups(settings, classes["backups"], now, add)
    return items


def _runner_lock_held(runner_dir: Path) -> bool | None:
    """Does a live supervisor hold this runner's attempt lock?  None when that cannot be told (treated as held)."""
    lock = runner_dir / "attempt.lock"
    try:
        info = os.lstat(lock)
    except FileNotFoundError:
        return False
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
        return None
    try:
        fd = os.open(lock, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        except OSError:
            return None
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def _runner_idle(runner_dir: Path, run: dict[str, Any] | None, busy: set[str]) -> str | None:
    """None when the runner is proven idle, otherwise the reason it is kept."""
    if run is not None:
        if run["state"] not in ("EXITED", "FAILED", "LOST") or not run["completed_at"]:
            return f"the controller records this runner as {run['state']}"
        if run["runner_id"] in busy:
            return "a mediated terminal operation is still recorded as running"
        pid = run["pid"]
        if isinstance(pid, int) and pid > 0 and not process_absent(pid):
            return "the recorded supervisor process still exists"
    held = _runner_lock_held(runner_dir)
    if held is None:
        return "its attempt lock cannot be inspected"
    if held:
        return "a supervisor still holds its attempt lock"
    return None


def _plan_runner_directories(settings: Settings, rule: dict[str, Any], now: datetime, runs: dict[str, dict[str, Any]], busy: set[str], add: Any) -> None:
    """Stale ACP runner directories (FR-16): owned by this user, no live runner, older than the policy.  Default disabled."""
    for namespace in namespace_directories(settings.root):
        try:
            entries = sorted(namespace.iterdir())
        except OSError:
            continue
        for entry in entries:
            subject = str(entry)
            try:
                info = os.lstat(entry)
            except OSError:
                continue
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
                add("runner_directories", subject, "foreign", "KEEP", "not a directory owned by this user (or a link); never touched"); continue
            if stat.S_IMODE(info.st_mode) & 0o077:
                add("runner_directories", subject, "mode", "KEEP", "mode is looser than 0700; inspect it before removing"); continue
            run = runs.get(entry.name)
            kept = _runner_idle(entry, run, busy)
            if kept:
                add("runner_directories", subject, kept, "KEEP", kept); continue
            stamp = datetime.fromtimestamp(info.st_mtime, UTC).isoformat()
            if not _aged(stamp, rule["min_age_days"], now):
                add("runner_directories", subject, "young", "KEEP", f"younger than {rule['min_age_days']} days"); continue
            state = run["state"] if run is not None else "UNRECORDED"
            add("runner_directories", subject, f"{state}:{info.st_mtime_ns}", "DELETE",
                "stopped runner directory older than policy" if run is not None else "runner directory with no controller record, no live supervisor lock, older than policy")


_STAGING_ENDED = ("FINISHED", "STOPPED", "WITHDRAWN", "SILENT")


def _staging_decided(connection: Any, job: dict[str, Any], directory: Path) -> str | None:
    """None when this ended job's staged files are no longer the only copy of anything and its import decision is recorded, otherwise the reason they are kept (S-X4)."""
    if job["state"] not in _STAGING_ENDED:
        return f"the job is {job['state']}, not ended"
    if job["state"] == "FINISHED" and job["attempt_id"]:
        decided = connection.execute("SELECT 1 FROM result_transfers WHERE attempt_id=? AND state IN ('VERIFIED','QUARANTINED','REJECTED') LIMIT 1", (job["attempt_id"],)).fetchone()
        if decided is None:
            return "the job's result has no recorded import decision yet"
    recovered = connection.execute("SELECT state FROM recovered_work WHERE job_id=?", (job["job_id"],)).fetchone()
    if recovered is not None and recovered["state"] == "RECEIVED":
        return "recovered work from this job has not been imported or rejected yet"
    if recovered is None and (directory / "artifacts" / "partial").exists():
        return "a partial result bundle is staged and no decision about it is recorded"
    return None


def _plan_worker_staging(settings: Settings, rule: dict[str, Any], now: datetime, jobs: dict[str, dict[str, Any]], decided: dict[str, str | None], add: Any) -> None:
    """Folders under ``worker-staging/`` (S-X4): bundles, packets and documents staged for a machine.  Removed only for an ended job whose import decision is recorded; an unknown job,
    a running job and any un-imported bundle are kept."""
    base = Path(settings.runtime_dir) / "worker-staging"
    try:
        if base.is_symlink() or not base.is_dir():
            return
        entries = sorted(base.iterdir())
    except OSError:
        return
    for entry in entries:
        subject = str(entry)
        try:
            info = os.lstat(entry)
        except OSError:
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
            add("worker_staging", subject, "foreign", "KEEP", "not a folder owned by this user (or a link); never touched"); continue
        job = jobs.get(entry.name)
        if job is None:
            add("worker_staging", subject, "unknown", "KEEP", "no job record for this folder; unknown state is kept"); continue
        kept = decided.get(entry.name)
        if kept:
            add("worker_staging", subject, kept, "KEEP", kept); continue
        stamp = job.get("released_at") or job.get("finished_at") or job.get("stopped_at") or job.get("silent_at") or datetime.fromtimestamp(info.st_mtime, UTC).isoformat()
        if not _aged(stamp, rule["min_age_days"], now):
            add("worker_staging", subject, "young", "KEEP", f"younger than {rule['min_age_days']} days"); continue
        add("worker_staging", subject, f"{job['state']}:{info.st_mtime_ns}", "DELETE", "staged files of an ended job whose import decision is recorded")


def _collect_backups(settings: Settings, rule: dict[str, Any], now: datetime, add: Any) -> None:
    root = Path(settings.runtime_dir) / "backups"
    state_dir = Path(settings.database).parent
    verified: list[tuple[str, Path, str]] = []
    pre_upgrade: list[tuple[str, Path]] = []
    unverified: list[Path] = []
    if root.is_dir():
        for entry in sorted(root.iterdir()):
            if not entry.is_dir() or entry.is_symlink() or not (entry / MANIFEST_NAME).is_file():
                continue
            try:
                report = verify_backup(entry)
            except ConductorError:
                unverified.append(entry); continue
            manifest = report["manifest"]
            verified.append((str(manifest["created_at"]), entry, report["database_sha256"]))
            if manifest.get("kind") == "PRE_UPGRADE":
                pre_upgrade.append((str(manifest["created_at"]), entry))
    siblings = sorted(p for p in state_dir.glob("*.pre-v*") if p.is_file() and not p.is_symlink()) if state_dir.is_dir() else []
    keep: set[Path] = {entry for _stamp, entry, _d in sorted(verified, reverse=True)[:rule["keep_newest_verified"]]}
    keep |= {entry for _stamp, entry in sorted(pre_upgrade, reverse=True)[:rule["keep_pre_migration"]]}
    keep |= set(sorted(siblings, key=lambda p: p.name.rsplit("-", 1)[-1], reverse=True)[:rule["keep_pre_migration"]])
    for entry in unverified:
        add("backups", str(entry), "unverified", "KEEP", "does not verify; kept because it may be the only copy")
    for stamp, entry, database_sha in sorted(verified):
        if entry in keep:
            add("backups", str(entry), database_sha, "KEEP", "newest verified or current pre-upgrade backup is always kept")
        elif not _aged(stamp, rule["min_age_days"], now):
            add("backups", str(entry), database_sha, "KEEP", f"younger than {rule['min_age_days']} days")
        else:
            add("backups", str(entry), database_sha, "DELETE", "verified backup older than policy and superseded by a kept backup")
    for sibling in siblings:
        mtime = datetime.fromtimestamp(sibling.stat().st_mtime, UTC).isoformat()
        if sibling in keep:
            add("backups", str(sibling), str(sibling.stat().st_size), "KEEP", "current pre-migration backup is always kept")
        elif not _aged(mtime, rule["min_age_days"], now):
            add("backups", str(sibling), str(sibling.stat().st_size), "KEEP", f"younger than {rule['min_age_days']} days")
        else:
            add("backups", str(sibling), str(sibling.stat().st_size), "DELETE", "pre-migration backup older than policy and superseded")


def plan_gc(settings: Settings, *, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    policy = load_policy(settings)
    policy_digest = hashlib.sha256(canonical_bytes(policy)).hexdigest()
    items = _collect(settings, policy, now)
    deletions = [item for item in items if item["action"] == "DELETE"]
    digest = hashlib.sha256(canonical_bytes({"policy_digest": policy_digest, "delete": sorted((i["class"], i["subject"], i["subject_digest"]) for i in deletions)})).hexdigest()
    kept: dict[str, int] = {}
    for item in items:
        if item["action"] == "KEEP":
            kept[item["reason"]] = kept.get(item["reason"], 0) + 1
    return {"policy_version": policy["version"], "policy_digest": policy_digest,
            "enabled_classes": [name for name in (*CLASSES, *OPTIONAL_CLASSES) if policy["classes"][name]["enabled"]],
            "delete": deletions, "kept_reasons": dict(sorted(kept.items())), "plan_digest": digest,
            "next": [f"forgecommand gc apply --confirm {digest}"] if deletions else []}


def _before_worktree_delete(item: dict[str, Any]) -> None:
    """Test seam: runs after the plan is confirmed and immediately before a worktree is removed."""


def _worktree_listed(checkout: Path, path: Path) -> bool | None:
    """Does the owning checkout still list ``path`` as a linked worktree?  None when that cannot be determined."""
    code, out = _git(["worktree", "list", "--porcelain"], checkout)
    if code != 0:
        return None
    wanted = path.resolve()
    for line in out.splitlines():
        if line.startswith("worktree "):
            try:
                if Path(line[len("worktree "):]).resolve() == wanted:
                    return True
            except OSError:
                continue
    return False


def _delete_worktree(settings: Settings, item: dict[str, Any]) -> None:
    path = Path(item["subject"])
    if not _within(path, settings.worktrees_dir):
        raise ConductorError("worktree is outside the controller worktree directory")
    checkout = Path(str(item.get("repository_checkout") or ""))
    if not item.get("repository_checkout") or not checkout.is_dir():
        raise ConductorError("the owning repository checkout is unavailable; the worktree was kept")
    _before_worktree_delete(item)
    listed = _worktree_listed(checkout, path)
    if listed is None:
        raise ConductorError("git cannot list the repository's worktrees; the worktree was kept")
    if listed:
        # No --force: git itself refuses a locked, modified, or untracked-file-bearing worktree.
        code, _ = _git(["worktree", "remove", "--", str(path)], checkout)
        if code != 0:
            raise ConductorError("git refused to remove the worktree (it is locked or holds uncommitted files); it was kept")
    else:
        # Registration is already gone (for example pruned): remove the directory only after a fresh proof that
        # it is a standalone clean checkout whose HEAD is still the planned one and is preserved elsewhere.
        code, top = _git(["rev-parse", "--show-toplevel"], path)
        code2, head = _git(["rev-parse", "HEAD"], path)
        code3, status = _git(["status", "--porcelain", "--untracked-files=all"], path)
        if code != 0 or code2 != 0 or code3 != 0 or Path(top.strip()).resolve() != path.resolve():
            raise ConductorError("the directory is not a readable checkout of its own; it was kept")
        if status.strip() or head.strip() != item.get("head") or not _reachable_elsewhere(path, head.strip()):
            raise ConductorError("the directory changed since the plan (uncommitted files, a new HEAD, or no durable successor); it was kept")
        if _worktree_listed(checkout, path) is not False:
            raise ConductorError("the worktree became registered again; it was kept")
        shutil.rmtree(path)
    _git(["worktree", "prune"], checkout)


def _delete(settings: Settings, item: dict[str, Any]) -> None:
    cls, subject = item["class"], item["subject"]
    if cls == "worktrees":
        _delete_worktree(settings, item)
    elif cls == "quarantine_refs":
        if not valid_quarantine_ref(subject):
            raise ConductorError("refusing to delete a reference outside the quarantine namespace")
        checkout = Path(item["repository_checkout"])
        command = ["update-ref", "-d", subject]
        if item.get("ref_value"):
            command.append(item["ref_value"])  # delete only if it still has the planned value
        code, _ = _git(command, checkout)
        if code != 0:
            raise ConductorError("git refused to delete the quarantine ref")
    elif cls == "runner_directories":
        path = Path(subject)
        run = None
        with Database(settings.database).transaction(immediate=False) as connection:
            row = connection.execute("SELECT runner_id,attempt_id,state,pid,completed_at FROM runtime_runs WHERE runner_id=?", (path.name,)).fetchone()
            run = dict(row) if row is not None else None
            busy = {r[0] for r in connection.execute("SELECT DISTINCT runner_id FROM terminal_operations WHERE state IN ('PREPARED','RUNNING')").fetchall()}
        kept = _runner_idle(path, run, busy)  # fresh proof at delete time, not just at plan time
        if kept:
            raise ConductorError(f"runner directory was kept: {kept}")
        if not remove_runner_directory(path, path.name):
            raise ConductorError("not a private controller runner directory; it was kept")
    elif cls == "work_projects":
        try:
            purge_database = Database(settings.database)
            work_project_purge.purge(purge_database, subject, expected_identity=item["purge_identity"], plan_digest=item["plan_digest"], actor=item["actor"], now=item["now"],
                                    grace_days=item["grace_days"], documents=Documents(purge_database, lambda: settings))
        except work_project_purge.PurgeRefused as exc:
            raise ConductorError(str(exc)) from None
    elif cls == "worker_staging":
        path = Path(subject)
        base = Path(settings.runtime_dir) / "worker-staging"
        if path.is_symlink() or path.parent != base or base.is_symlink() or not path.is_dir():
            raise ConductorError("staged folder is not a plain folder inside the worker staging folder; it was kept")
        with Database(settings.database).transaction(immediate=False) as connection:
            row = connection.execute("SELECT job_id,state,attempt_id FROM worker_jobs WHERE job_id=?", (path.name,)).fetchone()
            kept = "no job record for this folder" if row is None else _staging_decided(connection, dict(row), path)       # fresh proof at delete time, not just at plan time
        if kept:
            raise ConductorError(f"staged folder was kept: {kept}")
        shutil.rmtree(path)
    elif cls == "result_transfers":
        path = Path(subject)
        if not _within(path, Path(settings.runtime_dir) / "result-transfers") or path.is_symlink():
            raise ConductorError("transfer directory is outside controller storage")
        shutil.rmtree(path)
    elif cls == "backups":
        path = Path(subject)
        allowed = [Path(settings.runtime_dir) / "backups", Path(settings.database).parent]
        if path.is_symlink() or not any(_within(path, base) for base in allowed):
            raise ConductorError("backup is outside controller storage")
        shutil.rmtree(path) if path.is_dir() else path.unlink()


@contextlib.contextmanager
def _gc_lock(settings: Settings) -> Iterator[None]:
    """Serialize ``gc apply`` runs with a dedicated non-blocking flock beside the database (FR-19).

    It deliberately is not the controller lock: cleanup must remain possible while ``serve`` runs, and every
    deletion re-proves its own gate.  The lock file is left in place; the kernel drops the lock on exit.
    """
    state_dir = Path(settings.database).parent
    state_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    try:
        fd = os.open(state_dir / GC_LOCK_NAME, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError as exc:
        raise ConductorError(f"The cleanup lock cannot be opened ({exc.strerror}); no cleanup was done. Check that the state directory is writable.") from exc
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ConductorError("Another cleanup (`forgecommand gc apply`) is already running, so nothing was changed. Wait for it to finish and run `forgecommand gc plan` again.") from exc
        except OSError as exc:
            raise ConductorError(f"The cleanup lock could not be taken ({exc.strerror}); no cleanup was done.") from exc
        yield
    finally:
        os.close(fd)


def apply_gc(settings: Settings, *, confirm: str, actor: str = "operator", now: datetime | None = None) -> dict[str, Any]:
    with _gc_lock(settings):
        return _apply_gc_locked(settings, confirm=confirm, actor=actor, now=now)


def _apply_gc_locked(settings: Settings, *, confirm: str, actor: str, now: datetime | None) -> dict[str, Any]:
    plan = plan_gc(settings, now=now)
    if not isinstance(confirm, str) or not hmac.compare_digest(confirm, plan["plan_digest"]):
        raise ConfirmationRequired("The confirmation digest does not match the current cleanup plan (it changes when anything it covers changes). Run `forgecommand gc plan` again.")
    database = Database(settings.database)
    outcomes = {"DELETED": 0, "FAILED": 0}
    moment = now or datetime.now(UTC)
    for item in plan["delete"]:
        try:
            _delete(settings, {**item, "plan_digest": plan["plan_digest"], "actor": actor, "now": moment} if item["class"] == "work_projects" else item)
            outcome, reason = "DELETED", item["reason"]
        except (ConductorError, OSError, shutil.Error) as exc:
            outcome, reason = "FAILED", f"{type(exc).__name__}: {str(exc)[:200]}"
        outcomes[outcome] += 1
        if item["class"] == "work_projects" and outcome == "DELETED":
            continue      # (the purge wrote its own ledger row and audit row in the transaction that removed the rows)
        with database.transaction() as connection:
            if item["class"] in {"runner_directories", "worker_staging", "work_projects"}:
                # cleanup_ledger's class CHECK is part of schema 40 and is not widened for a class that holds no result:
                # the decision is recorded in the append-only audit trail instead (same fields, same plan digest).
                database.audit(
                    connection, actor=actor, event_type={"runner_directories": "GC_RUNNER_DIRECTORY", "worker_staging": "GC_WORKER_STAGING", "work_projects": "GC_WORK_PROJECT"}[item["class"]], reason=reason[:500], controller_version=__version__, policy_version="retention",
                    details={"plan_digest": plan["plan_digest"], "subject": item["subject"][:512], "subject_digest": item["subject_digest"], "outcome": outcome})
                continue
            connection.execute(
                "INSERT INTO cleanup_ledger(cleanup_id,plan_digest,class,subject,subject_digest,task_id,outcome,reason,recorded_at,recorded_by) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (f"cleanup-{uuid.uuid4().hex}", plan["plan_digest"], item["class"], item["subject"][:512], item["subject_digest"], item["task_id"], outcome, reason[:500], utc_now(), actor))
    return {"plan_digest": plan["plan_digest"], **outcomes, "kept": sum(plan["kept_reasons"].values())}
