"""FC-PX-11 PX11-R6 (ECO-D-143 S3): ``forgecommand-worker space-guard-reset``, the ONLY way to clear a space guard record that fails closed (torn, stale, faulted, missing while job
folders exist).  Removing the record never recovers.

Without ``--confirm`` it changes nothing: it prints what it checked and whether it would reset.  With ``--confirm`` it resets only when ALL of this holds, and otherwise refuses:

1. the worker is STOPPED: this command takes the worker root's ``.lock`` (the lock every running worker holds) and keeps it for the whole reset;
2. every relevant process is PROVED GONE: each survivor and each stop's root the record names (when it can be read), each agent supervisor the worker's ledger names
   (``runtime_runs``: pid, boot id, start ticks), and (PX-R7, ECO-D-145) every member of every ForgeCommand job group (``fc-job-*`` under each parent listed in
   ``job-groups.parents``).  Only ForgeCommand's job groups, ledger rows and job folders are looked at: an unrelated process of the same user (a sandboxed application that cannot be
   examined) never blocks the reset.  A job group that cannot be read, a ledger that cannot be read, or a process table that cannot be listed is UNCERTAINTY: refused.  (PX-R8 S4,
   ECO-D-146) The parents are the worker unit's FIXED cgroup locations (``job_group.unit_parents``) plus the plausible lines of ``job-groups.parents``: an absent, truncated or
   corrupt file never sends the reset to a same-user /proc scan.  Only a root an explicitly unqualified, non-cgroup worker marked (``job-groups.unqualified``) is ALSO checked the
   PX-R6 way, every process of this user whose working folder or root is under the worker's root, where a process that cannot be examined refuses.

The reset appends an audit line (JSON: time, user, boot, the problem it cleared, what it checked, the folders the record held) to ``<root>/space-guard-reset.log`` and syncs it BEFORE it
writes a new record.  The new record keeps what could be read from the old one (kept and releasing folders, releases: their cleanup goes on) and drops the survivors, which were proved
gone.  A job folder the old record does not name and no unfinished ledger row explains (or one the guard stopped without a saved record, or a held job) enters the new record as
RETAINED (PX-R8 S5): the 300 s pressure rule never releases it; only the audited per-folder ``space-guard-release`` (``release`` here; the worker stopped) or the controller's
``release-retained-folder`` command (``SpaceGuard.release_retained``) deletes it, one folder at a time (contract: results/px11-r8-retained-contract.md).  Nothing else is changed: job folders and ledger rows stay for the controller.  Deleting state by hand is not recovery.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable, Iterable

from .guard_state import (STATE_NAME, StateError, StateStore, assign_retention_ids, empty_body, fit_outcomes, job_folders, new_retention_id, retained_identity,
                          valid_retention_id)
from .job_group import GroupUnreadable, read_parents_lenient, scan_parents, unit_parents, unqualified
from .space_guard import (FINAL_JOB_STATES, LEDGER_RUNS_SQL, NOT_THE_FOLDER, QUARANTINE_PREFIX, RETAINED_COMMAND, RETAINED_RELEASE_WHY, RUNTIME_STOP_MARKER, Quarantine,
                          _process_table, boot_id, delete_quarantined, folder_identity, move_to_quarantine, surviving, unrecorded_ends, write_release_audit)

AUDIT_NAME = "space-guard-reset.log"


class Uncertain(Exception):
    """Something relevant could not be examined: the reset refuses."""


def _ledger_roots(path: Path, boot: str | None) -> dict[int, str]:
    """The agent supervisors the worker's ledger names in this boot (pid -> start ticks)."""
    if not path.exists():
        return {}
    try:
        connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2.0)
        try:
            rows = connection.execute("SELECT pid, boot_id, process_start_ticks FROM runtime_runs WHERE pid IS NOT NULL").fetchall()
        finally:
            connection.close()
    except sqlite3.Error as exc:
        if "no such table" in str(exc):
            return {}
        raise Uncertain(f"the worker's ledger cannot be read ({exc})") from exc
    return {int(pid): str(start) for pid, row_boot, start in rows if isinstance(pid, int) and start and boot is not None and row_boot == boot}


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def processes_under(root: Path, *, proc: Path = Path("/proc"), uid: int | None = None) -> list[int]:
    """Every process of this user whose working folder or root is under ``root``; ``Uncertain`` for one that cannot be examined (permission) or a process table that cannot be listed."""
    uid = os.geteuid() if uid is None else uid
    target = os.path.realpath(root)
    found: list[int] = []
    try:
        names = [name for name in os.listdir(proc) if name.isdigit()]
    except OSError as exc:
        raise Uncertain(f"the process table cannot be listed ({type(exc).__name__})") from exc
    for name in names:
        if int(name) == os.getpid():
            continue
        try:
            if os.stat(proc / name).st_uid != uid:
                continue
            places = [os.readlink(proc / name / "cwd"), os.readlink(proc / name / "root")]
        except FileNotFoundError:
            continue      # (it ended meanwhile)
        except PermissionError as exc:
            raise Uncertain(f"process {name} of this user cannot be examined") from exc
        except OSError:
            continue
        if any(_under(place, target) for place in places):
            found.append(int(name))
    return found


def _unexplained(jobs_dir: Path, ledger: Path, body: dict[str, Any] | None, groups: Iterable[str] = ()) -> list[str]:
    """The job folders the record does not name and no unfinished ledger row explains, those the guard stopped without a saved record, and (PX-R7 C1) those of an unfinished job
    that this boot shows ended without a recorded end (``unrecorded_ends``: the guard holds them, never resumed, until they are named here as kept).  ``Uncertain`` on an unreadable
    ledger."""
    named = set((body or {}).get("kept", {})) | set((body or {}).get("releasing", {}))
    rows: dict[str, tuple[str, str]] = {}
    runs: list[sqlite3.Row] = []
    if ledger.exists():
        try:
            connection = sqlite3.connect(f"file:{ledger}?mode=ro", uri=True, timeout=2.0)
            connection.row_factory = sqlite3.Row
            try:
                try:
                    runs = connection.execute(LEDGER_RUNS_SQL).fetchall()
                except sqlite3.Error as exc:
                    if "no such table: runtime_runs" not in str(exc):
                        raise
                    runs = connection.execute("SELECT job_id,state,note FROM jobs").fetchall()
                rows = {row["job_id"]: (row["state"], row["note"] or "") for row in runs}
            finally:
                connection.close()
        except sqlite3.Error as exc:
            if "no such table" not in str(exc):
                raise Uncertain(f"the worker's ledger cannot be read ({exc})") from exc
    held = set(unrecorded_ends(runs, boot=boot_id(), groups=groups))
    return [job_id for job_id in job_folders(jobs_dir) if job_id not in named
            and (job_id not in rows or rows[job_id][0] in FINAL_JOB_STATES or RUNTIME_STOP_MARKER in rows[job_id][1] or job_id in held)]


def plan(root: Path, *, jobs_dir: Path | None = None, ledger_path: Path | None = None, scan: Callable[[Path], list[int]] = processes_under,
         alive: Callable[[dict[int, str]], dict[int, str]] = surviving, fixed_parents: Callable[[], list[Path]] = unit_parents) -> dict[str, Any]:
    """What a reset finds (changes nothing): ``refusal`` None when it may reset."""
    root = Path(root)
    jobs_dir = Path(jobs_dir) if jobs_dir is not None else root / "jobs"
    store = StateStore(root / STATE_NAME)
    found: dict[str, Any] = {"root": str(root), "problem": None, "body": None, "named": {}, "alive": {}, "refusal": None}
    try:
        found["body"] = store.read(jobs_dir)
    except StateError as exc:
        found["problem"] = str(exc)
    boot = boot_id()
    named: dict[int, str] = {}
    body = found["body"]
    if body is not None and body.get("boot_id") == boot:
        for survivors in body["degraded"].values():
            named.update({int(pid): start for pid, start in survivors.items()})
        for entry in body["kept"].values():
            named.update({int(pid): start for pid, start in entry.get("roots", {}).items()})
    try:
        named.update(_ledger_roots(ledger_path or root / "ledger.sqlite3", boot))
        if not _process_table():
            raise Uncertain("the process table cannot be read")
        living = alive(named)
        # PX-R8 S4 (ECO-D-146): the parents come from the unit's FIXED cgroup location, plus whatever plausible lines job-groups.parents holds; an absent, truncated or corrupt
        # file never sends the reset back to a same-user /proc scan.  That legacy scan runs ONLY for a root an explicitly unqualified (non-cgroup) worker marked, and then in ADDITION.
        recorded, note = read_parents_lenient(root)
        parents = list(dict.fromkeys([*fixed_parents(), *recorded]))
        found["parents_file"] = note or "readable"
        try:
            groups = scan_parents(parents)
        except GroupUnreadable as exc:
            raise Uncertain(str(exc)) from exc
        legacy = unqualified(root)
        found["mechanism"] = "fallback" if legacy else "cgroup"
        under = [pid for members in groups.values() for pid in members if pid not in living]      # (ECO-D-145: the job groups; an unrelated process is never examined)
        if legacy:
            under += [pid for pid in scan(root) if pid not in living and pid not in under]
        found["unexplained"] = _unexplained(jobs_dir, ledger_path or root / "ledger.sqlite3", body, groups=set(groups))
    except Uncertain as exc:
        found["refusal"] = f"uncertain: {exc}"
        return found
    found["named"] = {str(pid): start for pid, start in named.items()}
    found["alive"] = {str(pid): "named" for pid in living} | {str(pid): "in a job group or under the worker root" for pid in under}
    if found["alive"]:
        found["refusal"] = f"{len(found['alive'])} relevant process(es) still alive: {', '.join(sorted(found['alive'])[:8])}"
    return found


def reset(root: Path, *, confirm: bool, jobs_dir: Path | None = None, ledger_path: Path | None = None, scan: Callable[[Path], list[int]] = processes_under,
          alive: Callable[[dict[int, str]], dict[int, str]] = surviving, out: Callable[[str], None] = print, fixed_parents: Callable[[], list[Path]] = unit_parents) -> int:
    """0: reset done (or, without ``confirm``, it would be); 1: refused; 2: nothing to reset."""
    root = Path(root)
    lock_path = root / ".lock"
    try:
        descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    except OSError as exc:
        out(f"REFUSED: the worker's lock {lock_path} cannot be opened ({type(exc).__name__})")
        return 1
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            out(f"REFUSED: the worker is running (it holds {lock_path}); stop it first")
            return 1
        found = plan(root, jobs_dir=jobs_dir, ledger_path=ledger_path, scan=scan, alive=alive, fixed_parents=fixed_parents)
        out(f"Record: {found['problem'] or 'readable'}; processes named: {len(found['named'])}; alive: {len(found['alive'])}")
        if found["refusal"] is not None:
            out(f"REFUSED: {found['refusal']}; admission stays closed")
            return 1
        if found["problem"] is None and found["body"] is not None and not found["body"]["degraded"] and not found.get("unexplained"):
            out("Nothing to reset: the record is readable and names no survivor")
            return 2
        if not confirm:
            out("Would reset (run again with --confirm)")
            return 0
        old = found["body"] or {}
        retained_at = int(time.time())
        why = "found by the audited space-guard-reset: no record entry and no unfinished ledger row explain it (or a stop or end nothing recorded)"
        folders = Path(jobs_dir) if jobs_dir is not None else root / "jobs"
        kept = dict(old.get("kept", {})) | {job_id: {"stopped_at": time.monotonic(), "phase": "retained", "roots": {}, "retained_at": retained_at, "reason": why,
                                                     "retention_id": new_retention_id(), "folder": retained_identity(folders, job_id)}
                                            for job_id in found.get("unexplained", [])}      # (PX-R8 S5: RETAINED, never pressure-released; PX-R9 S5: its durable identity)
        body = empty_body() | {"boot_id": boot_id(), "kept": kept, "releasing": old.get("releasing", {}), "released": old.get("released", []),
                                "released_ids": old.get("released_ids", [])}
        assign_retention_ids(body, folders)      # (an older RETAINED entry carried over gets its identity now)
        body = fit_outcomes(body, old.get("release_outcomes", []))      # (PX-R9 S2: the release outcomes survive the reset)
        audit = {"at": int(time.time()), "uid": os.geteuid(), "boot_id": boot_id(), "cleared": found["problem"] or "survivors proved gone", "named": found["named"],
                 "kept": sorted(body["kept"]), "releasing": sorted(body["releasing"]),
                 "mechanism": found.get("mechanism"), "parents_file": found.get("parents_file"), "unexplained_retained": found.get("unexplained", [])}
        with open(root / AUDIT_NAME, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(audit, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        StateStore(root / STATE_NAME).create(body)
        out(f"RESET: a new record was written; the audit line is in {root / AUDIT_NAME}")
        return 0
    finally:
        os.close(descriptor)


def _who() -> str:
    try:
        import pwd
        return f"cli:{pwd.getpwuid(os.geteuid()).pw_name}"
    except (ImportError, KeyError):
        return f"cli:uid-{os.geteuid()}"


def release(root: Path, job_id: str, *, confirm: bool, reason: str = "", retention_id: str | None = None, jobs_dir: Path | None = None,
            fixed_parents: Callable[[], list[Path]] = unit_parents, out: Callable[[str], None] = print) -> int:
    """PX-R8 S5: ``forgecommand-worker space-guard-release --job <id>``, the audited per-folder release of ONE RETAINED folder (the worker stopped: its ``.lock`` is held).  Refused
    when the record cannot be read, the folder is not RETAINED, the job has survivors, or its job group is live or unreadable.  Audit line (synced), then a durable RELEASING intent,
    then the quarantine move and delete, then RELEASED with ``by``.  Nothing else in the record changes: no survivor, problem or other folder, so admission is never reopened by it,
    and it is no substitute for ``space-guard-reset``.  0: released (or, without ``confirm``, it would be); 1: refused or failed.  PX-R9 S5: ``retention_id`` (``--retention-id``)
    replaces ``--retained-at`` and stays optional, as that was; when given it must equal the entry's.  Whether given or not, the folder must be a directory, not a link, with the
    recorded st_dev/st_ino, else REFUSED (NOT_THE_FOLDER).  PX-R9 S2: the folder is renamed to its own quarantine name and only that path is deleted."""
    root = Path(root)
    jobs_dir = Path(jobs_dir) if jobs_dir is not None else root / "jobs"
    by = _who()
    audit: dict[str, Any] = {"action": RETAINED_COMMAND, "job_id": job_id, "by": by, "via": "cli", "command_id": None, "reason": reason[:300], "retained_at": None,
                             "retention_id": retention_id}

    def refuse(why: str) -> int:
        write_release_audit(root, audit | {"step": "refused", "folder": None, "detail": why}, strict=False)
        out(f"REFUSED: {why}; nothing was deleted")
        return 1
    try:
        descriptor = os.open(root / ".lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    except OSError as exc:
        out(f"REFUSED: the worker's lock cannot be opened ({type(exc).__name__})")
        return 1
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            out("REFUSED: the worker is running; stop it first (or release through the controller's Admin page)")
            return 1
        store = StateStore(root / STATE_NAME, helper=False)
        try:
            body = store.read(jobs_dir)
        except StateError as exc:
            return refuse(f"the recovery record is {exc} (only the audited space-guard-reset clears that)")
        if body is not None and assign_retention_ids(body, jobs_dir):      # (PX-R9 S5: a PX-R8 entry gets its identity at this first load, persisted before anything else)
            try:
                store.write(body)
            except OSError as exc:
                out(f"FAILED: the recovery record could not be written ({type(exc).__name__}); nothing was moved or deleted")
                return 1
        entry = (body or {}).get("kept", {}).get(job_id)
        if body is None or entry is None or entry.get("phase") != "retained":
            return refuse(f"the folder {job_id} is not RETAINED")
        audit["retained_at"] = entry["retained_at"]
        if retention_id is not None and (not valid_retention_id(retention_id) or entry.get("retention_id") != retention_id):
            return refuse(NOT_THE_FOLDER)
        audit["retention_id"] = entry["retention_id"]
        if job_id in body["degraded"]:
            return refuse(f"job {job_id} has processes not proved gone")
        recorded, _note = read_parents_lenient(root)
        try:
            groups = scan_parents(list(dict.fromkeys([*fixed_parents(), *recorded])))
        except GroupUnreadable as exc:
            return refuse(f"a job group cannot be read ({exc})")
        if groups.get(job_id):
            return refuse(f"the job group of {job_id} has live processes")
        if not confirm:
            out(f"Would release the RETAINED folder {job_id} (run again with --confirm)")
            return 0
        try:
            quarantine = Quarantine(jobs_dir)
        except OSError as exc:
            return refuse(f"the jobs folder or its quarantine cannot be opened safely ({type(exc).__name__})")
        try:
            identity, refusal = folder_identity(quarantine, job_id)
            if refusal in ("the job path is a symlink", "the job path is not a folder") or (identity is not None and identity != entry.get("folder")):
                return refuse(NOT_THE_FOLDER)
            if refusal is not None:
                return refuse(refusal)
            name = QUARANTINE_PREFIX + entry["retention_id"]
            try:
                write_release_audit(root, audit | {"step": "intent", "folder": identity})
                if identity is not None:
                    kept = {key: value for key, value in body["kept"].items() if key != job_id}
                    store.write(body | {"kept": kept, "releasing": body["releasing"] | {job_id: {"folder": identity, "jobs": list(quarantine.jobs_id), "by": by,
                                                                                                  "retention_id": entry["retention_id"], "quarantine": name,
                                                                                                  "retained_at": entry["retained_at"], "reason": reason[:300]}}})
            except OSError as exc:
                out(f"FAILED: the release's intent could not be recorded ({type(exc).__name__}); nothing was moved or deleted")
                return 1
            if identity is not None:
                why = move_to_quarantine(quarantine, job_id, identity, name)
                if why is None:      # (PX-R9 S2: the rename is recorded before the delete, so a restart never looks at the original name again)
                    try:
                        moved = store.read(jobs_dir) or body
                        store.write(moved | {"releasing": moved["releasing"] | {job_id: moved["releasing"][job_id] | {"moved": True}}})
                    except (OSError, StateError, KeyError) as exc:
                        why = f"the rename into the quarantine could not be recorded ({type(exc).__name__}); nothing was deleted"
                why = why or delete_quarantined(quarantine, name, identity)
                if why is not None:
                    write_release_audit(root, audit | {"step": "failed", "folder": identity, "detail": why}, strict=False)
                    out(f"FAILED: {why}; the release stays recorded and the worker finishes or refuses it at its next start")
                    return 1
            now = int(time.time())
            done = store.read(jobs_dir) or body
            store.write(done | {"kept": {key: value for key, value in done["kept"].items() if key != job_id},
                                "releasing": {key: value for key, value in done["releasing"].items() if key != job_id},
                                "released": (list(done["released"]) + [{"job_id": job_id, "released_at": now, "why": RETAINED_RELEASE_WHY.format(by=by), "by": by}])[-16:],
                                "released_ids": [item for item in done["released_ids"] if item != job_id][-255:] + [job_id]})
            write_release_audit(root, audit | {"step": "released", "folder": identity}, strict=False)
        finally:
            quarantine.close()
        out(f"RELEASED: the RETAINED folder {job_id} was deleted; the audit lines are in {root / 'space-guard-release.log'}; admission is unchanged")
        return 0
    finally:
        os.close(descriptor)


def add_release_parser(sub: Any) -> None:
    parser = sub.add_parser("space-guard-release", help="the audited release (deletion) of ONE folder the space-guard-reset RETAINED (the worker must be stopped); "
                            "without --confirm it changes nothing")
    parser.add_argument("--job", required=True, help="the RETAINED folder's job id")
    parser.add_argument("--retention-id", default=None, help="the retention_id the health report shows (refused when it differs; replaces --retained-at)")
    parser.add_argument("--reason", default="", help="why it is released (into the audit line)")
    parser.add_argument("--confirm", action="store_true", help="release when every check passes (an audit line is written first)")


def run_release(args: argparse.Namespace) -> int:
    root = Path(args.root).expanduser()
    return release(root, str(args.job), confirm=bool(args.confirm), reason=str(args.reason or ""), retention_id=args.retention_id, jobs_dir=root / "jobs")


def add_parser(sub: Any) -> None:
    parser = sub.add_parser("space-guard-reset", help="the audited reset of the space guard's recovery record (the worker must be stopped and every relevant process gone); "
                            "without --confirm it changes nothing")
    parser.add_argument("--confirm", action="store_true", help="reset when every check passes (an audit line is written first)")


def run(args: argparse.Namespace) -> int:
    root = Path(args.root).expanduser()
    return reset(root, confirm=bool(args.confirm), jobs_dir=root / "jobs", ledger_path=root / "ledger.sqlite3")      # (WorkerConfig.jobs_dir and ledger_path)
