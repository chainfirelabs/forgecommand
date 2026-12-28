"""FC-PX-11 PX-R7 (ECO-D-145): each guarded job's process identity, established BEFORE its untrusted agent starts.

Mechanism ``cgroup`` (preferred): a per-job cgroup v2 folder ``fc-job-<job id>`` under the worker's own cgroup.  The agent's supervisor is started through this module's trampoline
(Run as ``python -P -m forgecommand.worker.job_group --group <folder> -- <supervisor command>``), which moves itself into the folder and only then ``exec``s the supervisor (same pid, same start
ticks); the agent is started later by the supervisor, so every process of the job, a descendant that calls ``setsid``/``setpgid`` or double-forks included, is a member of that folder
(cgroup membership is inherited on fork and no unprivileged call leaves it).  A failed join exits 125 before the supervisor runs: the step is never started without its group.  The
folder is discoverable independently of the worker's memory: its parent is appended (synced) to ``<root>/job-groups.parents`` at start, so a restarted worker and the audited reset
look at ForgeCommand's job groups ONLY, never at unrelated processes of the same user.  ``cgroup.kill`` ends every member at once; an empty ``cgroup.procs`` proves the job gone.

PX-R8 S1 (ECO-D-146): membership alone is not enough, because the job group's PARENT (the worker's own cgroup) belongs to the same user, so an agent could write itself into the
parent's ``cgroup.procs`` and leave its group.  The agent's whole tree therefore runs in bubblewrap with ``--unshare-user --unshare-cgroup``, started from inside the job group: its
cgroup namespace is rooted at the job group, and the kernel refuses (ENOENT) any move whose source or destination is outside the writer's cgroup namespace, so no process of the
agent can name or join a cgroup above its own.  The worker proves this at start (``namespace_problem``: a real sandbox started inside a probe group must see itself at ``0::/``)
and the executor refuses a launch without those flags (``agent_confined``).  A machine whose sandbox cannot take a cgroup namespace, or a pod-only runtime whose agent runs
without the sandbox, runs in the fallback below, reported as ``no_cgroup_namespace``.

Mechanism ``fallback`` (no writable cgroup): the trampoline makes the supervisor a child subreaper (``PR_SET_CHILD_SUBREAPER``) in a session of its own, so while the supervisor lives an
orphaned descendant is re-parented to it and the guard's tree walk still finds it.  That does NOT prove equivalent identity or descendant coverage (the supervisor itself can die and
its orphans then leave the tree, and nothing names the job's processes after a restart), so in this mode uncertainty keeps admission closed: a guard stop closes admission until the
audited reset, and a restart with job folders on disk fails closed.
"""

from __future__ import annotations

import ctypes
import logging
import os
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

CGROUP_ROOT = Path("/sys/fs/cgroup")
GROUP_PREFIX = "fc-job-"
LOG = logging.getLogger("forgecommand.worker")
PARENTS_NAME = "job-groups.parents"
UNQUALIFIED_NAME = "job-groups.unqualified"      # (PX-R8 S4: written, synced, by a worker that runs WITHOUT per-job cgroups: only then may the reset use the legacy /proc scan)
UNIT_GLOB = "forgecommand-worker-*.service"      # (user_unit.UNIT_PREFIX: the worker's unit, named for the machine)
JOIN_FAILED = 125
BWRAP = "/usr/bin/bwrap"      # (the agent's sandbox program: runtime/acp.py OMPACPLaunch.build's default)
AGENT_NAMESPACE_FLAGS = ("--unshare-user", "--unshare-cgroup")      # (PX-R8 S1: the agent's tree gets a cgroup namespace rooted at its job group)
NO_JOB_CGROUP = "no_job_cgroup"      # (guard_state.SIGNAL_BOUND_REASONS: the values the fallback reports as its signal bound's reason)
NO_CGROUP_NAMESPACE = "no_cgroup_namespace"
NAMESPACE_PROBE_SECONDS = 15
_PR_SET_CHILD_SUBREAPER = 36


class GroupUnreadable(Exception):
    """A job group that exists but cannot be read: uncertainty (fail closed)."""


def own_cgroup(proc_cgroup: Path = Path("/proc/self/cgroup"), root: Path = CGROUP_ROOT) -> Path | None:
    try:
        for line in proc_cgroup.read_text(encoding="ascii").splitlines():
            if line.startswith("0::"):
                return root / line[3:].lstrip("/")
    except OSError:
        return None
    return None


def members_of(folder: Path) -> list[int]:
    """The pids in a job group ([] when the folder is gone); ``GroupUnreadable`` when it exists but cannot be read."""
    try:
        text = (folder / "cgroup.procs").read_text(encoding="ascii")
    except FileNotFoundError:
        if folder.exists():
            raise GroupUnreadable(f"{folder.name} has no readable member list") from None
        return []
    except OSError as exc:
        raise GroupUnreadable(f"{folder.name} cannot be read ({type(exc).__name__})") from exc
    try:
        return [int(item) for item in text.split()]
    except ValueError as exc:
        raise GroupUnreadable(f"{folder.name} lists something that is not a pid") from exc


def scan_parents(parents: list[Path]) -> dict[str, list[int]]:
    """job id -> members of every ForgeCommand job group under ``parents`` (folders named ``fc-job-*`` only); ``GroupUnreadable`` for any doubt."""
    found: dict[str, list[int]] = {}
    for parent in parents:
        try:
            entries = [entry for entry in os.scandir(parent) if entry.name.startswith(GROUP_PREFIX) and entry.is_dir(follow_symlinks=False)]
        except FileNotFoundError:
            continue      # (the worker's old cgroup was removed with its unit: nothing of it is left)
        except OSError as exc:
            raise GroupUnreadable(f"the job groups under {parent} cannot be listed ({type(exc).__name__})") from exc
        for entry in entries:
            found.setdefault(entry.name[len(GROUP_PREFIX):], []).extend(members_of(Path(entry.path)))
    return found


def _plain_parent(line: str) -> bool:
    return line.startswith(str(CGROUP_ROOT) + "/") and "\x00" not in line and "/../" not in line + "/" and not line.endswith("/..")


def read_parents_lenient(root: Path) -> tuple[list[Path], str | None]:
    """PX-R8 S4: the parents ``job-groups.parents`` lists, whatever its state: (the plausible lines, a note when it is absent, unreadable, truncated or corrupt).  The reset never
    depends on this file: it always adds ``unit_parents``, so a missing or damaged file never sends it back to a same-user /proc scan."""
    try:
        raw = (Path(root) / PARENTS_NAME).read_bytes()
    except FileNotFoundError:
        return [], "absent"
    except OSError as exc:
        return [], f"unreadable ({type(exc).__name__})"
    text = raw.decode("utf-8", errors="replace")
    lines = text.split("\n")
    note = None if raw.endswith(b"\n") or not raw else "truncated"
    if "\ufffd" in text or any(line and not _plain_parent(line) for line in lines):
        note = "corrupt"
    whole = lines[:-1] if not raw.endswith(b"\n") else lines      # (a last line without its newline may be cut short: it is not trusted, the unit's location covers it)
    return [Path(line) for line in dict.fromkeys(whole) if line and _plain_parent(line) and "\ufffd" not in line], note


def unit_parents(uid: int | None = None, root: Path = CGROUP_ROOT) -> list[Path]:
    """PX-R8 S4: the worker unit's FIXED cgroup locations (a user unit under ``user@<uid>.service`` or its ``app.slice``; a system unit under ``system.slice``), whatever the parents
    file says.  Each is a parent of the worker's ``fc-job-*`` groups (the worker's own cgroup is its unit's)."""
    uid = os.geteuid() if uid is None else uid
    manager = root / "user.slice" / f"user-{uid}.slice" / f"user@{uid}.service"
    found: list[Path] = []
    for base in (manager, manager / "app.slice", root / "system.slice"):
        try:
            found += sorted(path for path in base.glob(UNIT_GLOB) if path.is_dir() and not path.is_symlink())
        except OSError:
            continue
    return found


SETUP_AGAIN = "run `forgecommand-worker setup` again on this machine, which installs the worker's unit with delegation"
NO_NAMESPACE_REMEDIATION = ("`forgecommand-worker setup` cannot fix this: the sandbox on this machine does not allow a cgroup namespace for the worker. Run the worker where it does, "
                            "or have an administrator allow this worker to run on process-group identity from the Admin page (the worker then stays unqualified)")
REMEDIATION = {NO_JOB_CGROUP: SETUP_AGAIN, NO_CGROUP_NAMESPACE: NO_NAMESPACE_REMEDIATION}
# ^ PX-R9 S7: exactly one text per fallback reason, the single source: the health report's ``signal_bound.remediation``, the CLI and the S1 pre-execution refusal's detail use it
#   word for word (the controller and the Admin page show the reported string unchanged).


def remediation(reason: object) -> str | None:
    """PX-R9 S7: the remediation text of a signal-bound reason; None for every other reason and for none."""
    return REMEDIATION.get(reason) if isinstance(reason, str) else None


def marked_reason(root: Path) -> str | None:
    """The fallback reason value the worker wrote in its ``job-groups.unqualified`` marker (None: no marker, or one written before PX-R9 without the line)."""
    try:
        text = (Path(root) / UNQUALIFIED_NAME).read_text(encoding="utf-8")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("bound_reason: ") and line[len("bound_reason: "):] in REMEDIATION:
            return line[len("bound_reason: "):]
    return None


def unit_undelegated(parent: Path, run: Callable[[list[str]], tuple[int, str]] | None = None) -> str | None:
    """PX-R8 S3 (B2, C0): why the systemd unit (a service OR a scope) that owns the cgroup ``parent`` is NOT delegated, or None.  A writable cgroup is no proof: under
    ``user@<uid>.service`` every unit's cgroup belongs to the user, so a unit without ``Delegate=yes`` (a ``systemd-run --scope`` without ``--property=Delegate=yes`` too) can make
    child groups that its service manager does not leave alone.  The nearest unit in the path is asked about (``systemctl [--user] show NAME --property=Delegate --value``); an
    answer that is not ``yes``, or no answer, is a reason (fail closed).  A cgroup that sits directly in a ``*.slice`` is a reason too: systemd never delegates a slice.

    Not judged (None): a path with no systemd unit or slice in it at all, i.e. a container's or pod's cgroup (its own cgroup namespace root ``/``, or a runtime's
    ``kubepods/...`` tree).  That is safe because no systemd manager owns that subtree, so nothing reorganises the job groups under it; the container runtime delegated it by
    mounting the cgroup filesystem writable for the container, and the probe's writable folder with ``cgroup.kill`` is then the proof.  A runtime that names its cgroups like
    systemd units (``docker-<id>.scope``) is asked like any unit, and a container without a reachable manager therefore fails closed."""
    parts = parent.parts
    for index in range(len(parts) - 1, -1, -1):
        name = parts[index]
        if name.endswith(".slice"):
            where = "is" if index == len(parts) - 1 else f"sits directly in {name}, which"
            return f"the worker's cgroup {parent.name} {where} a systemd slice that is never delegated; {SETUP_AGAIN}"
        if not name.endswith((".service", ".scope")):
            continue
        user = any(part.startswith("user@") and part.endswith(".service") for part in parts[:index])
        argv = ["systemctl", *(["--user"] if user else []), "show", name, "--property=Delegate", "--value"]
        try:
            code, out = run(argv) if run is not None else manager_answer(argv)
        except (OSError, subprocess.SubprocessError) as exc:
            code, out = 127, type(exc).__name__
        if code == 0 and out.strip() == "yes":
            return None
        said = f"Delegate={out.strip()}" if code == 0 else f"no answer from the service manager (exit {code})"
        return f"the worker's unit {name} is not delegated ({said[:80]}); {SETUP_AGAIN}"
    return None


def manager_answer(argv: list[str]) -> tuple[int, str]:
    """The service manager's answer to ``argv`` (exit code, stdout); the one seam the suite replaces for its own scope (tests/__init__.py)."""
    done = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, check=False, timeout=15)
    return done.returncode, done.stdout or ""


def agent_confined(arguments: tuple[str, ...] | list[str], bwrap: str = BWRAP) -> bool:
    """PX-R8 S1: the agent's launch is the sandbox program with a user AND a cgroup namespace (flags before the command's ``--``)."""
    items = list(arguments)
    if not items or items[0] != bwrap:
        return False
    head = items[:items.index("--")] if "--" in items else items
    return all(flag in head for flag in AGENT_NAMESPACE_FLAGS)


def namespace_problem(group: Path, bwrap: str = BWRAP, timeout: float = NAMESPACE_PROBE_SECONDS) -> str | None:
    """PX-R8 S1: why an agent sandbox started inside the job group ``group`` does NOT get a cgroup namespace rooted at that group, or None.  The probe is real: this module's
    trampoline joins ``group`` and execs bubblewrap with the agent's namespace flags, and the sandboxed program must read ``0::/`` in its own ``/proc/self/cgroup`` (the namespace
    root is the group it was started in)."""
    if not Path(bwrap).is_file():
        return "the sandbox program is not installed"
    sandbox = [bwrap, "--die-with-parent", "--new-session", *AGENT_NAMESPACE_FLAGS, "--unshare-pid", "--cap-drop", "ALL", "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib",
               "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev", "--", "/usr/bin/cat", "/proc/self/cgroup"]
    command = [sys.executable, "-P", "-m", "forgecommand.worker.job_group", "--group", str(group), "--", *sandbox]
    try:
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, check=False,
                              env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(Path(__file__).resolve().parents[2]), "PYTHONDONTWRITEBYTECODE": "1"})
    except (OSError, subprocess.SubprocessError) as exc:
        return f"the sandbox could not be started ({type(exc).__name__})"
    if done.returncode == 0 and done.stdout.strip() == "0::/":
        return None
    said = " ".join((done.stderr or done.stdout or "").split())[:120] or f"exit {done.returncode}"
    return f"the agent's sandbox cannot take a cgroup namespace on this machine ({said})"


def unqualified(root: Path) -> bool:
    """The worker root was explicitly marked as a non-cgroup (fallback) worker's."""
    return os.path.lexists(Path(root) / UNQUALIFIED_NAME)


def read_parents(root: Path) -> list[Path]:
    try:
        text = (Path(root) / PARENTS_NAME).read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise GroupUnreadable(f"{PARENTS_NAME} cannot be read ({type(exc).__name__})") from exc
    return [Path(line) for line in dict.fromkeys(text.splitlines()) if line.startswith(str(CGROUP_ROOT) + "/")]


class JobGroups:
    """The worker's per-job cgroups (see the module).  ``mechanism`` is ``cgroup`` or ``fallback``; ``reason`` says why the fallback ran, and ``bound_reason`` is the signal
    bound's reason value for it (``no_job_cgroup``, or ``no_cgroup_namespace`` when the agent cannot be kept inside its group: PX-R8 S1).  ``sandboxed_agents`` is False for a
    pod-only runtime, whose agent runs without the sandbox and so without a cgroup namespace."""

    def __init__(self, root: Path, *, parent: Path | None = None, probe: bool = True, sandboxed_agents: bool = True) -> None:
        self.root = Path(root)
        self.parent = parent if parent is not None else own_cgroup()
        self.mechanism = "fallback"
        self.reason: str | None = "no cgroup v2 entry for this process"
        self.bound_reason = NO_JOB_CGROUP
        self.sandboxed_agents = sandboxed_agents
        self.marker_error: str | None = None      # (PX-R9 B1-b: why the ``job-groups.unqualified`` marker could not be written, else None)
        self.made: set[str] = set()      # (PX-R7 C2: the jobs whose group THIS process created; in memory only, no timestamps: an older leftover is never counted as its own)
        self.made_folders: set[str] = set()      # (the jobs whose folder THIS process created, noted by the executor when it makes the folder)
        if probe and self.parent is not None:
            self.reason = self._probe()
            if self.reason is None:
                self.mechanism = "cgroup"
                self._remember_parent()
        if probe and self.mechanism != "cgroup":
            self._mark_unqualified()

    def _mark_unqualified(self) -> None:
        """PX-R8 S4: this root's worker runs without per-job cgroups; the reset may use the legacy /proc scan for it (and only for it)."""
        try:
            self.root.mkdir(parents=True, exist_ok=True)
            with open(self.root / UNQUALIFIED_NAME, "w", encoding="utf-8") as handle:
                handle.write(f"unqualified: {self.reason}\n")
                handle.write(f"bound_reason: {self.bound_reason}\n")
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            self.marker_error = f"{type(exc).__name__}"
            LOG.error("the job-groups.unqualified marker could not be written (%s); this worker is unqualified all the same", self.marker_error)

    def _probe(self) -> str | None:
        assert self.parent is not None
        if not (self.parent / "cgroup.procs").exists():
            return f"{self.parent} is not a cgroup v2 folder"
        probe = self.parent / f"{GROUP_PREFIX}probe-{os.getpid()}"
        try:
            probe.mkdir()
        except FileExistsError:
            pass
        except OSError as exc:
            return f"the worker's cgroup {self.parent} is not writable ({type(exc).__name__}); {SETUP_AGAIN}"
        try:
            if not (probe / "cgroup.kill").exists():
                return "this kernel has no cgroup.kill"
            undelegated = unit_undelegated(self.parent)
            if undelegated is not None:
                return undelegated
            self.bound_reason = NO_CGROUP_NAMESPACE
            if not self.sandboxed_agents:
                return "the agent runs without the worker's sandbox in this pod, so it has no cgroup namespace and could leave its job's cgroup"
            confined = namespace_problem(probe)
            if confined is not None:
                return f"{confined}, so an agent could leave its job's cgroup"
            self.bound_reason = NO_JOB_CGROUP
        finally:
            try:
                (probe / "cgroup.kill").write_text("1", encoding="ascii")      # (nothing outlives the probe, a timed-out sandbox included)
            except OSError:
                pass
            for _ in range(50):
                try:
                    probe.rmdir()
                    break
                except FileNotFoundError:
                    break
                except OSError:
                    time.sleep(0.02)
        return None

    def _remember_parent(self) -> None:
        assert self.parent is not None
        try:
            known = read_parents(self.root)
        except GroupUnreadable:
            known = []
        if self.parent in known:
            return
        self.root.mkdir(parents=True, exist_ok=True)
        with open(self.root / PARENTS_NAME, "a", encoding="utf-8") as handle:
            handle.write(f"{self.parent}\n")
            handle.flush()
            os.fsync(handle.fileno())

    def parents(self) -> list[Path]:
        known = read_parents(self.root)
        if self.parent is not None and self.mechanism == "cgroup" and self.parent not in known:
            known.append(self.parent)
        return known

    def folder(self, job_id: str) -> Path | None:
        return None if self.mechanism != "cgroup" or self.parent is None else self.parent / f"{GROUP_PREFIX}{job_id}"

    def create(self, job_id: str) -> Path | None:
        """The job's group, made empty and ready before its supervisor starts (None in the fallback).  The job is noted in ``made``: its group is this process's own."""
        folder = self.folder(job_id)
        if folder is None:
            return None
        try:
            folder.mkdir()
        except FileExistsError:
            if members_of(folder):
                raise GroupUnreadable(f"{folder.name} already has members") from None
        self.made.add(job_id)
        return folder

    def note_folder(self, job_id: str) -> None:
        """The executor made this job's folder now (it did not exist): this process's own, not a leftover of an earlier one."""
        self.made_folders.add(job_id)

    def trampoline(self, folder: Path | None, command: list[str]) -> list[str]:
        return [sys.executable, "-P", "-m", "forgecommand.worker.job_group", *(["--group", str(folder)] if folder is not None else []), "--", *command]

    def scan(self) -> dict[str, list[int]]:
        return scan_parents(self.parents())

    @staticmethod
    def kill(folder: Path) -> None:
        try:
            (folder / "cgroup.kill").write_text("1", encoding="ascii")
        except FileNotFoundError:
            pass

    @staticmethod
    def remove(folder: Path) -> bool:
        try:
            folder.rmdir()
        except FileNotFoundError:
            return True
        except OSError:
            return False
        return True


def _subreaper() -> None:
    try:
        ctypes.CDLL(None, use_errno=True).prctl(_PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
    except (OSError, AttributeError):
        pass


def main(argv: list[str]) -> int:
    """The trampoline: join the group (when given), become a subreaper, then exec the command.  Exits ``JOIN_FAILED`` and runs nothing when the group cannot be joined."""
    group = None
    if argv[:1] == ["--group"]:
        group, argv = argv[1], argv[2:]
    if argv[:1] != ["--"] or len(argv) < 2:
        sys.stderr.write("usage: job_group [--group FOLDER] -- COMMAND...\n")
        return 2
    command = argv[1:]
    if group is not None:
        try:
            descriptor = os.open(os.path.join(group, "cgroup.procs"), os.O_WRONLY | os.O_CLOEXEC)
            try:
                os.write(descriptor, b"0")
            finally:
                os.close(descriptor)
            if str(os.getpid()) not in open(os.path.join(group, "cgroup.procs"), encoding="ascii").read().split():
                raise OSError("not a member after the join")
        except OSError as exc:
            sys.stderr.write(f"the job's process group could not be joined ({exc}); the step is not started\n")
            return JOIN_FAILED
    _subreaper()
    os.execv(command[0], command)
    return JOIN_FAILED      # (not reached)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
