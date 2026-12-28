"""The controller's access authority for the worker project cache (FC-PX-11 W2b; contract r3a F1-F3, F5, r3b G1 and G2).

Everything that decides whether the controller may *release project bytes* to a machine, and everything that takes that permission away, goes through this module, so the two can
never race.  The single authority process (the controller) holds:

* **a machine gate** (F3): one mutex for each machine.  An access-pair creation (granting a repository, accepting a cached job) and a machine-wide removal both take it first.  A
  machine-wide removal holds it from enumeration of the machine's pairs through the commit, so no pair appears after its list is taken;
* **a writer-preferring fence** (F1) for each (machine, repository) pair.  A transfer holds it *shared* for one chunk only (re-check, then hand at most 1 MiB to the transport under a
  deadline) and releases it between chunks.  An access removal takes it *exclusive*; once an exclusive waiter is registered no new shared holder is admitted, so the waiter waits at most
  one chunk deadline;
* **an emission mutex** (G1) for each pair, taken before the shared fence and held until the chunk is handed over, so at most one chunk of a pair is ever between "accepted by the
  transport" and "commit" (ECO-D-105: that is the whole bounded residual);
* **a pair epoch** (in memory, raised by every removal while it holds the pair exclusive) which a transfer reads at admission and compares at every chunk, so a removal followed by a
  new grant still ends the old transfer;
* **the machine's authority epoch** (``machine_identities.authority_epoch``, G2), raised by every machine-wide removal.  A grant reads it with its precondition and re-reads it after
  taking the gate.

``AccessAuthority.remove`` is the only code that removes access (F5).  It takes the gate, then the pair fences in canonical order (F2: sorted by machine, repository), runs one transaction
(the cause's own row changes, the machine's cache rows dropped, the epoch raised, the jobs offered or granted released), raises the pair epochs, and only then lets go.

Lock order, everywhere: machine gate, then pair fences in canonical order, then the database write lock.  A transfer holds one emission mutex and one shared fence and takes no gate.
"""
from __future__ import annotations

import contextlib
import enum
import json
import logging
import sqlite3
import threading
from pathlib import Path
from typing import Any, Callable, Iterator, Sequence

from .controller_lock import held_by_this_process, lock_is_held
from .errors import ConductorError
from .project_cache import ACCESS_RELEASE_PREFIX, ProjectCache

LOG = logging.getLogger("forgecommand")

#: How long one chunk may take to be handed to a transport before the stream is aborted and the connection closed (F1).
CHUNK_DEADLINE_SECONDS = 10.0
#: The most one emission releases (ECO-D-105: the bounded residual after a removal is at most one chunk of this size).
CHUNK_BYTES = 1 << 20
#: The error code a refusal for a removed access carries (409), and the reason an ssh/stdio stream cut by a removal is aborted with (FC-PX-11 W2c-4).
ACCESS_REMOVED_CODE = "access_removed"
#: The key of a job that names no repository (a machine's test job): it still takes a fence of its own so the same rules apply.
NO_REPOSITORY = ""


class AccessCause(str, enum.Enum):
    """The six ways access is removed (F5).  ``REPOSITORY_REMOVED`` is repository-scoped; the others are machine-wide."""

    REPOSITORY_REMOVED = "repository_removed"
    LEFT_APPROVED = "left_approved"          # revocation: the machine leaves APPROVED
    QUARANTINE = "quarantine"
    REFUSAL = "refusal"
    RE_ENROLLMENT = "re_enrollment"
    CERTWD_WITHDRAWAL = "certwd_withdrawal"  # the withdrawal of a machine's identity (its certificates)


class AccessRemoved(ConductorError):
    """The machine's access changed after a transfer was admitted: the stream ends (no more bytes are released for the pair)."""

    status, code = 409, ACCESS_REMOVED_CODE


class ChunkDeadline(ConductorError):
    """The transport did not take a chunk within its deadline: the stream is aborted and the connection closed."""

    status, code = 504, "chunk_deadline"


class PreconditionChanged(ConductorError):
    """A grant was decided on state older than a removal that has happened since: nothing is written."""

    status, code = 409, "authority_changed"


class RemovalRefused(ConductorError):
    """Another process holds the controller while this one tried to remove access: the change must go through the controller (its intent path)."""


class PairFence:
    """A readers-writer fence that prefers its writer: once an exclusive waiter registers, no new shared holder is admitted until it has acquired and released."""

    def __init__(self) -> None:
        self._condition = threading.Condition()
        self._readers = 0
        self._writer = False
        self._waiting = 0
        self.epoch = 0           # raised (under the exclusive hold) by every removal that affects this pair

    def acquire_shared(self) -> None:
        with self._condition:
            while self._writer or self._waiting:
                self._condition.wait()
            self._readers += 1

    def release_shared(self) -> None:
        with self._condition:
            self._readers -= 1
            if self._readers == 0:
                self._condition.notify_all()

    def acquire_exclusive(self) -> None:
        with self._condition:
            self._waiting += 1
            try:
                while self._writer or self._readers:
                    self._condition.wait()
            finally:
                self._waiting -= 1
            self._writer = True

    def release_exclusive(self) -> None:
        with self._condition:
            self._writer = False
            self._condition.notify_all()


class AccessFences:
    """The gates, fences and emission mutexes of one controller process."""

    def __init__(self) -> None:
        self._guard = threading.Lock()
        self._gates: dict[str, threading.Lock] = {}
        self._pairs: dict[tuple[str, str], PairFence] = {}
        self._emissions: dict[tuple[str, str], threading.Lock] = {}

    def gate(self, machine_id: str) -> threading.Lock:
        with self._guard:
            return self._gates.setdefault(machine_id, threading.Lock())

    def pair(self, machine_id: str, repository_id: str | None) -> PairFence:
        key = (machine_id, repository_id or NO_REPOSITORY)
        with self._guard:
            return self._pairs.setdefault(key, PairFence())

    def emission_lock(self, machine_id: str, repository_id: str | None) -> threading.Lock:
        key = (machine_id, repository_id or NO_REPOSITORY)
        with self._guard:
            return self._emissions.setdefault(key, threading.Lock())

    def known_repositories(self, machine_id: str) -> set[str]:
        """The repositories this process has ever fenced for the machine (a transfer registers its pair before it emits)."""
        with self._guard:
            return {repository for (machine, repository) in self._pairs if machine == machine_id}

    @contextlib.contextmanager
    def emission(self, machine_id: str, repository_id: str | None, *, mutex: Any = None) -> Iterator[PairFence]:
        """One chunk's worth of authority (G1 then F1): the pair's emission mutex, then the pair fence shared.  Both are released when the chunk has been handed over.
        ``mutex`` is for ``WorkerRoutes``' test-only seam (PX-12 benchmarks); the shipped call never passes it, so the pair's own mutex is always the one taken."""
        pair = self.pair(machine_id, repository_id)
        mutex = self.emission_lock(machine_id, repository_id) if mutex is None else mutex
        with mutex:
            pair.acquire_shared()
            try:
                yield pair
            finally:
                pair.release_shared()

    @contextlib.contextmanager
    def exclusive(self, machine_id: str, repositories: Sequence[str]) -> Iterator[list[PairFence]]:
        """Every listed pair, exclusive, taken in canonical order (F2).  The caller holds the machine gate."""
        taken: list[PairFence] = []
        try:
            for repository in sorted(set(repositories)):
                fence = self.pair(machine_id, repository)
                fence.acquire_exclusive()
                taken.append(fence)
            yield taken
        finally:
            for fence in reversed(taken):
                fence.release_exclusive()


class AccessAuthority:
    """The one removal and grant authority, owned by the ``Enrollment`` of a controller (so every caller that holds an enrollment reaches the same fences).

    ``job_repository`` (a callable, job id -> repository id or None) names the repository of a job when it is not in the scheduler's task record; ``listeners`` are called after a commit
    with ``(machine_id, repositories or None)`` (the project cache forgets what a machine reported)."""

    def __init__(self, enrollment: Any, *, state_dir: str | Path | None = None) -> None:
        self.enrollment = enrollment
        self.fences = AccessFences()
        self.job_repository: Callable[[str], str | None] | None = None
        self.listeners: list[Callable[[str, Sequence[str] | None], None]] = []
        self.state_dir = Path(state_dir) if state_dir is not None else self._default_state_dir()
        self.after_enumeration: Callable[[], None] | None = None      # (a test hook: runs with the gate held, after the pairs were listed and before anything is taken)

    @property
    def db(self) -> Any:
        return self.enrollment.db

    def _default_state_dir(self) -> Path | None:
        path = str(getattr(self.enrollment.db, "path", "") or "")
        return None if not path or path.startswith("/proc/") else Path(path).parent

    # ---- the other-process rule
    def _refuse_other_process(self) -> None:
        """A removal made from another process while the controller holds its lock is refused: it must go through the controller (the intent path), which owns the fences.  With the controller
        stopped nothing holds the lock and an offline change cannot race a stream."""
        if self.state_dir is None:
            return
        if lock_is_held(self.state_dir) is True and not held_by_this_process(self.state_dir):
            raise RemovalRefused("The controller is running, so access is removed through the controller, not from another process. Use the controller's own command or page. Nothing was changed.")

    # ---- reads
    def machine_epoch(self, machine_id: str) -> tuple[str | None, int]:
        rows = self.db.query("SELECT state,authority_epoch FROM machine_identities WHERE machine_id=?", (machine_id,))
        return (None, 0) if not rows else (str(rows[0]["state"]), int(rows[0]["authority_epoch"]))

    def approved_repositories(self, machine_id: str) -> set[str] | None:
        rows = self.db.query("SELECT state,approval_json FROM machine_identities WHERE machine_id=?", (machine_id,))
        if not rows or rows[0]["state"] != "APPROVED" or not rows[0]["approval_json"]:
            return None
        try:
            return {str(item) for item in json.loads(rows[0]["approval_json"]).get("repositories", [])}
        except (ValueError, AttributeError, TypeError):
            return None

    def check_pair(self, machine_id: str, repository_id: str | None) -> None:
        """The re-check a transfer makes under the shared fence, for every chunk: the machine is APPROVED (or, for a job that names no repository, is the machine whose test job this is) and the
        repository is still one it may work on."""
        rows = self.db.query("SELECT state,approval_json FROM machine_identities WHERE machine_id=?", (machine_id,))
        if not rows:
            raise AccessRemoved("This machine is not known to the controller any more.")
        state = rows[0]["state"]
        if repository_id is None:
            if state == "APPROVED" or (state == "QUARANTINED" and rows[0]["approval_json"]):
                return
            raise AccessRemoved("This machine's access was removed.")
        if state != "APPROVED" or repository_id not in (self.approved_repositories(machine_id) or set()):
            raise AccessRemoved("This machine's access to this repository was removed.")

    # ---- creation of an access pair (F3, G2)
    def precondition(self, machine_id: str) -> tuple[str | None, int]:
        """The state and authority epoch a grant is decided on; hand it back to ``pair_creation``."""
        return self.machine_epoch(machine_id)

    @contextlib.contextmanager
    def pair_creation(self, machine_id: str, precondition: tuple[str | None, int]) -> Iterator[None]:
        """Take the machine gate for the creation of an access pair, and refuse (``PreconditionChanged``) when, now that the gate is held, the machine's state or authority epoch is not the one
        the grant was decided on (G2): no row created from a precondition older than a removal ever commits."""
        with self.fences.gate(machine_id):
            if self.machine_epoch(machine_id) != precondition:
                raise PreconditionChanged("This machine's standing changed while the grant was being decided, so nothing was written. Decide it again.")
            yield

    # ---- the one removal (F5)
    def _pairs_of(self, machine_id: str) -> set[str]:
        found = self.fences.known_repositories(machine_id) | {NO_REPOSITORY}
        found |= self.approved_repositories(machine_id) or set()
        found |= {str(row["repository_id"]) for row in self.db.query("SELECT DISTINCT repository_id FROM machine_project_bases WHERE machine_id=?", (machine_id,))}
        for row in self.db.query("SELECT job_id FROM worker_jobs WHERE machine_id=? AND state IN ('OFFERED','GRANTED','ACCEPTED')", (machine_id,)):
            repository = self.repository_of(str(row["job_id"]))
            if repository:
                found.add(repository)
        return found

    def repository_of(self, job_id: str) -> str | None:
        if self.job_repository is not None:
            found = self.job_repository(job_id)
            if found:
                return found
        rows = self.db.query("SELECT t.repository_id FROM worker_jobs j JOIN tasks t ON t.task_id=j.task_id WHERE j.job_id=?", (job_id,))
        return str(rows[0]["repository_id"]) if rows and rows[0]["repository_id"] else None

    def remove(self, cause: AccessCause, machine_id: str, repositories: Sequence[str] | None = None, *, actor: str = "controller", reason: str = "") -> dict[str, Any]:
        """Remove access for the machine: every repository (``repositories`` is None) or the listed ones (only for ``REPOSITORY_REMOVED``).  Returns what the cause's own change returned, plus
        ``released`` (the job ids released without being accepted) and ``dropped_rows``."""
        cause = AccessCause(cause)
        machine_wide = cause is not AccessCause.REPOSITORY_REMOVED
        if machine_wide and repositories is not None:
            raise ConductorError("Only the removal of a repository's access names repositories; every other cause removes the machine's whole access.")
        if not machine_wide and (not repositories or len(set(repositories)) != len(list(repositories))):
            raise ConductorError("Name the repositories whose access is removed, each once.")
        self._refuse_other_process()
        with self.fences.gate(machine_id):
            targets = sorted(self._pairs_of(machine_id)) if machine_wide else sorted(set(repositories or ()))
            if self.after_enumeration is not None:
                self.after_enumeration()
            with self.fences.exclusive(machine_id, targets) as held:
                stamp = self.enrollment.stamp()
                with self.db.transaction() as connection:
                    result = self.enrollment.removal_body(cause, connection, machine_id, None if machine_wide else list(repositories or ()), actor, reason, stamp)
                    dropped = ProjectCache.drop_rows(connection, machine_id, None if machine_wide else list(repositories or ()))
                    if machine_wide:
                        connection.execute("UPDATE machine_identities SET authority_epoch=authority_epoch+1,state_changed_at=? WHERE machine_id=?", (stamp, machine_id))
                    released = self._release_jobs(connection, machine_id, None if machine_wide else set(repositories or ()), stamp)
                    if cause is AccessCause.QUARANTINE:
                        # D9: a quarantined machine can be granted back without re-enrolment, with its old cache; so an all-project forget is queued in the same commit (nothing silently kept)
                        from . import __version__
                        from .project_forget import COMMAND, POLICY_VERSION, REQUESTED
                        self.db.audit(connection, actor=actor, event_type=REQUESTED, controller_version=__version__, policy_version=POLICY_VERSION,
                                      reason="a machine was quarantined: it is asked to forget its cached project copies",
                                      details={"machine_id": machine_id, "repository_ids": None, "requested_by": actor, "command": COMMAND, "dropped_rows": dropped},
                                      correlation={"machine_id": machine_id, "outcome_class": "PENDING"})
                    self.enrollment.audit(connection, actor=actor, event_type="MACHINE_ACCESS_REMOVED", reason=(reason or f"access removed: {cause.value}")[:500], machine_id=machine_id,
                                           details={"cause": cause.value, "repositories": None if machine_wide else sorted(repositories or ()), "released_jobs": len(released), "dropped_rows": dropped},
                                           outcome="DENIED")
                for fence in held:
                    fence.epoch += 1
        for listener in self.listeners:
            try:
                listener(machine_id, None if machine_wide else list(repositories or ()))
            except Exception:  # noqa: BLE001 - a listener is hygiene; the removal is already committed
                LOG.warning("A listener of an access removal failed; the removal itself was committed.", exc_info=True)
        return {**result, "released": released, "dropped_rows": dropped, "cause": cause.value}

    def _release_jobs(self, connection: sqlite3.Connection, machine_id: str, repositories: set[str] | None, stamp: str) -> list[str]:
        """Jobs handed out (OFFERED, GRANTED) and not accepted provably never ran: they are released, with the reason recorded (the existing never-accepted stop record) and WITHOUT charging the attempt (ECO-D-114, contract S5).  A job whose
        packet names no repository is released only by a machine-wide removal."""
        released: list[str] = []
        reason = ACCESS_RELEASE_PREFIX + "the machine's access was removed before it accepted the job"      # (ECO-D-114: the prefix is what tells the scheduler not to charge the attempt)
        for row in connection.execute("SELECT job_id,state FROM worker_jobs WHERE machine_id=? AND state IN ('OFFERED','GRANTED')", (machine_id,)).fetchall():
            if repositories is not None and self.repository_of(str(row["job_id"])) not in repositories:
                continue
            target = "WITHDRAWN" if row["state"] == "OFFERED" else "STOPPED"
            moved = connection.execute(f"UPDATE worker_jobs SET state='{target}',stopped_at=?,stop_proof=?,stop_kind='never-accepted' WHERE job_id=? AND state=?", (stamp, reason, row["job_id"], row["state"]))
            if moved.rowcount == 1:
                released.append(str(row["job_id"]))
        return released

    # ---- the one grant of a repository (F3, G2)
    def grant_repository(self, machine_id: str, repository_id: str, *, precondition: tuple[str | None, int] | None = None, actor: str = "controller") -> bool:
        """Add a repository to an APPROVED machine's approved list.  ``precondition`` is what the decision was made on (default: read now); the gate is taken and the state and epoch re-read."""
        precondition = precondition if precondition is not None else self.precondition(machine_id)
        with self.pair_creation(machine_id, precondition):
            if precondition[0] != "APPROVED":
                raise PreconditionChanged("Only an approved machine is given another repository. Nothing was changed.")
            with self.db.transaction() as connection:
                row = connection.execute("SELECT approval_json FROM machine_identities WHERE machine_id=? AND state='APPROVED'", (machine_id,)).fetchone()
                if row is None or not row["approval_json"]:
                    raise PreconditionChanged("Only an approved machine is given another repository. Nothing was changed.")
                approval = json.loads(row["approval_json"])
                if repository_id in approval.get("repositories", []):
                    return False
                approval["repositories"] = sorted([*approval.get("repositories", []), repository_id])
                connection.execute("UPDATE machine_identities SET approval_json=? WHERE machine_id=?", (json.dumps(approval, sort_keys=True), machine_id))
                self.enrollment.audit(connection, actor=actor, event_type="MACHINE_REPOSITORY_GRANTED", reason="a repository was added to an approved machine", machine_id=machine_id,
                                       details={"repository_id": repository_id})
        return True
