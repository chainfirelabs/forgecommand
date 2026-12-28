"""The controller side of the worker project cache (FC-PX-11, contract r3c, W2a).

The cache is offered on the mutual-TLS listener only (H1).  A cached copy only lets the controller send *fewer* objects; acceptance, quarantine import, verification and integration read
only controller-held state, exactly as before.  A worker's claim is never trusted alone: a prerequisite is used only when the controller itself shipped that commit to that machine, the
machine's latest fresh inventory lists it under the same cache key, and it is an ancestor of the new base in the controller's own checkout.  A false claim can only cause a miss, and a
miss means a full bundle.

What lives here:

* the transport rule (``offers``): decided from the authenticated session the controller built (``machine["transport"]``), never from a request or from what the worker advertises;
* the cache epoch and the cache key (``cache_epoch``, ``cache_key``), derived only from controller-held facts;
* the latest inventory a machine reported (evidence in memory, not authority; a restart or a stale report means "empty");
* prerequisite selection, the record of what a machine accepted (``machine_project_bases``), and the one allowed replacement of a job's bundle (``rebase_full``).
"""
from __future__ import annotations

import hashlib
import json
import logging
import secrets
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .database import Database
from .errors import ConductorError
from .worker_protocol import ProtocolError, validate

LOG = logging.getLogger("forgecommand")

CAPABILITY = "project_cache"
VERSION = 1
W3_VERSION = 2                      # PX-11 W3 (C9, S5): an inventory of version 2 says the worker takes the command forget_projects
VERSIONS = (VERSION, W3_VERSION)    # offered in every report answer; a pre-W3 worker picks 1 (its strict inventory schema has version const 1), a W3 worker 2
DEFAULT_CAP_BYTES = 10 * 1024 ** 3
MAX_PREREQUISITES = 4
MAX_ROWS = 16                       # rows kept for each (machine, repository): the oldest are dropped
INVENTORY_FRESH_SECONDS = 120       # two report intervals
ACCEPT_SECONDS_BASE = 600           # the pre-accept allowance of a cache grant: this plus one second for each MiB of its bundle
BUNDLE_FILES = {1: "bundle", 2: "bundle.2"}
UNCHARGED_PREFIX = "prerequisite failed after accept, not charged: "      # (written by the controller itself into stop_proof; the worker's own words follow)
UNCHARGED_ATTEMPT_STATUS = "PREREQUISITE_RELEASED"      # the attempt status of a step released uncharged; ``_attempts_used`` does not count it
ACCESS_RELEASE_PREFIX = "access removed before the job was accepted, not charged: "      # (ECO-D-114: written by the controller into stop_proof when an access removal releases an OFFERED or GRANTED job; such a job never ran)
CACHE_RELEASE_PREFIX = "project copy missed twice, released before accept, not charged: "      # (ECO-D-130, C8: the typed marker ProjectCache.release writes into stop_proof; such a job never ran)
UNCHARGED_LIMIT = 3                 # a step is released uncharged at most this many times: a machine that fails every time is charged like any other failure
SPACE_PREFIX = "insufficient disk space for the job, not charged: "      # (ECO-D-121(a): written by the controller into stop_proof when the worker refuses a granted or accepted step for want of disk space; shares UNCHARGED_LIMIT with the prerequisite release)
SPACE_GUARD_RAN_WORDS = "the step was running"      # (P2, ECO-D-133: the words the controller's stall reason carries when the worker's runtime free-space guard stopped a step the controller had recorded as accepted; stopped_work looks for them)
SPACE_GUARD_UNCHARGED_REASON = ("the step was running and the machine stopped it because the machine ran low on disk space; its partial work is kept on that machine and nothing was charged")
SPACE_GUARD_CHARGED_REASON = ("the step was running and the machine stopped it because the machine ran low on disk space (insufficient disk space) and has done so too often, so this attempt is charged; "
                              "its partial work is kept on that machine; free disk space on the machine or choose another")


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


def cache_epoch(enrollment_uuid: str) -> str:
    """The 128-bit-derived epoch of one enrollment: the first 32 hex digits of sha256 of ``fc-px11-epoch|`` and the enrollment uuid.  A new enrollment has a new uuid, so an older cache never matches."""
    return hashlib.sha256(b"fc-px11-epoch|" + enrollment_uuid.encode("ascii")).hexdigest()[:32]


def cache_key(authority_fingerprint: str, machine_id: str, epoch: str, repository_id: str, object_format: str) -> str:
    """The key of one machine's cache of one repository: the first 32 hex digits of sha256 of the fields joined with a NUL byte, led by ``fc-px11-key`` (the worker computes the same)."""
    joined = "\x00".join(("fc-px11-key", authority_fingerprint, machine_id, epoch, repository_id, object_format))
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:32]


def accept_seconds(bundle_bytes: int) -> int:
    """The pre-accept allowance stated in a cache grant: 600 seconds and one second for each MiB of the bundle (rounded up)."""
    return ACCEPT_SECONDS_BASE + -(-int(bundle_bytes) // (1 << 20))


def bundle_prerequisites(path: Path) -> list[str]:
    """The prerequisite commits listed in a bundle's header (the lines that begin with ``-``), in file order; the header ends at the first empty line."""
    found: list[str] = []
    with open(path, "rb") as handle:
        first = handle.readline()
        if first not in (b"# v2 git bundle\n", b"# v3 git bundle\n"):
            raise ConductorError("the bundle's header is not one this controller reads")
        for _ in range(4096):
            line = handle.readline()
            if line in (b"\n", b""):
                break
            if line.startswith(b"-"):
                found.append(line[1:].split(b" ", 1)[0].strip().decode("ascii"))
    return found


def object_format_of(sha: str) -> str:
    return "sha256" if len(sha) == 64 else "sha1"


class Refusal(ConductorError):
    """A refusal the service turns into a plain answer: ``status`` and a short stable ``code``."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code = status, code


class ProjectCache:
    """One per controller.  ``adapter`` (the pull adapter) builds bundles; ``authority_fingerprint`` is a callable returning the machine authority's fingerprint (or None before one exists)."""

    def __init__(self, database: Database, runtime_dir: str | Path, *, authority_fingerprint: Callable[[], str | None] | None = None,
                 clock: Callable[[], datetime] | None = None, cap_bytes: int | None = None,
                 cap_source: Callable[[], int] | None = None) -> None:
        self.db = database
        self.runtime_dir = Path(runtime_dir)
        self._authority_fingerprint = authority_fingerprint
        self._clock = clock or (lambda: datetime.now(UTC))
        self._cap_fixed = cap_bytes           # a fixed value (tests, embedding); None: read the Admin setting at each use (PX-11 W3, D5 r1)
        self._cap_source = cap_source
        self.adapter: Any = None
        self._inventories: dict[str, tuple[str, dict[str, Any]]] = {}
        self._space_reports: dict[str, tuple[str, dict[str, Any]]] = {}      # (P3, ECO-D-138: the latest space_guard field of each machine's report; evidence, in memory)
        self._guard = threading.Lock()
        self._job_locks: dict[str, threading.Lock] = {}
        self._guard_order: dict[str, threading.Lock] = {}      # (P12-S4-R5: per machine; orders a space guard report against an opt-in grant's check and commit)

    @property
    def cap_bytes(self) -> int:
        """The cap now: a fixed value when one was given, else the ``workers.project_cache_cap_bytes`` setting read at this use (never frozen at startup)."""
        if self._cap_fixed is not None:
            return self._cap_fixed
        if self._cap_source is not None:
            try:
                return int(self._cap_source())
            except (TypeError, ValueError, ConductorError, sqlite3.Error):
                LOG.exception("project cache: the cap setting could not be read; the default applies")
        return DEFAULT_CAP_BYTES

    @cap_bytes.setter
    def cap_bytes(self, value: int) -> None:
        self._cap_fixed = value

    # ---- time
    def now(self) -> datetime:
        return self._clock().astimezone(UTC)

    def stamp(self, offset: float = 0.0) -> str:
        return _iso(self.now() + timedelta(seconds=offset))

    # ---- H1: the transport rule
    @staticmethod
    def offers(machine: Mapping[str, Any]) -> bool:
        """True only for an approved machine whose authenticated session is mutual TLS (the controller's own judgement: ``machine["transport"]`` is set by the authentication, never by a request).
        Every other session (SSH or stdio, a pod's job credential, a session that names no transport) is never offered the cache, whatever the worker advertises."""
        return (machine.get("transport") == "tls" and machine.get("kind") == "WORKER" and machine.get("job_id") is None and machine.get("state") == "APPROVED")

    def epoch_of(self, machine_id: str) -> str | None:
        rows = self.db.query("SELECT enrollment_uuid FROM machine_identities WHERE machine_id=?", (machine_id,))
        return None if not rows or not rows[0]["enrollment_uuid"] else cache_epoch(str(rows[0]["enrollment_uuid"]))

    def capability(self, machine: Mapping[str, Any]) -> dict[str, Any] | None:
        """What the report answer offers: controller first, versioned.  None (the key is then absent) on any session that is not offered the cache.  A cap of 0 (the cache is off) IS offered, in every report answer: the worker's
        eviction runs on it and reclaims what it kept (contract, Eviction and cap).  Offering it hands out no cache bytes: ``grant_ready`` and ``stageable`` stay false at 0."""
        if not self.offers(machine) or self.cap_bytes < 0:
            return None
        epoch = self.epoch_of(str(machine["machine_id"]))
        if epoch is None:
            return None
        return {"versions": list(VERSIONS), "cache_epoch": epoch, "cap_bytes": int(self.cap_bytes)}

    # ---- the latest inventory a machine reported (evidence, in memory)
    def remember_inventory(self, machine: Mapping[str, Any], raw: Any) -> bool:
        """Keep the inventory of a report from an offered session; anything else (another transport, no field, a malformed inventory, an unknown version) clears what was kept.  A malformed
        inventory refuses only this field, never the report."""
        machine_id = str(machine["machine_id"])
        if not self.offers(machine) or raw is None:
            self.forget_inventory(machine_id)
            return False
        try:
            validate("projectCacheInventory", raw)
        except ProtocolError:
            self.forget_inventory(machine_id)
            return False
        with self._guard:
            self._inventories[machine_id] = (self.stamp(), dict(raw))
        return True

    def remember_space_report(self, machine_id: str, raw: Any) -> bool:
        """P3 (ECO-D-138): keep the ``space_guard`` field of a machine's report (pressure, DEGRADED, kept folders the worker released), from any session: it is shown to the person, never
        trusted for a decision.  No field, or a malformed one, clears what was kept; a malformed field refuses only itself, never the report."""
        machine_id = str(machine_id)
        try:
            if raw is None:
                raise ProtocolError("no space guard field")
            validate("spaceGuardReport", raw)
        except ProtocolError:
            self._keep_space_report(machine_id, None)
            return False
        self._keep_space_report(machine_id, dict(raw))
        return True

    def guard_order(self, machine_id: str) -> threading.Lock:
        """P12-S4-R5 (ECO-D-167): the machine's guard order lock.  ``remember_space_report`` holds it while it replaces the machine's report; the opt-in grant
        (``AdminMachineSections._x_optin``) holds it across [read the latest report -> refuse if guard-off -> write and commit the grant].  So a guard-off report lands either
        before the grant's check (refused, nothing written) or after its commit (``ProcessGroupOptIns.wire`` then withholds the grant while guard-off).  A revoke never takes it.

        Lock order: guard order -> database transaction, and guard order -> ``_guard`` (a leaf).  Nothing takes them the other way round: a report holds no database transaction
        when it remembers the space guard, and nothing touches the database or the network under this lock in this class.  A report waits at most one grant transaction of its
        machine (bounded by the sqlite busy timeout)."""
        machine_id = str(machine_id)
        with self._guard:
            return self._guard_order.setdefault(machine_id, threading.Lock())

    def _keep_space_report(self, machine_id: str, value: dict[str, Any] | None) -> None:
        """Replace (or, with None, clear) the machine's kept report, under its guard order lock; no database, no network."""
        with self.guard_order(machine_id), self._guard:
            if value is None:
                self._space_reports.pop(machine_id, None)
            else:
                self._space_reports[machine_id] = (self.stamp(), value)

    def space_report(self, machine_id: str) -> dict[str, Any] | None:
        """The machine's latest space guard report while fresh (within two report intervals), with ``reported_at``; None otherwise."""
        with self._guard:
            kept = self._space_reports.get(str(machine_id))
        if kept is None or kept[0] < self.stamp(-INVENTORY_FRESH_SECONDS):
            return None
        return {**kept[1], "reported_at": kept[0]}

    def forget_inventory(self, machine_id: str) -> None:
        with self._guard:
            self._inventories.pop(machine_id, None)

    def has_inventory(self, machine_id: str) -> bool:
        with self._guard:
            return machine_id in self._inventories

    def fresh_inventory(self, machine_id: str) -> dict[str, Any] | None:
        """The machine's latest inventory when it is fresh (within two report intervals and not older than the machine's last change of state); None otherwise (treated as empty)."""
        with self._guard:
            kept = self._inventories.get(machine_id)
        if kept is None:
            return None
        reported, inventory = kept
        if reported < self.stamp(-INVENTORY_FRESH_SECONDS):
            return None
        rows = self.db.query("SELECT state,state_changed_at FROM machine_identities WHERE machine_id=?", (machine_id,))
        if not rows or rows[0]["state"] != "APPROVED" or str(rows[0]["state_changed_at"]) > reported:
            return None
        return inventory

    def grant_ready(self, machine: Mapping[str, Any]) -> bool:
        """Whether a grant to this session carries the cache fields: an offered (TLS) session whose machine has a fresh inventory of version 1."""
        return self.offers(machine) and self.cap_bytes > 0 and self.fresh_inventory(str(machine["machine_id"])) is not None

    def speaks_w3(self, machine_id: str) -> bool:
        """C9 (S5): the machine advertised W3, explicitly: its fresh inventory (kept only from an offered TLS session) is version 2.  A pre-W3 worker reports version 1, a worker with no cache (or
        a cap of 0) reports none; neither is sent ``forget_projects``."""
        inventory = self.fresh_inventory(str(machine_id))
        return inventory is not None and inventory.get("version") == W3_VERSION

    def stageable(self, machine_id: str) -> bool:
        """At staging there is no session; the machine's own record decides: a worker (never SSH or a cluster) with a fresh inventory, which only an offered TLS session ever leaves."""
        rows = self.db.query("SELECT kind FROM machine_identities WHERE machine_id=?", (machine_id,))
        return bool(rows) and rows[0]["kind"] == "WORKER" and self.cap_bytes > 0 and self.fresh_inventory(machine_id) is not None

    # ---- selection
    def select_prerequisites(self, machine_id: str, repository_id: str, base_sha: str, is_ancestor: Callable[[str], bool]) -> list[str]:
        """The set P: shipped (a row for this machine, repository and object format) AND reported (the fresh inventory lists it under the same cache key) AND an ancestor of the new base in
        the controller's checkout; at most 4, newest shipped first.  Empty means a full bundle."""
        inventory = self.fresh_inventory(machine_id)
        fingerprint = self._authority_fingerprint() if self._authority_fingerprint else None
        epoch = self.epoch_of(machine_id)
        if inventory is None or not fingerprint or epoch is None:
            return []
        object_format = object_format_of(base_sha)
        key = cache_key(fingerprint, machine_id, epoch, repository_id, object_format)
        listed: set[str] = set()
        for project in inventory.get("projects", []):
            if (project["cache_key"] == key and project["repository_id"] == repository_id and project["object_format"] == object_format and project["cache_epoch"] == epoch):
                listed.update(project["bases"])
        if not listed:
            return []
        rows = self.db.query("SELECT base_sha FROM machine_project_bases WHERE machine_id=? AND repository_id=? AND object_format=? ORDER BY shipped_at DESC, rowid DESC",
                             (machine_id, repository_id, object_format))
        chosen: list[str] = []
        for row in rows:
            sha = str(row["base_sha"])
            if sha in listed and sha != base_sha and is_ancestor(sha):
                chosen.append(sha)
            if len(chosen) == MAX_PREREQUISITES:
                break
        return chosen

    # ---- the record of what a machine accepted
    def record_shipped(self, connection: sqlite3.Connection, machine_id: str, repository_id: str, base_sha: str, job_id: str, stamp: str) -> None:
        """Written in the accept transaction of a job whose bundle the machine verified.  At most 16 rows for each (machine, repository): the oldest are dropped."""
        object_format = object_format_of(base_sha)
        connection.execute("INSERT OR REPLACE INTO machine_project_bases(machine_id,repository_id,object_format,base_sha,job_id,shipped_at) VALUES(?,?,?,?,?,?)",
                           (machine_id, repository_id, object_format, base_sha, job_id, stamp))
        connection.execute("DELETE FROM machine_project_bases WHERE machine_id=? AND repository_id=? AND base_sha NOT IN "
                           "(SELECT base_sha FROM machine_project_bases WHERE machine_id=? AND repository_id=? ORDER BY shipped_at DESC, rowid DESC LIMIT ?)",
                           (machine_id, repository_id, machine_id, repository_id, MAX_ROWS))

    @staticmethod
    def drop_rows(connection: sqlite3.Connection, machine_id: str, repository_ids: Sequence[str] | None = None) -> int:
        """Drop the machine's rows (all of them, or those of the listed repositories).  Hygiene, not security: a dropped record only means the next job ships full.  The fenced removal path
        (a later slice) calls this inside its own transaction."""
        if repository_ids is None:
            return connection.execute("DELETE FROM machine_project_bases WHERE machine_id=?", (machine_id,)).rowcount
        count = 0
        for repository_id in repository_ids:
            count += connection.execute("DELETE FROM machine_project_bases WHERE machine_id=? AND repository_id=?", (machine_id, repository_id)).rowcount
        return count

    # ---- a job's input: the grant fields and the files
    def bundle_row(self, job_id: str) -> sqlite3.Row | None:
        rows = self.db.query("SELECT sha256,bytes,prerequisites_json,input_generation FROM worker_job_inputs WHERE job_id=? AND name='bundle'", (job_id,))
        return rows[0] if rows else None

    def grant_fields(self, job_id: str) -> dict[str, Any]:
        """The cache fields of a grant (``bundle_prerequisites``, ``input_generation``, ``accept_seconds``), for a session that has been judged ready; empty when the job has no bundle."""
        row = self.bundle_row(job_id)
        if row is None:
            return {}
        return {"bundle_prerequisites": json.loads(row["prerequisites_json"]), "input_generation": int(row["input_generation"]), "accept_seconds": accept_seconds(int(row["bytes"]))}

    def bundle_path(self, job_id: str, generation: int) -> Path:
        from .pull_adapter import job_directory
        return job_directory(self.runtime_dir, job_id) / "inputs" / BUNDLE_FILES[generation]

    def repository_of(self, job_id: str) -> str | None:
        """The repository a job's packet names (the packet is the controller's own staged file)."""
        from .pull_adapter import job_directory
        try:
            return str(json.loads((job_directory(self.runtime_dir, job_id) / "inputs" / "packet").read_text(encoding="utf-8"))["repository_id"])
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def _job_lock(self, job_id: str) -> threading.Lock:
        with self._guard:
            return self._job_locks.setdefault(job_id, threading.Lock())

    # ---- the one replacement of a job's bundle (D4, S4)
    def rebase_full(self, job_id: str, *, generation: int, request_id: str | None) -> None:
        """Replace a GRANTED (or, for the controller's own conversion, OFFERED) job's incremental bundle with the full one.  One transaction decides it:

        * current generation 1, request names 1: build the full bundle, replace the input, set generation 2, write the event, restart the accept window;
        * current 2, request names 1 with the id that made generation 2: a replay, nothing is built;
        * current 2, request names 2 (a second miss): the job is released without charge and the request is refused;
        * anything else is refused.
        Serialised for each job, so duplicate and concurrent requests see one outcome."""
        with self._job_lock(job_id):
            row = self.bundle_row(job_id)
            jobs = self.db.query("SELECT machine_id,state,base_sha FROM worker_jobs WHERE job_id=?", (job_id,))
            if row is None or not jobs:
                raise Refusal(404, "unknown_input", "This job has no such input.")
            current, state = int(row["input_generation"]), str(jobs[0]["state"])
            if state not in ("OFFERED", "GRANTED") or (request_id is not None and state != "GRANTED"):
                raise Refusal(409, "lease_gone", "This job is not waiting to be accepted by this machine any more.")
            if current == 2 and generation == 1:
                done = self.db.query("SELECT rebase_request_id FROM worker_job_input_events WHERE job_id=? AND from_generation=1", (job_id,))
                if request_id is not None and done and done[0]["rebase_request_id"] == request_id:
                    return      # a replay: the same grant 2 is answered and nothing is built
                raise Refusal(409, "rebase_refused", "This job's bundle was already replaced by another request.")
            if current == 2 and generation == 2:
                self.release(job_id, CACHE_RELEASE_PREFIX + "the machine's project copy did not hold what it reported, twice; the step was released before it was accepted and is not charged")
                raise Refusal(409, "released", "The full bundle did not work out either, so this step was released without being charged.")
            if current != 1 or generation != 1:
                raise Refusal(409, "rebase_refused", "That request does not name this job's current input.")
            old_prerequisites = json.loads(row["prerequisites_json"])
            if not old_prerequisites:
                raise Refusal(409, "already_full", "This job's bundle is already a full one.")
            if self.adapter is None:
                raise Refusal(503, "no_bundle_builder", "This controller cannot build a full bundle here.")
            repository_id = self.repository_of(job_id)
            if repository_id is None:
                raise Refusal(503, "input_missing", "The controller no longer has this job's packet on disk.")
            temporary = self.bundle_path(job_id, 2).with_name(f".bundle.2.{secrets.token_hex(6)}.partial")
            committed = False
            target_path = self.bundle_path(job_id, 2)
            try:
                try:
                    digest, size = self.adapter.build_bundle(repository_id, str(jobs[0]["base_sha"]), job_id, temporary, ())
                except ConductorError as exc:
                    raise Refusal(409, "full_bundle_failed", str(exc)[:300]) from exc
                target = self.bundle_path(job_id, 2)
                temporary.replace(target)      # (the file comes first: a crash before the commit leaves a stray file the next try overwrites)
                with self.db.transaction() as connection:
                    again = connection.execute("SELECT input_generation FROM worker_job_inputs WHERE job_id=? AND name='bundle'", (job_id,)).fetchone()
                    held = connection.execute("SELECT state FROM worker_jobs WHERE job_id=?", (job_id,)).fetchone()
                    if again is None or int(again["input_generation"]) != 1 or held is None or held["state"] not in ("OFFERED", "GRANTED"):
                        raise Refusal(409, "lease_gone", "This job is not waiting to be accepted by this machine any more.")
                    connection.execute("UPDATE worker_job_inputs SET sha256=?,bytes=?,prerequisites_json='[]',input_generation=2 WHERE job_id=? AND name='bundle' AND input_generation=1",
                                       (digest, size, job_id))
                    connection.execute(
                        "INSERT INTO worker_job_input_events(job_id,from_generation,to_generation,old_sha256,old_bytes,new_sha256,new_bytes,prerequisites_json,rebase_request_id,at) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (job_id, 1, 2, row["sha256"], int(row["bytes"]), digest, size, json.dumps(old_prerequisites), request_id, self.stamp()))
                    if held["state"] == "GRANTED":
                        from .worker_protocol import ACCEPT_WINDOW_SECONDS
                        window = accept_seconds(size) if request_id is not None else ACCEPT_WINDOW_SECONDS
                        connection.execute("UPDATE worker_jobs SET lease_expires_at=? WHERE job_id=? AND state='GRANTED'", (self.stamp(window), job_id))
                committed = True
            finally:
                with_suppress_unlink(temporary)
                if not committed:
                    with_suppress_unlink(target_path)      # R-S7: the refused race (or any failure after the file was put in place) leaves no stray bundle.2

    def convert_unsafe(self, machine: Mapping[str, Any]) -> list[str]:
        """The controller's own conversion (never a request): a session that is not offered the cache (SSH, or a TLS machine whose inventory is stale or gone) never gets a job whose bundle is
        incremental.  Each such OFFERED or GRANTED job of the machine is given its full bundle first, with no charge, so the machine falls back to full transfer.  Returns the job ids."""
        if self.grant_ready(machine) or self.adapter is None:
            return []
        rows = self.db.query("SELECT j.job_id FROM worker_jobs j JOIN worker_job_inputs i ON i.job_id=j.job_id AND i.name='bundle' "
                             "WHERE j.machine_id=? AND j.state IN ('OFFERED','GRANTED') AND i.input_generation=1 AND i.prerequisites_json<>'[]'", (str(machine["machine_id"]),))
        converted: list[str] = []
        for row in rows:
            try:
                self.rebase_full(str(row["job_id"]), generation=1, request_id=None)
                converted.append(str(row["job_id"]))
            except Refusal as exc:
                LOG.warning("A job's incremental bundle could not be replaced by its full one (%s); it is not handed to a session that cannot take it.", exc.code)
        return converted

    def release(self, job_id: str, reason: str) -> None:
        """Release a job that was handed out and not accepted: it provably never ran, and the reason is recorded.  Not charged (it is the controller's stop record for a job that never ran)."""
        stamp = self.stamp()
        with self.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='STOPPED',stopped_at=?,stop_proof=?,stop_kind='never-accepted' WHERE job_id=? AND state='GRANTED'", (stamp, reason, job_id))
            connection.execute("UPDATE worker_jobs SET state='WITHDRAWN',stopped_at=?,stop_proof=?,stop_kind='never-accepted' WHERE job_id=? AND state='OFFERED'", (stamp, reason, job_id))


def with_suppress_unlink(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass
