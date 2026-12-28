"""PX-R9 S1 (ECO-D-148): the Admin's per-worker process-group opt-in, as the worker keeps and judges it (contract: results/px11-r9-contract.md, S1).

A worker WITHOUT per-job cgroup identity (signal bound reason ``no_job_cgroup`` / ``no_cgroup_namespace``) refuses an agent step before the agent starts, unless a CURRENT opt-in
names this exact worker.  The controller sends ``process_group_optin`` in every answer to ``/worker/next`` and ``/worker/report``; this module reads it, fail closed:

* used only when ``version == 1``, the machine id is this worker's, the key fingerprint is this worker's own key's (``own_key_fingerprint``, computed here, never read from
  config), ``state == "granted"``, the revision is the highest seen and ``issued_at`` is not more than ``ISSUED_AHEAD_SECONDS`` ahead of this machine's clock;
* a lower revision is stale and ignored; the same revision with other content is AMBIGUOUS (not opted in, audited, until a higher revision); a record for another machine or
  key is refused, audited and not stored;
* a granted revision is honoured for ``OPTIN_VALID_SECONDS`` on the monotonic clock from the last answer that carried it (or a higher granted one).  Only an explicit
  ``revoked`` revision ends it at once; a null, missing or malformed member never ends and never refreshes it, so the window runs out (fail closed).

The durable record ``<worker root>/process-group-optin.json`` holds the highest accepted revision (written to a temporary file, synced, renamed, the folder synced; never
lowered).  An opt-in never qualifies the worker: its report says ``"qualified": false``, literally.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable

LOG = logging.getLogger("forgecommand.worker")
OPTIN_NAME = "process-group-optin.json"
OPTIN_AUDIT_NAME = "process-group-optin.log"
OPTIN_VALID_SECONDS = 900.0
ISSUED_AHEAD_SECONDS = 300
OPTIN_STATES = ("none", "active", "expired", "ambiguous", "mismatch")
WIRE_MEMBER = "process_group_optin"
_CONTENT = ("version", "machine_id", "key_fingerprint", "revision", "state", "issued_at", "by")


def own_key_fingerprint(key_path: Path) -> str | None:
    """The ONE place the worker's own key fingerprint is made: ``sha256:<64 hex>`` of the SPKI DER of the public key of ``key_path`` (the machine key).  None when the key cannot be
    read (an opt-in then never matches: fail closed).  Lane D may change the source (a certificate fingerprint instead); only this function changes then."""
    from ..machine_ca import MachineAuthorityError, run_openssl
    try:
        done = run_openssl(["pkey", "-in", str(key_path), "-pubout", "-outform", "DER"])
    except (MachineAuthorityError, OSError):
        return None
    if done.returncode != 0 or not done.stdout:
        return None
    return "sha256:" + hashlib.sha256(done.stdout).hexdigest()


def _boot_id() -> str | None:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip() or None
    except OSError:
        return None


def _integer(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def well_formed(value: Any) -> bool:
    """The wire shape of S1.1 (types only; what it means is judged by ``ProcessGroupOptIn.observe``)."""
    return (isinstance(value, dict) and _integer(value.get("version")) and isinstance(value.get("machine_id"), str) and isinstance(value.get("key_fingerprint"), str)
            and _integer(value.get("revision")) and value["revision"] >= 1 and value.get("state") in ("granted", "revoked") and _integer(value.get("issued_at"))
            and isinstance(value.get("by"), str) and len(value["by"]) <= 120)


class ProcessGroupOptIn:
    """The worker's view of its opt-in.  ``observe`` takes every controller answer; ``decide`` is asked once per job before its agent starts; ``report`` is the health-report object."""

    def __init__(self, root: Path, *, machine_id: Callable[[], str | None], fingerprint: Callable[[], str | None], monotonic: Callable[[], float] = time.monotonic,
                 wall: Callable[[], float] = time.time) -> None:
        self.root = Path(root)
        self.path = self.root / OPTIN_NAME
        self._machine_id = machine_id
        self._fingerprint = fingerprint
        self._monotonic = monotonic
        self._wall = wall
        self._lock = threading.Lock()
        self._refreshed_at: float | None = None      # (monotonic: the last answer that carried the stored granted revision; never persisted, so a restart starts closed)
        self._mismatch: int | None = None      # (the revision of the last answer that named another machine or key: not opted in while it is the latest word)
        self._audited: set[tuple[str, int]] = set()
        self.seen_member = False      # (an answer carried the member at all: the controller knows this contract, so it takes ``cause`` on the refusal's stop notice)
        self._unreadable: str | None = None      # (B1-c: why the stored record could not be read; set until a fresh answer is stored again)
        self._record: dict[str, Any] | None = None
        try:
            self._record = self._load()
        except (OSError, ValueError) as exc:
            self._unreadable = f"the opt-in record cannot be read ({type(exc).__name__})"
            self._move_aside()

    # ---- the durable record
    def _load(self) -> dict[str, Any] | None:
        try:
            raw = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        body = json.loads(raw)
        if not isinstance(body, dict) or not _integer(body.get("revision")) or body["revision"] < 1 or body.get("state") not in ("granted", "revoked") or not _integer(body.get("issued_at")):
            raise ValueError("malformed opt-in record")
        return body

    def _move_aside(self) -> None:
        """B1-c: an unreadable record is kept as evidence under another name (nobody has to remove it); the worker is not opted in, and takes only a freshly issued answer until a record is written again."""
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(self._wall()))
        target = self.root / f"{OPTIN_NAME}.unreadable-{stamp}"
        try:
            os.replace(self.path, target)
            detail = f"{self._unreadable}; kept as {target.name}"
        except OSError as exc:
            detail = f"{self._unreadable}; it could not be moved aside ({type(exc).__name__})"
        self._audit("optin-unreadable", 0, detail[:300])

    def unreadable_words(self) -> str | None:
        """The words for the person while the record is unreadable and no fresh answer has replaced it (None otherwise)."""
        if self._unreadable is None:
            return None
        return "The process-group opt-in record was unreadable and is kept aside; grant the opt-in again on the Admin page."

    def _store(self, record: dict[str, Any]) -> bool:
        """Write the record durably; False (nothing changed in memory) when it cannot be written or the file on disk already holds a higher revision."""
        try:
            on_disk = None if self._unreadable is not None else self._load()
            if on_disk is not None and on_disk["revision"] > record["revision"]:
                return False
            temporary = self.root / f".{OPTIN_NAME}.{os.getpid()}.tmp"
            with open(temporary, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(record, sort_keys=True))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.path)
            folder = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(folder)
            finally:
                os.close(folder)
        except (OSError, ValueError) as exc:
            LOG.error("the process-group opt-in record could not be written (%s); this worker stays not opted in", type(exc).__name__)
            return False
        self._record = record
        self._unreadable = None
        return True

    def _audit(self, action: str, revision: int, detail: str, by: str = "") -> None:
        if (action, revision) in self._audited:
            return
        self._audited.add((action, revision))
        line = {"at": int(self._wall()), "uid": os.geteuid(), "boot_id": _boot_id(), "action": action, "revision": revision, "by": by[:120], "detail": detail[:300]}
        LOG.warning("process-group opt-in: %s (revision %s): %s", action, revision, detail)
        try:
            self.root.mkdir(parents=True, exist_ok=True)
            with open(self.root / OPTIN_AUDIT_NAME, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(line, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        except OSError:
            LOG.error("process-group opt-in: the audit line could not be written: %s", line)

    # ---- the controller's answers
    def observe(self, body: Any) -> None:
        """One controller answer (``/worker/next`` or ``/worker/report``).  A missing, null or malformed member changes nothing (it neither ends nor refreshes an opt-in)."""
        if not isinstance(body, dict) or WIRE_MEMBER not in body:
            return
        self.seen_member = True
        value = body[WIRE_MEMBER]
        if value is None or not well_formed(value) or value["version"] != 1:
            return
        with self._lock:
            self._observe(value)

    def _observe(self, value: dict[str, Any]) -> None:
        revision, by = int(value["revision"]), str(value["by"])
        own_machine, own_key = self._machine_id(), self._fingerprint()
        if not own_machine or value["machine_id"] != own_machine or own_key is None or value["key_fingerprint"] != own_key:
            what = "machine id" if not own_machine or value["machine_id"] != own_machine else "key fingerprint"
            self._mismatch = revision
            self._audit("optin-mismatch", revision, f"the opt-in names another {what}; it is refused and not stored", by)
            return
        if value["issued_at"] > self._wall() + ISSUED_AHEAD_SECONDS:
            self._audit("optin-refused", revision, f"the opt-in was issued more than {ISSUED_AHEAD_SECONDS} s ahead of this machine's clock; it is not used", by)
            return
        if self._unreadable is not None and abs(value["issued_at"] - self._wall()) > ISSUED_AHEAD_SECONDS:
            self._audit("optin-refused", revision, f"the opt-in record was unreadable, so only an answer issued within {ISSUED_AHEAD_SECONDS} s of this machine's clock is taken; grant again on the Admin page", by)
            return
        self._mismatch = None
        stored = None if self._unreadable is not None else self._record      # (freshness replaces the stored-revision comparison until a record is written again)
        content = {key: value[key] for key in ("revision", "state", "issued_at", "by")}
        if stored is not None and revision < stored["revision"]:
            return      # (stale: the stored one stays)
        if stored is not None and revision == stored["revision"]:
            if stored.get("ambiguous"):
                return
            if any(stored.get(key) != content[key] for key in content):
                if self._store(dict(stored, ambiguous=True)):
                    self._refreshed_at = None
                else:
                    self._record = dict(stored, ambiguous=True)      # (in memory at least: not opted in)
                    self._refreshed_at = None
                self._audit("optin-ambiguous", revision, "the same revision came with different content; this worker is not opted in until a higher revision", by)
                return
            if stored["state"] == "granted":
                self._refreshed_at = self._monotonic()
            return
        if not self._store({**content, "accepted_boot_id": _boot_id()}):
            self._refreshed_at = None      # (fail closed: an opt-in that is not durable is not used, and an earlier grant is not honoured past a newer revision)
            return
        self._refreshed_at = self._monotonic() if value["state"] == "granted" else None
        self._audit("optin-" + str(value["state"]), revision, "accepted", by)

    # ---- the decision and the report
    def decide(self) -> int | None:
        """The revision this job runs under, or None (not opted in).  Asked once per job, before its agent starts."""
        with self._lock:
            return self._active()

    def _active(self) -> int | None:
        record = self._record
        if self._unreadable is not None or record is None or record.get("ambiguous") or record["state"] != "granted" or self._mismatch is not None or self._refreshed_at is None:
            return None
        if self._monotonic() - self._refreshed_at >= OPTIN_VALID_SECONDS:
            return None
        return int(record["revision"])

    def report(self) -> dict[str, Any]:
        """``space_guard.process_group_optin``: ``{"state", "revision", "qualified": false}`` (``qualified`` is the literal false: an opt-in never qualifies a worker)."""
        with self._lock:
            record = self._record
            revision = int(record["revision"]) if record is not None else None
            if self._unreadable is not None or (record is not None and record.get("ambiguous")):
                state = "ambiguous"
            elif self._mismatch is not None:
                state, revision = "mismatch", self._mismatch
            elif self._active() is not None:
                state = "active"
            elif record is not None and record["state"] == "granted":
                state = "expired"
            else:
                state = "none"
        return {"state": state, "revision": revision, "qualified": False}


def read_state(root: Path) -> dict[str, Any] | None:
    """The stored record as the CLI shows it (None when there is none or it cannot be read)."""
    try:
        body = json.loads((Path(root) / OPTIN_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return body if isinstance(body, dict) else None
