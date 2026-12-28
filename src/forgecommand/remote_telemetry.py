"""FC-46d: the controller's reader of a remote machine's telemetry (read-only on the controller database).

A machine that holds a telemetry grant for one endpoint reports, every minute, the unit state of the model services it lists (``services_json``) and a few operating-system counters
(``facts_json`` -> ``telemetry``), and echoes the newest controller challenge.  This module turns what the newest report shows into the same shape the controller reads from its own machine
(``qualification_run.telemetry_snapshot``), so ``telemetry_violations`` applies unchanged.  Everything read is untrusted evidence: a snapshot is valid only when every piece of it is present
and consistent, and anything missing or unclear is a refusal (``RESTART_TELEMETRY_UNKNOWN``) in plain words, never a healthy zero.

A snapshot of machine M, service S, for endpoint E serving model identity I is valid only if: M is known and QUARANTINED or APPROVED; M holds an open, unexpired grant for E; its newest report
is readable and not from the future; the report lists S with a number of restarts; the endpoint S names is, in the same report, an endpoint serving I; and the report carries a boot id and
the three counters.  ``before_snapshot`` and ``after_snapshot`` wait (poll, clock and sleep are seams) for a report that is recent enough; ``after_snapshot`` accepts only a report that echoes a
challenge the controller issued after the last case ended, so a report that merely arrived later is not enough.
"""
from __future__ import annotations

import json
import re
import sqlite3
from contextlib import AbstractContextManager
from datetime import UTC, datetime, timedelta
from typing import Any, Callable

from .remote_identity import _SKEW, _parse

CODE = "RESTART_TELEMETRY_UNKNOWN"
POLL_SECONDS = 5
BEFORE_MAX_AGE_SECONDS = 90         # a report received this long before the run started still describes the start of the window
WAIT_SECONDS = 150                  # how long to wait for a report that is new enough (two and a half report intervals)
_STATES = ("QUARANTINED", "APPROVED")


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


def _int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _counter(value: Any) -> bool:
    return _int(value) and 0 <= value <= 2**63 - 1


# FC-49r4c R3/R6: what a worker reports about the model server's OWN memory, in one coherent shape or not at all.
WORKER_TOO_OLD = "worker too old: upgrade the worker on that machine"
_NEW_MEMORY_FIELDS = ("memory_source", "memory_generation", "unit_swap_out_bytes", "memory_problem", "memory_full_stall_us")
_MEMORY_NUMBERS = ("unit_swap_out_bytes", "unit_oom_kills", "unit_swap_bytes", "memory_full_stall_us")      # none of these may travel with a memory_problem
_GENERATION = re.compile(r"[0-9a-f]{16}")
MEMORY_PROBLEMS = {         # the fixed code list (R6): what is wrong, in words (D7); MEMORY_FIXES holds the one thing to do for each
    "cgroup_v1": "this machine uses the older cgroup v1 layout, which the worker cannot read per service",
    "cgroup_unreadable": "its memory group could not be read",
    "container_not_found": "its container was not found",
    "container_not_running": "its container is not running",
    "container_changed": "its container changed while it was being read",
    "docker_refused": "the container engine refused the worker's request",
    "docker_missing": "the container engine program is not available to the worker",
    "cgroup_not_bound": "the worker could not tie the container to its memory group",
    "engine_not_local": "the container engine is on another machine, so this worker can't read the container's memory",
    "no_swap_counter": "this machine's kernel does not report swap-out per memory group",
}
MEMORY_FIXES = {
    "cgroup_v1": "run the model server on a machine that uses cgroup v2",
    "cgroup_unreadable": "restart the worker on that machine with permission to read the service's memory group",
    "container_not_found": "check that the container the service is recorded with exists on that machine",
    "container_not_running": "start the container on that machine",
    "container_changed": "wait until the container stops being replaced",
    "docker_refused": "allow the worker's user to use the container engine on that machine",
    "docker_missing": "install the container engine program where the worker runs",
    "cgroup_not_bound": "run the worker as a user that can see the container's processes",
    "engine_not_local": "run the worker on the engine's machine",
    "no_swap_counter": "use a machine whose kernel reports swap-out per memory group",
}


def parse_memory(entry: dict[str, Any], names_container: bool, service: str, *, no_fields: str = WORKER_TOO_OLD) -> dict[str, Any]:
    """R3: one reading's memory state, ``{"state": "numbers" | "problem" | "unknown", ...}``.  ``no_fields`` is the words for a reading with none of the memory fields (a remote worker too old by
    default; the local path passes its own, since no worker is involved).  A value of the wrong kind is refused (``_Unknown``, as for every other wire value); a reading that is
    readable but not coherent is ``unknown`` with its own words, so no judgment is made from it.  ``numbers``: source, generation, ``unit_swap_out_bytes`` and ``unit_oom_kills`` and no problem;
    ``problem``: source and exactly one known code and no number.  ``unit_swap_bytes`` (a gauge) and ``memory_full_stall_us`` are context only."""
    for wire in ("unit_swap_bytes", "unit_oom_kills", "unit_swap_out_bytes", "memory_full_stall_us"):
        if wire in entry and not _counter(entry[wire]):
            raise _Unknown(f"the machine's last report shows an unreadable {wire} for {service!r}, so the reading is not used")
    for wire in ("memory_source", "memory_problem"):
        if wire in entry and not isinstance(entry[wire], str):
            raise _Unknown(f"the machine's last report shows an unreadable {wire} for {service!r}, so the reading is not used")
    if "memory_generation" in entry and not (isinstance(entry["memory_generation"], str) and _GENERATION.fullmatch(entry["memory_generation"])):
        raise _Unknown(f"the machine's last report shows an unreadable memory_generation for {service!r}, so the reading is not used")

    def unknown(words: str) -> dict[str, Any]:
        return {"state": "unknown", "words": words}

    if not any(name in entry for name in _NEW_MEMORY_FIELDS):
        return unknown(no_fields)
    source = entry.get("memory_source")
    if source is None:
        return unknown("the report does not say where the model server's memory numbers come from (no memory_source)")
    if source not in ("unit", "container"):
        return unknown("the report names a source of memory numbers this controller does not know")
    if (source == "container") != names_container:
        return unknown(f"the report says the memory numbers come from a {source}, which does not match the service's entry ({'it names a container' if names_container else 'it names no container'})")
    if "memory_problem" in entry:
        if entry["memory_problem"] not in MEMORY_PROBLEMS:
            return unknown("the report gives a reason for not reading the memory that this controller does not know")
        if any(name in entry for name in _MEMORY_NUMBERS):
            return unknown("the report gives a reason for not reading the memory and also memory numbers, which cannot both be true")
        found: dict[str, Any] = {"state": "problem", "source": source, "problem": entry["memory_problem"]}
        if "memory_generation" in entry:
            found["generation"] = entry["memory_generation"]
        return found
    missing = [name for name in ("memory_generation", "unit_swap_out_bytes", "unit_oom_kills") if name not in entry]
    if missing:
        return unknown("the report is incomplete: it gives memory numbers but not " + ", ".join(missing))
    return {"state": "numbers", "source": source, "generation": entry["memory_generation"], "swap_out_bytes": entry["unit_swap_out_bytes"], "oom_kills": entry["unit_oom_kills"],
            **{key: entry[wire] for key, wire in (("swap_current_bytes", "unit_swap_bytes"), ("full_stall_us", "memory_full_stall_us")) if wire in entry}}


def judge_own_memory(before: Any, after: Any) -> tuple[dict[str, Any], list[str]]:
    """D1, D5, R2: ``({"oom": ..., "swap": ...}, notes)`` from two parsed readings.  The model server's own oom-kill counter must not rise (True = rose) and its own swap-out growth is the swap
    figure (bytes).  Both are None (unknown, never False or 0) unless both readings carry numbers from the same source and generation; the notes say why."""
    judged: dict[str, Any] = {"oom": None, "swap": None}
    notes: list[str] = []
    sides = [side if isinstance(side, dict) and side.get("state") in ("numbers", "problem", "unknown") else {"state": "unknown", "words": "the reading carries no information about the model server's own memory"}
             for side in (before, after)]
    for side in sides:
        words = side["words"] if side["state"] == "unknown" else f"the worker on that machine could not read the model server's own memory ({MEMORY_PROBLEMS[side['problem']]}): {MEMORY_FIXES[side['problem']]}" if side["state"] == "problem" else None
        if words is not None and words not in notes:
            notes.append(words)
    if notes:
        return judged, notes
    first, second = sides
    if first["source"] != second["source"]:
        return judged, ["the source of the model server's memory numbers differs between the two readings (unit and container), so they cannot be compared"]
    if first["generation"] != second["generation"]:
        return judged, ["the model server's container was replaced during the window" if first["source"] == "container" else "the model server's service process was replaced during the window"]
    if second["oom_kills"] >= first["oom_kills"]:
        judged["oom"] = second["oom_kills"] > first["oom_kills"]
    else:
        notes.append("the model server's own out-of-memory counter is lower than before, so it could not be measured")
    if second["swap_out_bytes"] >= first["swap_out_bytes"]:
        judged["swap"] = second["swap_out_bytes"] - first["swap_out_bytes"]
    else:
        notes.append("the model server's own swap-out counter is lower than before, so it could not be measured")
    return judged, notes


def _moment(value: Any) -> datetime | None:
    return value.astimezone(UTC) if isinstance(value, datetime) and value.tzinfo is not None else _parse(value) if isinstance(value, str) else None


class _Unknown(Exception):
    """Internal: the reason (plain words) the newest report cannot be used; ``stale`` marks a reason only time can cure."""

    def __init__(self, words: str, *, stale: bool = False) -> None:
        super().__init__(words)
        self.words = words
        self.stale = stale


def _refusal(machine_id: str, words: str) -> Exception:
    from .qualification_run import refusal      # (imported here: qualification_run reads this module)
    return refusal(CODE, f"Restart telemetry from machine {machine_id!r} is unknown: {words}.", "a qualification with unknown telemetry is never valid, so the run was not started or not accepted.",
                   "make sure the machine is enrolled, holds a telemetry grant for this endpoint, lists the model service in its services file, and is sending reports; then run again.")


class RemoteTelemetry:
    """Reads one machine's telemetry from the controller database.  ``read`` returns a context manager yielding a database connection (each poll opens a fresh read transaction)."""

    def __init__(self, read: Callable[[], AbstractContextManager[sqlite3.Connection]], *, clock: Callable[[], datetime], sleep: Callable[[float], None], poll_seconds: float = POLL_SECONDS,
                 wait_seconds: float = WAIT_SECONDS, before_max_age_seconds: float = BEFORE_MAX_AGE_SECONDS) -> None:
        self._read, self._clock, self._sleep = read, clock, sleep
        self.poll_seconds, self.wait_seconds, self.before_max_age_seconds = poll_seconds, wait_seconds, before_max_age_seconds
        self.last_problem: str | None = None        # the plain reason the last poll was not usable (for the caller's message when nothing was returned)

    @classmethod
    def for_database(cls, db: Any, *, clock: Callable[[], datetime], sleep: Callable[[float], None]) -> "RemoteTelemetry":
        """The production wiring: a deferred (never write-taking) transaction on the controller's database per poll."""
        return cls(lambda: db.transaction(immediate=False), clock=clock, sleep=sleep)

    # ------------------------------------------------------------------------------------------------ one reading
    def snapshot(self, *, machine_id: str, service: str, endpoint_id: str, model_identity: str) -> dict[str, Any]:
        """The newest valid reading, in the local snapshot shape plus ``swap_out_bytes``, ``boot_id``, ``received_at``, ``grant_id``, ``service`` and (when it matches) ``challenge``; else a refusal."""
        try:
            return self._snapshot(machine_id, service, endpoint_id, model_identity)
        except _Unknown as unknown:
            raise _refusal(machine_id, unknown.words) from None

    def _snapshot(self, machine_id: str, service: str, endpoint_id: str, model_identity: str) -> dict[str, Any]:
        now = self._clock().astimezone(UTC)
        try:
            with self._read() as connection:
                identity = connection.execute("SELECT state,last_report_at,services_json,endpoints_json,facts_json FROM machine_identities WHERE machine_id=?", (machine_id,)).fetchone()
                grant = connection.execute("SELECT grant_id,endpoint_id,expires_at FROM machine_telemetry_grants WHERE machine_id=? AND ended_at IS NULL", (machine_id,)).fetchone()
                facts = _json(identity["facts_json"]) if identity is not None else None
                telemetry = facts.get("telemetry") if isinstance(facts, dict) else None
                nonce = telemetry.get("challenge") if isinstance(telemetry, dict) else None
                challenge = connection.execute("SELECT nonce,issued_at FROM machine_telemetry_challenges WHERE nonce=? AND machine_id=?", (nonce, machine_id)).fetchone() if isinstance(nonce, str) else None
                services, endpoints = (_json(identity["services_json"]), _json(identity["endpoints_json"])) if identity is not None else (None, None)
                state, last_report = (identity["state"], identity["last_report_at"]) if identity is not None else (None, None)
                grant = None if grant is None else dict(grant)
                challenge = None if challenge is None else dict(challenge)
        except sqlite3.Error as exc:
            raise _Unknown(f"the controller's database could not be read ({type(exc).__name__})") from exc
        if identity is None:
            raise _Unknown("the machine is not known to this controller")
        if state not in _STATES:
            raise _Unknown(f"the machine is {str(state).lower()}, and only a quarantined or approved machine's telemetry is read")
        expires = None if grant is None else _parse(grant["expires_at"])
        if grant is None:
            raise _Unknown("the machine has no telemetry grant (an administrator grants one for an endpoint)")
        if grant["endpoint_id"] != endpoint_id:
            raise _Unknown(f"the machine's telemetry grant is for a different endpoint ({grant['endpoint_id']!r}), not {endpoint_id!r}")
        if expires is None or expires <= now:
            raise _Unknown("the machine's telemetry grant has run out (an administrator can grant it again)")
        if not last_report:
            raise _Unknown("the machine has not sent a report yet")
        received = _parse(last_report)
        if received is None or received > now.replace(microsecond=0) + _SKEW:
            raise _Unknown("the time of the machine's last report cannot be read or is in the future")
        entry = next((item for item in services if isinstance(item, dict) and item.get("name") == service), None) if isinstance(services, list) else None
        if entry is None:
            raise _Unknown(f"the machine's last report does not list a service called {service!r}")
        if not _int(entry.get("restarts")) or entry["restarts"] < 0:
            raise _Unknown(f"the machine's last report does not show how often {service!r} restarted")
        if not isinstance(entry.get("active"), str) or not isinstance(entry.get("unit"), str) or not isinstance(entry.get("scope"), str):
            raise _Unknown(f"the machine's last report does not show the state of {service!r}")
        served = next((item for item in endpoints if isinstance(item, dict) and item.get("name") == entry.get("endpoint") and item.get("model_identity") == model_identity), None) if isinstance(endpoints, list) else None
        if served is None:
            raise _Unknown(f"service {service!r} does not serve this model in the machine's last report (it names endpoint {entry.get('endpoint')!r}, which is not listed serving the model)")
        if not isinstance(telemetry, dict):
            raise _Unknown("the machine's last report carries no operating-system telemetry")
        boot = telemetry.get("boot_id")
        if not isinstance(boot, str) or not boot:
            raise _Unknown("the machine's last report does not show its boot id")
        for name in ("oom_kill", "swap_used_bytes", "swap_out_bytes"):
            if not _int(telemetry.get(name)) or telemetry[name] < 0:
                raise _Unknown(f"the machine's last report does not show {name}")
        shot: dict[str, Any] = {
            "at": _iso(received), "received_at": _iso(received), "grant_id": grant["grant_id"], "boot_id": boot,
            "unit": {"ActiveState": entry["active"], "NRestarts": entry["restarts"], "MainPID": entry.get("main_pid"), "ActiveEnterTimestamp": entry.get("since") or ""},
            "oom_kill": telemetry["oom_kill"], "swap_used_bytes": telemetry["swap_used_bytes"], "swap_out_bytes": telemetry["swap_out_bytes"],
            "service": {"unit": entry["unit"], "scope": entry["scope"]},
        }
        shot["memory"] = parse_memory(entry, "container" in entry, service)        # FC-49r4c: the model server's own numbers (one coherent shape) or the reason they are unknown
        if "container" in entry:
            box = entry["container"]
            evidence_missing = isinstance(box, dict) and "restart_count" not in box and "oom_killed" not in box
            if isinstance(box, dict) and evidence_missing and shot["memory"]["state"] == "problem":
                pass        # the worker could not read the container at all and says why (memory_problem): that reason is the unknown, so the engine's silence is not a second refusal
            elif not isinstance(box, dict) or not _int(box.get("restart_count")) or box["restart_count"] < 0 or not isinstance(box.get("oom_killed"), bool):
                raise _Unknown(f"the machine's last report does not show the restart count or out-of-memory state of the container behind {service!r}")
            else:
                shot["unit"]["ContainerRestartCount"] = box["restart_count"]
                shot["unit"]["ContainerOOMKilled"] = box["oom_killed"]
        if challenge is not None:
            shot["challenge"] = {"nonce": challenge["nonce"], "issued_at": challenge["issued_at"]}
        return shot

    # ------------------------------------------------------------------------------------------------ the window
    def before_snapshot(self, *, machine_id: str, service: str, endpoint_id: str, model_identity: str, run_start: datetime) -> dict[str, Any]:
        """A valid reading received no more than 90 s before ``run_start`` (or after it), waiting up to 150 s for a newer report; else a refusal."""
        start = _moment(run_start)
        if start is None:
            raise _refusal(machine_id, "the start time of the run is not known")
        oldest = start - timedelta(seconds=self.before_max_age_seconds)
        deadline = self._clock() + timedelta(seconds=self.wait_seconds)
        while True:
            try:
                shot = self._snapshot(machine_id, service, endpoint_id, model_identity)
            except _Unknown as unknown:
                raise _refusal(machine_id, unknown.words) from None
            received = _parse(shot["received_at"])
            if received is not None and received >= oldest:
                self.last_problem = None
                return shot
            self.last_problem = f"the machine's newest report was received at {shot['received_at']}, more than {int(self.before_max_age_seconds)} seconds before the run started, and no newer one arrived"
            if self._clock() >= deadline:
                raise _refusal(machine_id, self.last_problem)
            self._sleep(self.poll_seconds)

    def after_snapshot(self, *, machine_id: str, service: str, endpoint_id: str, model_identity: str, last_case_end: datetime) -> dict[str, Any] | None:
        """The first valid reading that echoes a challenge issued strictly after ``last_case_end`` (a later receipt alone is not enough), waiting up to 150 s; None when none came."""
        ended = _moment(last_case_end)
        if ended is None:
            self.last_problem = "the end time of the last case is not known"
            return None
        deadline = self._clock() + timedelta(seconds=self.wait_seconds)
        while True:
            try:
                shot = self._snapshot(machine_id, service, endpoint_id, model_identity)
                issued = _parse(shot["challenge"]["issued_at"]) if "challenge" in shot else None
                if issued is not None and issued > ended:
                    self.last_problem = None
                    return shot
                self.last_problem = "the machine has not yet sent a report that answers a challenge the controller issued after the last case ended"
            except _Unknown as unknown:
                self.last_problem = unknown.words
            if self._clock() >= deadline:
                return None
            self._sleep(self.poll_seconds)


def _json(text: Any) -> Any:
    try:
        return json.loads(text) if isinstance(text, str) else None
    except ValueError:
        return None


# ---------------------------------------------------------------------------------------------------- the derived record
def derive_remote_telemetry(before: dict[str, Any], after: dict[str, Any], latency_ms: int | None) -> tuple[dict[str, Any], dict[str, Any]]:
    """(record telemetry, bounded detail) for one window read from two remote readings: the same shape as ``qualification_run.derive_telemetry``; unknown stays None, never 0 or False."""
    restart = oom = swap = None
    notes: list[str] = []
    unit_before, unit_after = before.get("unit"), after.get("unit")
    if isinstance(unit_before, dict) and isinstance(unit_after, dict) and _int(unit_before.get("NRestarts")) and _int(unit_after.get("NRestarts")):
        if unit_after["NRestarts"] >= unit_before["NRestarts"]:
            restart = unit_after["NRestarts"] - unit_before["NRestarts"]
            changed = unit_after.get("MainPID") != unit_before.get("MainPID") or unit_after.get("ActiveEnterTimestamp") != unit_before.get("ActiveEnterTimestamp")
            if changed or unit_after.get("ActiveState") != "active":
                restart = max(restart, 1)
                notes.append("the model server's service restarted or stopped during the window (process id, start time or state changed)")
        else:
            notes.append("the service's restart count is lower than before, so its restarts could not be measured")
    # A container behind the service (reported only when the worker could read it): its restarts add to the count, and an out-of-memory kill of it is an oom.
    box_oom = False
    if isinstance(unit_before, dict) and isinstance(unit_after, dict):
        has_before, has_after = "ContainerRestartCount" in unit_before, "ContainerRestartCount" in unit_after
        if has_before and has_after and _int(unit_before["ContainerRestartCount"]) and _int(unit_after["ContainerRestartCount"]):
            rose = unit_after["ContainerRestartCount"] - unit_before["ContainerRestartCount"]
            if rose > 0:
                restart = (restart or 0) + rose
                notes.append(f"the container behind the service restarted {rose} time(s) during the window")
            elif rose < 0:
                notes.append("the container's restart count is lower than before, so its restarts could not be measured")
            if unit_after.get("ContainerOOMKilled") is True and (unit_before.get("ContainerOOMKilled") is not True or rose > 0):
                box_oom = True
                notes.append("the container behind the service was killed for running out of memory during the window")
        elif has_before != has_after:
            notes.append("the container behind the service appeared or disappeared from the report during the window, so its counters were not compared")
    judged, own_notes = judge_own_memory(before.get("memory"), after.get("memory"))      # FC-49r4c D1, D5, R2: only the model server's own numbers judge; anything unknown stays None
    notes.extend(own_notes)
    oom, swap = judged["oom"], judged["swap"]
    host_oom = host_swap = host_used = None         # this machine's counters across all programs: context only, they never reach the verdict (D5)
    if _int(before.get("oom_kill")) and _int(after.get("oom_kill")):
        if after["oom_kill"] >= before["oom_kill"]:
            host_oom = after["oom_kill"] > before["oom_kill"]
        else:
            notes.append("the machine's out-of-memory counter is lower than before, so it could not be measured")
    if _int(before.get("swap_out_bytes")) and _int(after.get("swap_out_bytes")):
        if after["swap_out_bytes"] >= before["swap_out_bytes"]:
            host_swap = after["swap_out_bytes"] - before["swap_out_bytes"]
        else:
            notes.append("the machine's swap-out counter is lower than before, so swap growth could not be measured")
    if _int(before.get("swap_used_bytes")) and _int(after.get("swap_used_bytes")):
        host_used = max(0, after["swap_used_bytes"] - before["swap_used_bytes"])
    if box_oom:
        oom = True
    boot_before, boot_after = before.get("boot_id"), after.get("boot_id")
    if not isinstance(boot_before, str) or not boot_before or not isinstance(boot_after, str) or boot_after != boot_before:
        restart = max(restart or 0, 1)
        oom = swap = host_oom = host_swap = host_used = None
        notes.append("the machine restarted during the window or its boot id is unknown, so its memory counters cannot be compared")
    context: dict[str, Any] = {"oom_kill_rose": host_oom, "swap_out_bytes_delta": host_swap, "swap_used_bytes_delta": host_used}
    telemetry = {"oom": oom, "restart_count": restart, "latency_ms": latency_ms, "swap_delta_bytes": swap}
    window = "the window runs from the machine's report before the run to its first report after the last case, so it is wider than the run itself; "
    sources = {side["source"] for side in (before.get("memory"), after.get("memory")) if isinstance(side, dict) and side.get("state") == "numbers"}
    if None not in (judged["oom"], judged["swap"]) and len(sources) == 1:
        caveat = window + f"oom and swap are judged from the model server's own {'container' if 'container' in sources else 'unit'} memory group, not from the machine's counters; the machine's numbers in host_context are context only"
    else:
        caveat = window + "oom and swap could not be judged because the model server's own memory was not read (see notes); the machine's numbers in host_context are context only and never judge"
    detail: dict[str, Any] = {"before": before, "after": after, "notes": notes, "caveat": caveat, "memory_notes": own_notes}
    detail["host_context"] = context
    own = {key: after["memory"][key] - before["memory"][key] for key in ("swap_current_bytes", "full_stall_us")
           if all(isinstance(side.get("memory"), dict) and side["memory"].get("state") == "numbers" and key in side["memory"] for side in (before, after)) and after["memory"][key] >= before["memory"][key]}
    if own:
        detail["own_memory_context"] = {f"{key}_delta": value for key, value in own.items()}      # context only: a gauge and a pressure counter, never judged
    return telemetry, detail
