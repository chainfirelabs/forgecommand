"""Restarting the model services declared on a remote machine (Stage 18c, D-037, D-046).

Restarting is **off by default**, **never automatic**, and exactly one thing: ``restart`` of a unit that an administrator declared for the machine, that the machine's own file also lists, asked
for by a person (an administrator or an operator).  It never starts, stops, enables, edits or reloads anything, and models are never installed or replaced.

All four gates must hold, each checked again before the command is sent:

1. the switch ``remote.service_restarts`` is on (only the workstation turns it on);
2. the controller holds a declaration for that service on that machine (an administrator's, append-only);
3. the machine's own file ``/etc/forgecommand-worker/services.json`` lists it (the worker reports the units it allows);
4. a person asked, saw the preview and confirmed.

The sequence, one step per maintenance pass (every step is recorded in ``service_restarts`` and in the audit trail):

``WAITING``   the model endpoint is held (no new work goes to it) until no running step uses it.  An **administrator** may choose "restart now", which interrupts the running steps on that
              service (they are started again, on another qualified machine if there is one).
``COMMANDED`` the command is sent in the worker's next answer (``machine_commands``).
``RESTARTED`` the worker ran ``systemctl restart``, waited for the unit and its endpoint, and reported; now the controller waits for the worker's *next* report.
``TESTING``   that report showed the endpoint healthy with the **same model identity**; the D-044 test job runs through the machine against that endpoint.
``DONE``      the test passed: the hold is released.  Any other ending **keeps the endpoint held** (``KEPT_HELD``) with plain words, until another restart succeeds; a restart that never ran
              anything (``CANCELED``) releases it.
"""
from __future__ import annotations

import json
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any, Callable, Mapping

from . import __version__, remote_identity
from .errors import ConductorError
from .project_forget import ProjectForgets, is_forget_result
from .folder_copy_removal import FolderCopyRemovals, is_removal_result
from .retained_release import RetainedReleases, is_release_result
from .settings_store import SettingsStore

POLICY_VERSION = "service-restarts"
MIN_SECONDS_BETWEEN_RESTARTS = 600
COMMAND_PATIENCE_SECONDS = 600          # a command nobody answered for this long leaves the endpoint held
VERIFY_PATIENCE_SECONDS = 300           # the endpoint must be healthy in a report within this long of the restart
OPEN_STATES = ("WAITING", "COMMANDED", "RESTARTED", "TESTING")
RUNNING_STATES = ("OFFERED", "GRANTED", "ACCEPTED")
SWITCH_COMMAND = "forgecommand settings set remote.service_restarts on"
_NAME = re.compile(r"^[a-z][a-z0-9-]{0,47}$")
_ENDPOINT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")


class RestartRefused(ConductorError):
    """A plain refusal about a declaration or a restart.  Nothing was changed."""


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


class ServiceCommands:
    """The commands waiting for a machine and their results, in the controller's database only (the worker service uses this; it needs nothing else)."""

    def __init__(self, database: Any, *, clock: Callable[[], datetime] | None = None) -> None:
        self.db = database
        self._clock = clock or _now
        self.releases = RetainedReleases(database, clock=self._clock)
        self.removals = FolderCopyRemovals(database, clock=self._clock)      # RC-F2b: the machine is asked to remove one held folder copy
        self.forgets = ProjectForgets(database, clock=self._clock)      # PX-11 W3 (D9 r1): the machine is asked to forget its project copies

    def pending_for(self, machine_id: str, *, fresh_only: bool = False) -> list[dict[str, Any]]:
        """The commands the machine has not answered yet, to put in an answer.  A command is repeated in every report answer until its result arrives (the worker runs each once); a wait for
        work (``fresh_only``) carries it only the first time, so a command being carried out never turns a machine's long wait into a busy loop."""
        approved = self.db.query("SELECT 1 FROM machine_identities WHERE machine_id=? AND state='APPROVED'", (machine_id,))
        if not approved:
            return []
        # PX-R8 S5: a release of a RETAINED folder is its own command; it does not depend on the service restart switch or on any restart row.
        released = self.releases.pending_for(machine_id, fresh_only=fresh_only)
        forgets = self.forgets.pending_for(machine_id, fresh_only=fresh_only)
        removals = self.removals.pending_for(machine_id, fresh_only=fresh_only)
        return [*self._restart_commands(machine_id, fresh_only=fresh_only), *released, *removals, *forgets][:8]

    def _restart_commands(self, machine_id: str, *, fresh_only: bool) -> list[dict[str, Any]]:
        if not SettingsStore(self.db).current().service_restarts:
            return []           # the switch is off: nothing is sent, whatever was asked before
        cutoff = _iso(self._clock() - timedelta(seconds=COMMAND_PATIENCE_SECONDS + 300))
        rows = self.db.query("SELECT c.command_id,c.command,c.service_name,c.force_now FROM machine_commands c JOIN service_restarts r ON r.restart_id=c.restart_id AND r.command_id=c.command_id "
                             "WHERE c.machine_id=? AND c.result_at IS NULL AND r.state='COMMANDED' AND c.issued_at>=?"
                             + (" AND c.delivered_at IS NULL" if fresh_only else "") + " ORDER BY c.command_id LIMIT 4", (machine_id, cutoff))
        if not rows:
            return []
        stamp = _iso(self._clock())
        with self.db.transaction() as connection:
            connection.execute(f"UPDATE machine_commands SET delivered_at=COALESCE(delivered_at,?) WHERE machine_id=? AND result_at IS NULL AND command_id IN ({','.join('?' for _ in rows)})",
                               (stamp, machine_id, *[int(row['command_id']) for row in rows]))
        return [{"command_id": int(row["command_id"]), "command": row["command"], "service": row["service_name"], "force_now": bool(row["force_now"])} for row in rows]

    def accept_results(self, machine_id: str, results: list[Mapping[str, Any]]) -> None:
        """Keep what the machine said about the commands it ran.  A result for a command that is not this machine's, or that already has one, is ignored."""
        if not results:
            return
        self.forgets.accept_results(machine_id, list(results))      # (PX-11 W3: the answers to forget_projects, matched on (command, command_id); they have no machine_commands row either)
        self.removals.accept_results(machine_id, list(results))
        self.releases.accept_results(machine_id, list(results))      # (the answers to release commands: they have no machine_commands row, so the update below finds nothing for them)
        stamp = _iso(self._clock())
        with self.db.transaction() as connection:
            for item in results:
                if is_release_result(item) or is_forget_result(item) or is_removal_result(item):
                    continue        # (a release or forget command's answer, kept above)
                command = item.get("command")
                if command is not None and not isinstance(command, str):
                    continue        # (S6: a result whose command is not a string matches nothing)
                body = {key: item.get(key) for key in ("outcome", "detail", "unit_state", "job_id", "released_at") if item.get(key) is not None}
                # PX-R9 S6 (ruling B1-a): matched on (command, command_id); a result without ``command`` (a pre-R9 worker) on the id alone, as before.
                connection.execute("UPDATE machine_commands SET result_at=?,result_json=?,delivered_at=COALESCE(delivered_at,?) WHERE command_id=? AND machine_id=? AND result_at IS NULL"
                                   + ("" if command is None else " AND command=?"),
                                   (stamp, json.dumps(body, sort_keys=True)[:4000], stamp, int(item["command_id"]), machine_id, *(() if command is None else (command,))))


class ServiceRestartMixin:
    """Mixed into ``Controller``: declaring services, asking for a restart, and the maintenance pass that carries it out step by step."""

    # ---- the switch
    def service_restarts_enabled(self) -> bool:
        return SettingsStore(self.db).current().service_restarts

    def _switch_words(self) -> str:
        return ("Restarting model services is off on this controller. It is meant for machines whose model servers are their own, so it is turned on only at the workstation: "
                f"{SWITCH_COMMAND}")

    # ---- declaring (administrator only; the caller checks)
    def _declared_rows(self, machine_id: str | None = None) -> list[dict[str, Any]]:
        """The services currently declared: for each machine and service name the newest declaration, when it says DECLARED."""
        rows = self.db.query(
            "SELECT d.* FROM declared_services d WHERE d.declaration_id=(SELECT MAX(declaration_id) FROM declared_services x WHERE x.machine_id=d.machine_id AND x.service_name=d.service_name) "
            "AND d.action='DECLARED'" + (" AND d.machine_id=?" if machine_id else "") + " ORDER BY d.machine_id,d.service_name", (machine_id,) if machine_id else ())
        return [dict(row) for row in rows]

    def declared_service(self, machine_id: str, service_name: str) -> dict[str, Any] | None:
        return next((row for row in self._declared_rows(machine_id) if row["service_name"] == service_name), None)

    def declare_service(self, machine_id: str, service_name: str, endpoint_name: str, *, actor: str, reason: str = "") -> dict[str, Any]:
        if not self.service_restarts_enabled():
            raise RestartRefused(self._switch_words() + ". Nothing was declared.")
        if not isinstance(service_name, str) or not _NAME.fullmatch(service_name):
            raise RestartRefused(f"{str(service_name)[:50]!r} is not a service name. Use lower-case letters, digits and - (for example model-a). Nothing was declared.")
        if not isinstance(endpoint_name, str) or not _ENDPOINT.fullmatch(endpoint_name):
            raise RestartRefused(f"{str(endpoint_name)[:50]!r} is not a model endpoint name. Use the name the machine reports for the endpoint this service serves. Nothing was declared.")
        rows = self.db.query("SELECT kind,state,endpoints_json FROM machine_identities WHERE machine_id=?", (machine_id,))
        if not rows:
            raise RestartRefused(f"No machine called {machine_id!r} is known. See the machines there are: forgecommand machine list. Nothing was declared.")
        if rows[0]["kind"] == "KUBERNETES":
            raise RestartRefused(f"{machine_id} is a Kubernetes cluster: its pods have no model service of their own to restart. Nothing was declared.")
        if rows[0]["state"] in ("REFUSED", "REVOKED"):
            raise RestartRefused(f"{machine_id} is {rows[0]['state'].lower()}, so nothing can be declared for it. Nothing was declared.")
        reported = {str(item.get("name")) for item in json.loads(rows[0]["endpoints_json"] or "[]")}
        if endpoint_name not in reported:
            raise RestartRefused(f"{machine_id} does not report a model endpoint called {endpoint_name!r} (it reports: {', '.join(sorted(reported)) or 'none yet'}). Declare the service for an endpoint "
                                 "the machine reports. Nothing was declared.")
        current = self.declared_service(machine_id, service_name)
        if current is not None and current["endpoint_name"] == endpoint_name:
            raise RestartRefused(f"{service_name} is already declared on {machine_id} for the endpoint {endpoint_name}. Nothing was changed.")
        stamp = _iso(_now())
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO declared_services(machine_id,service_name,endpoint_name,action,declared_at,declared_by,reason) VALUES(?,?,?,?,?,?,?)",
                               (machine_id, service_name, endpoint_name, "DECLARED", stamp, actor[:128], reason[:300]))
            self.db.audit(connection, actor=actor[:128], event_type="SERVICE_DECLARED", reason=reason[:300] or "a restartable model service was declared", controller_version=__version__,
                          policy_version=POLICY_VERSION, details={"machine_id": machine_id, "service": service_name, "endpoint": endpoint_name}, correlation={"machine_id": machine_id, "outcome_class": "SUCCEEDED"})
        return {"machine_id": machine_id, "service": service_name, "endpoint": endpoint_name, "declared": True,
                "next": [f"The machine's own file must list it too ({'/etc/forgecommand-worker/services.json'}); see: forgecommand machine service list --machine-id {machine_id}"]}

    def withdraw_service(self, machine_id: str, service_name: str, *, actor: str, reason: str = "") -> dict[str, Any]:
        current = self.declared_service(machine_id, service_name)
        if current is None:
            raise RestartRefused(f"{service_name} is not declared on {machine_id}, so there is nothing to withdraw. Nothing was changed.")
        if self.db.query("SELECT 1 FROM service_restarts WHERE machine_id=? AND service_name=? AND state IN ('WAITING','COMMANDED','RESTARTED','TESTING')", (machine_id, service_name)):
            raise RestartRefused(f"A restart of {service_name} on {machine_id} is in progress. Let it finish (or cancel it while it is only waiting), then withdraw the declaration. Nothing was changed.")
        stamp = _iso(_now())
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO declared_services(machine_id,service_name,endpoint_name,action,declared_at,declared_by,reason) VALUES(?,?,?,?,?,?,?)",
                               (machine_id, service_name, current["endpoint_name"], "WITHDRAWN", stamp, actor[:128], reason[:300]))
            self.db.audit(connection, actor=actor[:128], event_type="SERVICE_DECLARATION_WITHDRAWN", reason=reason[:300] or "a declared model service was withdrawn", controller_version=__version__,
                          policy_version=POLICY_VERSION, details={"machine_id": machine_id, "service": service_name}, correlation={"machine_id": machine_id, "outcome_class": "SUCCEEDED"})
        held = current["endpoint_name"] in self.held_endpoints(machine_id)
        return {"machine_id": machine_id, "service": service_name, "declared": False, "endpoint_held": held,
                "next": ([f"The endpoint {current['endpoint_name']} stays held (it gets no work) because its last restart did not pass. The only way to release it is to declare the service again "
                          f"(forgecommand machine service declare --machine-id {machine_id} --service {service_name} --endpoint {current['endpoint_name']}) and restart it successfully."] if held else [])}

    # ---- what the worker's own file says
    def _worker_lists(self, machine_id: str, service_name: str, endpoint_name: str) -> dict[str, Any] | None:
        rows = self.db.query("SELECT services_json FROM machine_identities WHERE machine_id=?", (machine_id,))
        for item in json.loads(rows[0]["services_json"] or "[]") if rows else []:
            if item.get("name") == service_name and item.get("endpoint") == endpoint_name:
                return item
        return None

    def held_endpoints(self, machine_id: str) -> set[str]:
        """The model endpoints of a machine that get no new work.  An endpoint is held while **any** restart for it is open (two declared services may serve one endpoint), and after a restart
        that ended ``KEPT_HELD`` until a later restart of it finishes ``DONE``.  A restart that was ``CANCELED`` (nothing ran) never releases anything: it is passed over."""
        marks = ",".join(f"'{state}'" for state in OPEN_STATES)
        rows = self.db.query(
            f"SELECT DISTINCT r.endpoint_name FROM service_restarts r WHERE r.machine_id=? AND (r.state IN ({marks}) OR (r.state='KEPT_HELD' AND r.rowid=("
            f"SELECT MAX(x.rowid) FROM service_restarts x WHERE x.machine_id=r.machine_id AND x.endpoint_name=r.endpoint_name AND x.state<>'CANCELED' AND x.state NOT IN ({marks}))))",
            (machine_id,))
        return {str(row["endpoint_name"]) for row in rows}

    def _using_the_endpoint(self, machine_id: str, endpoint_name: str) -> list[Any]:
        marks = ",".join("?" for _ in RUNNING_STATES)
        return self.db.query(f"SELECT job_id,kind,task_id,attempt_id,dispatch_id,runner_id,state FROM worker_jobs WHERE machine_id=? AND endpoint_name=? AND state IN ({marks}) ORDER BY offered_at",
                             (machine_id, endpoint_name, *RUNNING_STATES))

    # ---- asking for a restart
    def _restart_checks(self, machine_id: str, service_name: str, *, admin: bool, now: bool) -> tuple[dict[str, Any], dict[str, Any], Any]:
        """The four gates and the state of the machine; raises ``RestartRefused`` in plain words.  Returns (the declaration, the worker's listing, the machine's row)."""
        if not self.service_restarts_enabled():
            raise RestartRefused(self._switch_words() + ". Nothing was restarted.")
        rows = self.db.query("SELECT * FROM machine_identities WHERE machine_id=?", (machine_id,))
        if not rows:
            raise RestartRefused(f"No machine called {machine_id!r} is known. See the machines there are: forgecommand machine list. Nothing was restarted.")
        identity = rows[0]
        declaration = self.declared_service(machine_id, service_name)
        if declaration is None:
            raise RestartRefused(f"{service_name} is not declared on {machine_id}, so nothing can restart it: a model service is restartable only after an administrator declares it "
                                 f"(forgecommand machine service declare --machine-id {machine_id} --service {service_name} --endpoint local-model, using the endpoint name the machine reports). Nothing was restarted.")
        if identity["state"] != "APPROVED":
            raise RestartRefused(f"{machine_id} is {identity['state'].lower()}, so it is not asked to restart anything. Nothing was restarted.")
        listing = self._worker_lists(machine_id, service_name, declaration["endpoint_name"])
        if listing is None:
            raise RestartRefused(f"{machine_id} has not said that its own list allows restarting {service_name}. The machine's own list of restartable services does not include it yet. "
                                 "On that machine run `forgecommand-worker setup` and answer its services step, which writes the list (the worker must be running; if the list is unsafe the worker log says why); the machine then reports it within a minute. Nothing was restarted.")
        if now and not admin:
            raise RestartRefused("Only an administrator can choose \"restart now\", because it stops the steps that are running on that service. Ask an administrator, or leave it to wait for them to finish. "
                                 "Nothing was restarted.")
        last = self.db.query("SELECT MAX(COALESCE(result_at, delivered_at, issued_at)) latest FROM machine_commands WHERE machine_id=? AND service_name=?", (machine_id, service_name))
        if last and last[0]["latest"] and datetime.fromisoformat(last[0]["latest"]) > _now() - timedelta(seconds=MIN_SECONDS_BETWEEN_RESTARTS):
            until = datetime.fromisoformat(last[0]["latest"]) + timedelta(seconds=MIN_SECONDS_BETWEEN_RESTARTS)
            raise RestartRefused(f"{service_name} on {machine_id} was restarted a few minutes ago; it is restarted at most once every ten minutes. Try again after {_iso(until)}. Nothing was restarted.")
        open_ = self.db.query("SELECT restart_id,service_name,state FROM service_restarts WHERE machine_id=? AND (service_name=? OR endpoint_name=?) AND state IN ('WAITING','COMMANDED','RESTARTED','TESTING')",
                              (machine_id, service_name, declaration["endpoint_name"]))
        if open_:
            same = open_[0]["service_name"] == service_name
            raise RestartRefused(f"A restart of {service_name if same else open_[0]['service_name'] + ', which serves the same model endpoint,'} on {machine_id} is already in progress ({open_[0]['restart_id']}). "
                                 f"See where it stands: forgecommand machine service list --machine-id {machine_id}. Nothing was changed.")
        if not any(item.get("name") == declaration["endpoint_name"] for item in json.loads(identity["endpoints_json"] or "[]")):
            raise RestartRefused(f"{machine_id} does not report the model endpoint {declaration['endpoint_name']!r} that {service_name} serves, so the controller could not check that the same model comes back. "
                                 "Wait for the machine's next report (or put the endpoint back in the worker's configuration), then try again. Nothing was restarted.")
        return declaration, listing, identity

    def restart_preview(self, machine_id: str, service_name: str, *, admin: bool, now: bool = False) -> dict[str, Any]:
        """What a restart would do, before anyone confirms it (the view the intents and the command line show)."""
        title = f"Restart {service_name} on {machine_id}"
        try:
            declaration, listing, _identity = self._restart_checks(machine_id, service_name, admin=admin, now=now)
        except RestartRefused as exc:
            return {"title": title, "changes": [], "warnings": [], "blocked": str(exc), "ends_your_session": False, "confirm_label": "Restart the service"}
        running = self._using_the_endpoint(machine_id, declaration["endpoint_name"])
        changes = [f"From now on no new work goes to the model endpoint {declaration['endpoint_name']} on {machine_id}.",
                   (f"{len(running)} running step{'s' if len(running) != 1 else ''} use it: " + ("they are interrupted and started again (administrator's choice: restart now)." if now else "the restart waits until they finish.")
                    if running else "No step is using it, so the restart starts at once."),
                   f"The machine runs only `systemctl restart {listing['unit']}` (the {listing['scope']} unit). Nothing is started, stopped, enabled, edited or reloaded, and no model is installed or replaced.",
                   "Then the controller checks that the same model comes back healthy and runs its small test job through it; the endpoint gets work again only when that passes, and stays held with the reason if it does not."]
        warnings = ["Steps that are interrupted lose their unsaved work (it is kept as evidence and never applied); each is started again."] if now and running else []
        return {"title": title, "changes": changes, "warnings": warnings, "blocked": None, "ends_your_session": False, "confirm_label": "Restart now" if now else "Restart the service"}

    def request_restart(self, machine_id: str, service_name: str, *, actor: str, admin: bool, now: bool = False, reason: str = "") -> dict[str, Any]:
        declaration, listing, identity = self._restart_checks(machine_id, service_name, admin=admin, now=now)
        endpoint = declaration["endpoint_name"]
        before = next((item for item in json.loads(identity["endpoints_json"] or "[]") if item.get("name") == endpoint), None)
        restart_id = "r-" + secrets.token_hex(8)
        stamp = _iso(_now())
        running = self._using_the_endpoint(machine_id, endpoint)
        try:
            with self.db.transaction() as connection:
                connection.execute(
                    "INSERT INTO service_restarts(restart_id,machine_id,service_name,endpoint_name,state,now_requested,requested_by,requested_at,reason,identity_before,words) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (restart_id, machine_id, service_name, endpoint, "WAITING", int(bool(now)), actor[:128], stamp, reason[:300], None if before is None else str(before.get("model_identity"))[:500],
                     "waiting for the running steps on the service to finish" if running and not now else "starting"))
                self.db.audit(connection, actor=actor[:128], event_type="SERVICE_RESTART_REQUESTED", reason=reason[:300] or "a person asked for a model service to be restarted",
                              controller_version=__version__, policy_version=POLICY_VERSION,
                              details={"restart_id": restart_id, "machine_id": machine_id, "service": service_name, "endpoint": endpoint, "unit": listing["unit"], "now": bool(now),
                                       "running_steps": len(running)}, correlation={"machine_id": machine_id, "outcome_class": "SUCCEEDED"})
        except Exception as exc:  # noqa: BLE001
            if "UNIQUE" in str(exc):
                raise RestartRefused(f"A restart of {service_name} on {machine_id} is already in progress. Nothing was changed.") from None
            raise
        self._refresh_machine_capabilities(machine_id, force=True)          # the hold takes effect at once
        return {"restart_id": restart_id, "machine_id": machine_id, "service": service_name, "endpoint": endpoint, "state": "WAITING", "running_steps": len(running),
                "tasks": sorted({str(job["task_id"]) for job in running if job["kind"] == "STEP" and job["task_id"]})[:20],
                "words": ("The endpoint is held (no new work). The restart waits for " + str(len(running)) + " running step(s) to finish; an administrator can choose restart now."
                          if running and not now else "The endpoint is held (no new work). The restart starts with the next maintenance pass."),
                "next": [f"forgecommand machine service list --machine-id {machine_id}"]}

    def cancel_restart(self, restart_id: str, *, actor: str, reason: str = "") -> dict[str, Any]:
        """A restart that has only been waiting (nothing was sent to the machine) can be canceled; the hold ends."""
        rows = self.db.query("SELECT * FROM service_restarts WHERE restart_id=?", (restart_id,))
        if not rows:
            raise RestartRefused(f"No restart has the ID {restart_id!r}. See the restarts: forgecommand machine service list. Nothing was changed.")
        if rows[0]["state"] != "WAITING":
            raise RestartRefused(f"That restart is {rows[0]['state'].lower().replace('_', ' ')}: it can be canceled only while it is waiting for the running steps, before anything is sent to the machine. Nothing was changed.")
        self._finish_restart(rows[0], "CANCELED", f"canceled by {actor[:60]} before anything was sent to the machine; the endpoint is released")
        return {"restart_id": restart_id, "state": "CANCELED"}

    # ---- reading
    def services_overview(self, machine_id: str | None = None) -> dict[str, Any]:
        """The declared services with what the worker reports about them and where any restart stands (the list and the Admin page show this)."""
        out = []
        for row in self._declared_rows(machine_id):
            identity = self.db.query("SELECT state,services_json,endpoints_json,last_report_at FROM machine_identities WHERE machine_id=?", (row["machine_id"],))
            listing = self._worker_lists(row["machine_id"], row["service_name"], row["endpoint_name"])
            reported = next((item for item in json.loads(identity[0]["services_json"] or "[]") if item.get("name") == row["service_name"]), None) if identity else None
            restarts = self.db.query("SELECT * FROM service_restarts WHERE machine_id=? AND service_name=? ORDER BY requested_at DESC, rowid DESC LIMIT 5", (row["machine_id"], row["service_name"]))
            latest = restarts[0] if restarts else None
            held = row["endpoint_name"] in self.held_endpoints(row["machine_id"])
            out.append({
                "machine_id": row["machine_id"], "service": row["service_name"], "endpoint": row["endpoint_name"], "declared_by": row["declared_by"], "declared_at": row["declared_at"],
                "machine_lists_it": listing is not None, "unit": None if listing is None else listing["unit"], "scope": None if listing is None else listing["scope"],
                "unit_state": None if reported is None else {"active": reported.get("active"), "main_pid": reported.get("main_pid"), "since": reported.get("since")},
                "held": held, "restart": None if latest is None else {"restart_id": latest["restart_id"], "state": latest["state"], "requested_by": latest["requested_by"],
                                                                      "requested_at": latest["requested_at"], "words": latest["words"], "finished_at": latest["finished_at"]},
                "can_restart": bool(self.service_restarts_enabled() and listing is not None and (identity and identity[0]["state"] == "APPROVED")
                                    and not (latest is not None and latest["state"] in OPEN_STATES)),
                "history": [{"restart_id": item["restart_id"], "state": item["state"], "requested_at": item["requested_at"]} for item in restarts]})
        return {"enabled": self.service_restarts_enabled(), "switch_words": None if self.service_restarts_enabled() else self._switch_words(), "services": out}

    # ---- the maintenance pass
    def reconcile_service_restarts(self) -> dict[str, list[str]]:
        outcome: dict[str, list[str]] = {"commanded": [], "restarted": [], "testing": [], "done": [], "held": [], "canceled": []}
        for row in self.db.query("SELECT * FROM service_restarts WHERE state IN ('WAITING','COMMANDED','RESTARTED','TESTING') ORDER BY requested_at"):
            try:
                self._advance_restart(row, outcome)
            except Exception as exc:  # noqa: BLE001
                self.record_row_fault("reconcile_service_restarts", {"restart_id": row["restart_id"]}, exc)
        return outcome

    def _update_restart(self, restart_id: str, **fields: Any) -> None:
        names = ",".join(f"{key}=?" for key in fields)
        with self.db.transaction() as connection:
            connection.execute(f"UPDATE service_restarts SET {names} WHERE restart_id=?", (*fields.values(), restart_id))

    def _finish_restart(self, row: Any, state: str, words: str) -> None:
        stamp = _iso(_now())
        with self.db.transaction() as connection:
            moved = connection.execute("UPDATE service_restarts SET state=?,words=?,finished_at=? WHERE restart_id=? AND state IN ('WAITING','COMMANDED','RESTARTED','TESTING')", (state, words[:590], stamp, row["restart_id"])).rowcount
            if moved and state == "DONE" and row["test_job_id"]:      # FC-43g2: the passed test of the restarted service is the machine's new baseline, recorded with the restart's end
                remote_identity.record_baseline(connection, self.settings, machine_id=str(row["machine_id"]), job_id=str(row["test_job_id"]), at=stamp)
            if moved:
                self.db.audit(connection, actor="controller", event_type={"DONE": "SERVICE_RESTART_DONE", "KEPT_HELD": "SERVICE_RESTART_KEPT_HELD", "CANCELED": "SERVICE_RESTART_CANCELED"}[state],
                              reason=words[:300], controller_version=__version__, policy_version=POLICY_VERSION,
                              details={"restart_id": row["restart_id"], "machine_id": row["machine_id"], "service": row["service_name"], "endpoint": row["endpoint_name"]},
                              correlation={"machine_id": row["machine_id"], "outcome_class": "SUCCEEDED" if state == "DONE" else "DEFERRED" if state == "CANCELED" else "FAILED"})
        self._refresh_machine_capabilities(str(row["machine_id"]), force=True)       # the hold ends (DONE, CANCELED) or stays (KEPT_HELD)

    def _advance_restart(self, row: Any, outcome: dict[str, list[str]]) -> None:
        state, restart_id, machine_id = row["state"], row["restart_id"], str(row["machine_id"])
        identity = self.db.query("SELECT * FROM machine_identities WHERE machine_id=?", (machine_id,))
        if not identity or identity[0]["state"] != "APPROVED":
            if state == "WAITING":
                self._finish_restart(row, "CANCELED", f"{machine_id} is not approved any more, so nothing was sent to it")
                outcome["canceled"].append(restart_id)
            else:
                self._finish_restart(row, "KEPT_HELD", f"{machine_id} is not approved any more; the endpoint stays held. Decide what to do with the machine, then ask for a restart again if it is still wanted")
                outcome["held"].append(restart_id)
            return
        if state == "WAITING":
            self._advance_waiting(row, identity[0], outcome)
        elif state == "COMMANDED":
            self._advance_commanded(row, outcome)
        elif state == "RESTARTED":
            self._advance_restarted(row, identity[0], outcome)
        else:
            self._advance_testing(row, outcome)

    def _advance_waiting(self, row: Any, identity: Any, outcome: dict[str, list[str]]) -> None:
        machine_id, endpoint = str(row["machine_id"]), str(row["endpoint_name"])
        # the four gates again, just before anything is sent: the switch, the declaration and the machine's own file must all still say yes
        gone = None
        if not self.service_restarts_enabled():
            gone = "restarting model services was switched off"
        elif self.declared_service(machine_id, str(row["service_name"])) is None:
            gone = "the service is no longer declared"
        elif self._worker_lists(machine_id, str(row["service_name"]), endpoint) is None:
            gone = "the machine's own list no longer allows it"
        if gone is not None:
            self._finish_restart(row, "CANCELED", f"{gone} before anything was sent to the machine, so nothing was restarted and the endpoint is released")
            outcome["canceled"].append(row["restart_id"])
            return
        running = self._using_the_endpoint(machine_id, endpoint)
        if running and row["now_requested"] and row["interrupted_json"] == "[]":
            self._interrupt_running(row, running)
            self._update_restart(row["restart_id"], words=f"stopping {len(running)} running step{'s' if len(running) != 1 else ''} on the service, as an administrator chose")
            running = self._using_the_endpoint(machine_id, endpoint)
        if running:
            self._update_restart(row["restart_id"], words=f"waiting for {len(running)} running step{'s' if len(running) != 1 else ''} on the service to finish ({', '.join(str(item['job_id'])[:24] for item in running[:3])})")
            return
        stamp = _iso(_now())
        with self.db.transaction() as connection:
            cursor = connection.execute("INSERT INTO machine_commands(machine_id,command,service_name,restart_id,force_now,issued_at,issued_by) VALUES(?,?,?,?,?,?,?)",
                                        (machine_id, "restart-service", row["service_name"], row["restart_id"], int(row["now_requested"]), stamp, str(row["requested_by"])[:128]))
            connection.execute("UPDATE service_restarts SET state='COMMANDED',command_id=?,commanded_at=?,words=? WHERE restart_id=? AND state='WAITING'",
                               (int(cursor.lastrowid), stamp, "the machine was asked to restart the service; waiting for it to report", row["restart_id"]))
            self.db.audit(connection, actor="controller", event_type="SERVICE_RESTART_COMMANDED", reason="the machine was asked to restart a model service", controller_version=__version__,
                          policy_version=POLICY_VERSION, details={"restart_id": row["restart_id"], "machine_id": machine_id, "service": row["service_name"], "command_id": int(cursor.lastrowid)},
                          correlation={"machine_id": machine_id, "outcome_class": "SUCCEEDED"})
        outcome["commanded"].append(row["restart_id"])

    def _interrupt_running(self, row: Any, running: list[Any]) -> None:
        """An administrator's \"restart now\": the steps on the service are stopped as an interrupt stops them and started again; a test job on the service is canceled."""
        interrupted: list[str] = []
        for job in running:
            try:
                if job["kind"] == "STEP" and job["task_id"]:
                    try:
                        self.interrupt_task(str(job["task_id"]))
                    except ConductorError as exc:
                        if type(exc).__name__ != "InterruptPending":
                            raise
                    interrupted.append(str(job["task_id"]))
                    try:
                        self.review_task(str(job["task_id"]), "retry", "Started again because a model service was restarted", actor="controller")
                    except ConductorError:
                        pass            # (the step is stalled and retryable; a person or the owed-retry path starts it)
                elif job["state"] in ("OFFERED", "GRANTED", "ACCEPTED"):
                    adapter = self.machine_adapter
                    if adapter is not None:
                        adapter.request_stop(str(row["machine_id"]), runner_id=str(job["runner_id"]), dispatch_id=str(job["dispatch_id"]), kind="cancel")
            except Exception as exc:  # noqa: BLE001
                self.record_row_fault("restart_now.interrupt", {"job_id": job["job_id"]}, exc)
        self._update_restart(row["restart_id"], interrupted_json=json.dumps(interrupted or ["none"]))
        with self.db.transaction() as connection:
            self.db.audit(connection, actor="controller", event_type="SERVICE_RESTART_NOW", reason="an administrator chose to restart now; the running steps on the service were interrupted",
                          controller_version=__version__, policy_version=POLICY_VERSION,
                          details={"restart_id": row["restart_id"], "machine_id": row["machine_id"], "service": row["service_name"], "tasks": interrupted[:20]},
                          correlation={"machine_id": str(row["machine_id"]), "outcome_class": "DEFERRED"})

    def _advance_commanded(self, row: Any, outcome: dict[str, list[str]]) -> None:
        command = self.db.query("SELECT * FROM machine_commands WHERE command_id=?", (row["command_id"],))
        if not command:
            return
        if command[0]["result_at"] is None:
            if datetime.fromisoformat(row["commanded_at"]) < _now() - timedelta(seconds=COMMAND_PATIENCE_SECONDS):
                self._finish_restart(row, "KEPT_HELD", "the machine did not answer the restart command in ten minutes, and it may or may not have run it; the endpoint stays held. Check the machine, then ask again")
                outcome["held"].append(row["restart_id"])
            return
        result = json.loads(command[0]["result_json"] or "{}")
        detail = str(result.get("detail") or "")[:200]
        if result.get("outcome") == "refused":
            self._finish_restart(row, "CANCELED", f"the machine refused and ran nothing ({detail}); the endpoint is released")
            outcome["canceled"].append(row["restart_id"])
        elif result.get("outcome") == "restarted":
            self._update_restart(row["restart_id"], state="RESTARTED", result_json=json.dumps(result, sort_keys=True)[:4000], result_at=command[0]["result_at"],
                                 words="the machine restarted the service; waiting for its next report to show the endpoint healthy with the same model")
            outcome["restarted"].append(row["restart_id"])
        else:
            self._finish_restart(row, "KEPT_HELD", f"the restart did not work ({detail or 'the machine said it failed'}); the endpoint stays held. Fix the service on the machine, then ask for a restart again")
            outcome["held"].append(row["restart_id"])

    def _advance_restarted(self, row: Any, identity: Any, outcome: dict[str, list[str]]) -> None:
        if identity["last_report_at"] is None or identity["last_report_at"] <= row["result_at"]:
            if datetime.fromisoformat(row["result_at"]) < _now() - timedelta(seconds=VERIFY_PATIENCE_SECONDS):
                self._finish_restart(row, "KEPT_HELD", "the machine sent no report after the restart in five minutes, so the endpoint stays held. Check the machine's worker")
                outcome["held"].append(row["restart_id"])
            return
        endpoint = next((item for item in json.loads(identity["endpoints_json"] or "[]") if item.get("name") == row["endpoint_name"]), None)
        if endpoint is None:
            self._finish_restart(row, "KEPT_HELD", f"the machine's report no longer lists the endpoint {row['endpoint_name']}, so it stays held")
            outcome["held"].append(row["restart_id"])
            return
        if row["identity_before"] is None:
            self._finish_restart(row, "KEPT_HELD", "the model the endpoint served before the restart was not recorded, so the controller cannot check that the same model came back, and the endpoint stays held. "
                                                    "Qualify the endpoint again if its model is right, then ask for a restart again")
            outcome["held"].append(row["restart_id"])
            return
        if str(endpoint.get("model_identity")) != str(row["identity_before"]):
            self._finish_restart(row, "KEPT_HELD", f"after the restart the endpoint reports the model {str(endpoint.get('model_identity'))[:100]!r}, not {str(row['identity_before'])[:100]!r} that was qualified there, "
                                                    "so it stays held. A different model needs its own qualification; put the right model back, then ask for a restart again")
            outcome["held"].append(row["restart_id"])
            return
        if not endpoint.get("healthy"):
            if datetime.fromisoformat(row["result_at"]) < _now() - timedelta(seconds=VERIFY_PATIENCE_SECONDS):
                self._finish_restart(row, "KEPT_HELD", "the endpoint was still not healthy five minutes after the restart, so it stays held. Fix the model server on the machine, then ask for a restart again")
                outcome["held"].append(row["restart_id"])
            else:
                self._update_restart(row["restart_id"], words="the restart worked; waiting for the endpoint to report healthy")
            return
        from .machine_test import MachineTest, MachineTestError
        try:
            job_id = MachineTest(self).begin(str(row["machine_id"]), endpoint=str(row["endpoint_name"]))
        except MachineTestError as exc:
            self._finish_restart(row, "KEPT_HELD", f"the same model came back healthy, but its test job could not be made ({str(exc)[:200]}), so the endpoint stays held")
            outcome["held"].append(row["restart_id"])
            return
        self._update_restart(row["restart_id"], state="TESTING", test_job_id=job_id, words="the same model is back and healthy; its test job is running")
        outcome["testing"].append(row["restart_id"])

    def _advance_testing(self, row: Any, outcome: dict[str, list[str]]) -> None:
        from .machine_test import MachineTest
        jobs = self.db.query("SELECT * FROM worker_jobs WHERE job_id=?", (row["test_job_id"],))
        if not jobs:
            self._finish_restart(row, "KEPT_HELD", "the test job disappeared, so the endpoint stays held")
            outcome["held"].append(row["restart_id"])
            return
        verdict = MachineTest(self).retest_verdict(jobs[0])
        if verdict is None:
            return
        if verdict["passed"]:
            self._finish_restart(row, "DONE", "the service was restarted, the same model came back healthy and its test job passed; the endpoint gets work again")
            outcome["done"].append(row["restart_id"])
        else:
            reasons = "; ".join(item["detail"] for item in verdict["checks"] if not item.get("ok"))[:200]
            self._finish_restart(row, "KEPT_HELD", f"the service came back, but its test job did not pass ({reasons}); the endpoint stays held. Fix the cause, then ask for a restart again")
            outcome["held"].append(row["restart_id"])
