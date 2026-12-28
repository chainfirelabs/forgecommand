"""The Admin page's Machines section (Stage 18a, D-037, D-043, D-044).

A mixin of ``AdminService``: the view the page shows (enrollment codes and enrolled machines) and the admin changes behind it: create and revoke a one-time enrollment code,
revoke a machine, and declare a lost machine's work abandoned.  Approving or refusing a quarantined machine is not an admin-only change (an operator may do it), so it is the
ordinary ``machine.approve`` and ``machine.refuse`` intents.

A new code is shown once: the call that creates it returns it to that caller only (the intent pipeline never stores, audits or replays it), and only a digest of its secret is kept.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

from .admin_errors import AdminError, AdminInvalid
from .errors import ConductorError
from .enrollment import DEFAULT_CODE_SECONDS, MAX_CODE_SECONDS, MIN_CODE_SECONDS, Enrollment, EnrollmentError
from .machine_ca import MachineAuthority, database_has_issued, MachineAuthorityError, check_machine_id

RELEASE_INTENT = "admin.machines.release_retained_folder"      # PX-R8 S5 (ECO-D-146): the audited release of one RETAINED worker folder
FORGET_INTENT = "admin.machines.forget_projects"      # PX-11 W3 (D9 r1): ask one machine to forget its cached project copies (all, or listed repositories); it only removes, so no step-up
OPTIN_SET_INTENT = "admin.machines.set_process_group_optin"      # PX-R9 S1 (ECO-D-148): allow one worker identity to run on process-group identity (it stays unqualified)
OPTIN_REVOKE_INTENT = "admin.machines.revoke_process_group_optin"
OPTIN_INTENTS = (OPTIN_SET_INTENT, OPTIN_REVOKE_INTENT)
CLEAR_SKILLS_INTENT = "admin.machines.clear_skills_flag"      # RC-S3b: an administrator clears the flag two skills mismatches in a row set on one machine
CLEAR_FOLDERS_INTENT = "admin.machines.clear_folders_flag"      # RC-F3d: an administrator clears the flag two folder mismatches in a row set on one machine
REMOVE_COPY_INTENT = "admin.machines.remove_folder_copy"      # RC-F2b: ask a machine to remove one held copy of a shared folder
WRITE_OFF_INTENT = "admin.machines.write_off_folder_copy"      # RC-F2b: accept that a copy no machine confirmed gone may still be there
COPY_INTENTS = (REMOVE_COPY_INTENT, WRITE_OFF_INTENT)
MACHINE_INTENTS = ("admin.machines.create_code", "admin.machines.revoke_code", "admin.machines.revoke", "admin.machines.abandon", RELEASE_INTENT, FORGET_INTENT, *OPTIN_INTENTS, CLEAR_SKILLS_INTENT, *COPY_INTENTS, CLEAR_FOLDERS_INTENT)
CERTIFICATE_INTENTS = ("admin.certificates.renew", "admin.certificates.replace")
MACHINE_PARAMS = {
    "admin.machines.create_code": {"ttl_seconds"}, "admin.machines.revoke_code": {"reason"}, "admin.machines.revoke": {"reason"}, "admin.machines.abandon": {"reason"},
}
# The code is given on standard input (--code -): it never appears in the machine's process list.  printf is a shell builtin, so the code is not in an argument list there either.
WORKER_COMMAND = "printf '%s' '{code}' | forgecommand-worker enroll --controller {address} --code -"
PLACEHOLDER_ADDRESS = "worker.example.test:PORT"
# P10-03: what the page says when this controller is not listening for machines, so a code would reach nothing.
NO_LISTENER = ("This controller is not listening for machines (its worker listener is off), so a machine could not use a code to reach it. Turn the listener on first: "
               "on the workstation, forgecommand setup worker-listener --model-host IP --plan, then --confirm with the digest it prints; in a container install, the worker-listener "
               "Compose overlay (sh deploy/compose/settings.sh plan --overlay worker-listener --worker-address ADDRESS); in a Kubernetes install, workerListener in the chart's values. "
               "Then create the code.")
_TOKEN = re.compile(r"^[a-z0-9]{6}$")
_MAX_MACHINES = 50
_MAX_CODES = 30


def worker_command(code: str = "CODE", address: str | None = None) -> str:
    """The command a person runs on the machine: with an address of this controller's running worker listener when one is known (P10-03), else a placeholder."""
    return WORKER_COMMAND.format(code=code, address=address or PLACEHOLDER_ADDRESS)


def _view(title: str, changes: list[str], *, warnings: list[str] | None = None, blocked: str | None = None, confirm: str = "Confirm") -> dict[str, Any]:
    return {"title": title, "changes": changes, "warnings": list(warnings or []), "blocked": blocked, "ends_your_session": False, "confirm_label": confirm}


def _health(state: str, last_contact_at: str | None, now: datetime) -> tuple[str, str]:
    """(label, words) for how a machine is doing, from the controller's own record of when it last heard from it.  P10-04: connected or disconnected by the Agent Map's own rule
    (``agent_map.DISCONNECTED_AFTER_SECONDS``, the same bound and the same tolerant time reading), so the two pages never disagree; how long it has been silent is extra words."""
    from .agent_map import CLOCK_SKEW_SECONDS, DISCONNECTED_AFTER_SECONDS, _stamp
    if state in ("REFUSED", "REVOKED"):
        return state.lower(), f"This machine is {state.lower()} and cannot connect."
    if not last_contact_at:
        return "never", "The controller has never heard from this machine."
    contact = _stamp(last_contact_at)
    if contact is None:
        return "unknown", "The controller's record of when it last heard from this machine cannot be read, so it cannot tell whether the machine is there."
    seconds = (now - contact).total_seconds()
    if seconds < -CLOCK_SKEW_SECONDS:
        return "unknown", "The time the controller last heard from this machine is later than now, so it cannot tell whether the machine is there. Check this computer's clock."
    if seconds <= DISCONNECTED_AFTER_SECONDS:
        return "connected", "Connected."
    minutes = int(seconds // 60)
    silent = f"{minutes} minute{'s' if minutes != 1 else ''}" if minutes < 120 else f"{int(minutes // 60)} hours"
    return "disconnected", f"Disconnected: the controller has not heard from this machine for {silent}."


class AdminMachineSections:
    """Mixed into ``AdminService``; expects ``self.db``, ``self._clock`` and ``self._projects``."""

    machine_controller: Callable[[], Any] | None = None    # IntentService installs the provider of the Controller (revoking and abandoning go through its methods)

    def _enrollment(self) -> Enrollment:
        controller = self.machine_controller() if self.machine_controller else None
        if controller is not None:
            return controller.enrollment
        return Enrollment(self.db, MachineAuthority(Path(self.db.path).parent, has_issued=database_has_issued(self.db)), clock=self._clock)

    def _listener_addresses(self) -> tuple[str, ...] | None:
        """P10-03: the addresses of this controller's running worker listener (``serve`` records them), an empty tuple when it runs none, or None when that is not known here."""
        try:
            controller = self.machine_controller() if self.machine_controller else None
        except (ConductorError, OSError, ValueError):
            return None
        found = getattr(controller, "worker_listener_addresses", None)
        return tuple(str(item) for item in found) if isinstance(found, (tuple, list)) else None

    def _listener_view(self, code: str) -> dict[str, Any]:
        addresses = self._listener_addresses()
        if addresses is None:
            return {"state": "unknown", "addresses": [], "commands": [], "command": worker_command(code),
                    "words": f"Replace {PLACEHOLDER_ADDRESS} with the address of this controller's worker listener."}
        if not addresses:
            return {"state": "off", "addresses": [], "commands": [], "command": None, "words": NO_LISTENER}
        commands = [{"address": address, "command": worker_command(code, address)} for address in addresses]
        words = (f"The command reaches this controller at {addresses[0]}." if len(addresses) == 1 else
                 f"This controller's worker listener answers to {len(addresses)} addresses. Use the one the machine reaches the controller by.")
        return {"state": "running", "addresses": list(addresses), "commands": commands, "command": commands[0]["command"], "words": words}

    def _machine_controller(self) -> Any:
        controller = self.machine_controller() if self.machine_controller else None
        if controller is None:
            raise AdminError("The controller is not running in this process, so machines cannot be changed from here. Use the machine commands at the workstation. Nothing was changed.")
        return controller

    def machine_intents(self, intent_class: Any) -> list[Any]:
        from functools import partial
        return [intent_class(name, partial(self._v_machine, name=name), partial(self._f_machine, name=name), partial(self._p_machine, name=name), partial(self._x_machine, name=name))
                for name in MACHINE_INTENTS if name not in (RELEASE_INTENT, FORGET_INTENT, CLEAR_SKILLS_INTENT, CLEAR_FOLDERS_INTENT) and name not in OPTIN_INTENTS and name not in COPY_INTENTS] + [intent_class(RELEASE_INTENT, self._v_release, self._f_release, self._p_release, self._x_release),
                intent_class(REMOVE_COPY_INTENT, self._v_remove_copy, self._f_remove_copy, self._p_remove_copy, self._x_remove_copy),
                intent_class(WRITE_OFF_INTENT, self._v_write_off, self._f_write_off, self._p_write_off, self._x_write_off),
                intent_class(FORGET_INTENT, self._v_forget, self._f_forget, self._p_forget, self._x_forget),
                intent_class(CLEAR_SKILLS_INTENT, self._v_clear_skills, self._f_clear_skills, self._p_clear_skills, self._x_clear_skills),
                intent_class(CLEAR_FOLDERS_INTENT, self._v_clear_folders, self._f_clear_folders, self._p_clear_folders, self._x_clear_folders)] + [
                intent_class(name, partial(self._v_optin, name=name), partial(self._f_optin, name=name), partial(self._p_optin, name=name), partial(self._x_optin, name=name)) for name in OPTIN_INTENTS]

    def certificate_intents(self, intent_class: Any) -> list[Any]:
        """SOL-MAX H-05 h05g2a and h05g2b: renewing a controller-issued certificate, and replacing a model server's pin from a fingerprint, from the Admin page: the same plan and
        confirm as ``forgecommand certificates renew`` and ``certificates replace``."""
        renew = intent_class("admin.certificates.renew", self._v_certificate, self._f_certificate, self._p_certificate, self._x_certificate)
        replace = intent_class("admin.certificates.replace", self._v_replace, self._f_replace, self._p_replace, self._x_replace, self._prepare_certificate_replace)
        return [renew, replace]

    # ================================================================================================= the page's data
    def machines_overview(self, principal: Any = None) -> dict[str, Any]:
        try:
            enrollment = self._enrollment()
            now = self._clock()
            codes = enrollment.list_codes()[:_MAX_CODES]
            machines = []
            for summary in enrollment.machines()[:_MAX_MACHINES]:
                detail = enrollment.machine(summary["machine_id"])
                health, words = _health(summary["state"], summary["last_contact_at"], now)
                jobs = [item for item in detail["jobs"] if item["state"] in ("GRANTED", "ACCEPTED")]
                machines.append({**summary, "health": health, "health_words": words, "facts": detail["facts"], "self_test": detail["self_test"], "endpoints": detail["endpoints"],
                                 "approval": detail["approval"], "qualification_evidence": detail["qualification_evidence"], "running": jobs,
                                 "events": detail["events"][:6], "space_guard": self._space_guard_of(summary["machine_id"]), "retained_releases": self._retained_releases_of(summary["machine_id"]),
                                 "process_group_optin": self._optin_of(summary["machine_id"]), "project_copies": self._project_copies_of(summary["machine_id"]),
                                 "folder_copies": self._folder_copies_of(summary["machine_id"], detail["facts"], health)})
            clusters = self._clusters_overview()
            ssh_machines = self._ssh_overview()
            for group, key in ((machines, "machine_id"), (clusters, "cluster_id"), (ssh_machines, "machine_id")):
                for item in group:
                    item.update(self._reach_of(item.get(key)))
            services = self._services_overview()
            listener = self._listener_view("<code>")
        except (EnrollmentError, MachineAuthorityError, json.JSONDecodeError, ValueError) as exc:
            return {"readable": False, "problem": str(exc), "codes": [], "machines": [], "clusters": [], "ssh_machines": [], "services": {"enabled": False, "services": []}}
        return {
            "readable": True, "problem": None, "codes": codes, "machines": machines, "clusters": clusters, "ssh_machines": ssh_machines, "services": services, "repositories": self._projects(), "trust_zones": ["restricted", "managed"],
            "trust_words": {"restricted": "Restricted: works on the repositories you choose, without the request's documents.",
                            "managed": "Managed: a machine you control; it is also given a request's documents. Only an administrator can choose this.",
                            "untrusted": "Untrusted (LOWER TRUST: no user namespace): for a cluster whose pods cannot have their own user namespace, so its agents run without the worker's sandbox. "
                                         "Only an administrator can choose this; no documents reach it."},
            "default_code_seconds": DEFAULT_CODE_SECONDS, "worker_command": listener["command"] or "", "worker_listener": listener,
            "words": ("A machine joins with a one-time code. It starts quarantined: you can see it, but it gets no work until an administrator or an operator approves it and its small "
                      "test job passes. Revoking a machine takes its access away at once."),
        }

    def _retained_releases_of(self, machine_id: str) -> list[dict[str, Any]]:
        """PX-R8 S5, PX-R9 S3: the latest release request for each RETAINED folder of the machine and where it stands (sent, expired, or the machine's final answer).  An ``accepted`` answer
        shows as released once the machine's own report lists the release with that command id (the command is still sent until the final answer arrives)."""
        try:
            from .retained_release import RetainedReleases
            shown = RetainedReleases(self.db, clock=self._clock).recent(machine_id)
        except Exception:  # noqa: BLE001 - the page shows the machine without it
            return []
        done = {item.get("command_id") for item in ((self._space_guard_of(machine_id) or {}).get("released") or []) if isinstance(item, dict)}
        return [{**item, "state": "released"} if item["state"] == "sent" and item.get("accepted") and item["command_id"] in done else item for item in shown]

    def _project_copies_of(self, machine_id: str) -> dict[str, Any]:
        """PX-11 W3 (D9 r1): the machine's project copies as the page shows them: the last list the machine reported (after its last forget answer, else its fresh cache inventory) and the latest
        forget requests with where they stand."""
        try:
            from .project_forget import ProjectForgets
            controller = self.machine_controller() if self.machine_controller else None
            forgets = ProjectForgets(self.db, clock=self._clock, project_cache=getattr(controller, "project_cache", None))
            last = forgets.last_report(machine_id)
            recent = forgets.recent(machine_id)
        except Exception:  # noqa: BLE001 - the page shows the machine without it
            return {"last_report": None, "requests": [], "reported_now": None}
        reported_now = None
        try:
            controller = self.machine_controller() if self.machine_controller else None
            cache = getattr(controller, "project_cache", None)
            inventory = cache.fresh_inventory(machine_id) if cache is not None else None
            if inventory is not None:
                reported_now = sorted(str(item.get("repository_id")) for item in inventory.get("projects") or [] if isinstance(item, dict))
        except Exception:  # noqa: BLE001
            reported_now = None
        return {"last_report": last, "requests": recent, "reported_now": reported_now}

    def _optin_of(self, machine_id: str) -> dict[str, Any] | None:
        """PX-R9 S1: the process-group opt-in as the card shows it (never qualification evidence; see ``process_group_optin``)."""
        try:
            from .process_group_optin import ProcessGroupOptIns
            return ProcessGroupOptIns(self.db, clock=self._clock).shown(machine_id, self._space_guard_of(machine_id))
        except Exception:  # noqa: BLE001 - the page shows the machine without it
            return None

    def _space_guard_of(self, machine_id: str) -> dict[str, Any] | None:
        """P3 (ECO-D-138): what the machine's last report said of its space guard (pressure, DEGRADED, released kept folders), while fresh; None when nothing was said or it is unknown."""
        try:
            controller = self.machine_controller() if self.machine_controller else None
            cache = getattr(controller, "project_cache", None)
            return cache.space_report(machine_id) if cache is not None else None
        except Exception:  # noqa: BLE001 - the page shows the machine without it
            return None

    # ================================================================================================= releasing a RETAINED worker folder (PX-R8 S5, ECO-D-145, ECO-D-146)
    def _v_release(self, target: str, params: dict[str, Any]) -> None:
        from .retained_release import JOB_ID, MAX_REASON, RETENTION_ID
        extra = sorted(set(params) - {"job_id", "retention_id", "reason", "actor"})
        if extra:
            old = " A folder is named by its retention_id now (retained_at is the old protocol)." if "retained_at" in extra else ""
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. Allowed: job_id, retention_id, reason.{old}")
        try:
            check_machine_id(target)
        except MachineAuthorityError as exc:
            raise AdminInvalid(str(exc)) from None
        job_id, retention_id, reason = params.get("job_id"), params.get("retention_id"), params.get("reason")
        if not isinstance(job_id, str) or not JOB_ID.fullmatch(job_id):
            raise AdminInvalid("params.job_id is the folder's job id, as the machine's card lists it.")
        if not isinstance(retention_id, str) or not RETENTION_ID.fullmatch(retention_id):
            raise AdminInvalid("params.retention_id is the folder's retention id (32 lower-case hex characters), as the machine reports it.")
        if reason is not None and (not isinstance(reason, str) or len(reason) > MAX_REASON):
            raise AdminInvalid(f"reason must be short text of at most {MAX_REASON} characters.")

    def _release_state(self, machine_id: str, params: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        """(the machine's latest fresh RETAINED entry for the folder or None, the plain refusal or None)."""
        from .retained_release import RetainedReleases, refusal_for, retained_entry
        report = self._space_guard_of(machine_id)
        job_id, retention_id = str(params.get("job_id")), params.get("retention_id")
        entry = retained_entry(report, job_id, retention_id) if isinstance(retention_id, str) else None
        problem = refusal_for(report, job_id, retention_id) if isinstance(retention_id, str) else "retention_id is missing."
        if problem is None and self._identity_row(machine_id) is None:
            problem = f"No machine called {machine_id} has enrolled. Nothing was changed."
        if problem is None:
            waiting = [item for item in RetainedReleases(self.db, clock=self._clock).pending(machine_id) if item["job_id"] == job_id]
            if waiting:
                problem = f"A release of {job_id[:60]} is already waiting for the machine (asked by {waiting[0]['requested_by']}). Wait for its answer. Nothing was changed."
        return entry, problem

    def _f_release(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        entry, problem = self._release_state(target, params)
        return {"machine_id": target, "job_id": params.get("job_id"), "retention_id": params.get("retention_id"), "group": (entry or {}).get("group"),
                "releasable": (entry or {}).get("releasable"), "refused": problem}

    def _p_release(self, target: str, params: dict[str, Any], _principal: Any) -> dict[str, Any]:
        from .retained_release import LIMITATION_L1
        entry, problem = self._release_state(target, params)
        job_id = str(params.get("job_id"))
        changes = [f"On {target}: the RETAINED folder {job_id[:60]} → deleted by the machine (only that one folder)."]
        warnings = ["A release deletes only that folder. It does not reopen admission, does not replace the command-line space-guard-reset, and does not clear uncertain process identity.",
                    "The machine checks again before it deletes, and refuses while the job group has live processes or cannot be read. What it answers is shown on the card.",
                    "A request the machine does not answer within an hour expires: it is recorded, no longer sent, and you may ask again.",
                    LIMITATION_L1]
        if entry and entry.get("reason"):
            warnings.append(f"Why it was retained: {str(entry['reason'])[:200]}")
        return _view(f"Release the RETAINED folder {job_id[:60]} on {target}", changes, warnings=warnings, blocked=problem, confirm="Release the folder")

    def _x_release(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from .retained_release import ReleaseRefused, RetainedReleases
        job_id, retention_id = str(params.get("job_id")), params.get("retention_id")
        try:
            made = RetainedReleases(self.db, clock=self._clock).request(target, job_id, retention_id, requested_by=principal.principal_id, reason=str(params.get("reason") or ""), report=self._space_guard_of(target))
        except ReleaseRefused as exc:
            raise AdminError(str(exc)) from None
        return {**made, "state": "sent", "words": "The machine was asked to delete the folder; it answers in its next report. Nothing is deleted until it does."}

    # ================================================================================================= folder copies on a machine (RC-F2b, contract items 8 and 9)
    def _folder_copies_of(self, machine_id: str, facts: Any, health: str) -> dict[str, Any]:
        """The copies of shared folders the controller sent this machine and has not seen removed: each with its grant's name, files, size, storage and state, what was asked of the
        machine, and whether the card may ask for its removal or write it off.  ``held`` is a copy no confirmation reached (state UNCONFIRMED); the others are in use or just ended."""
        from . import folder_snapshot
        from .folder_copy_removal import REMOVABLE, FolderCopyRemovals
        storage = facts.get("snapshot_storage") if isinstance(facts, dict) and facts.get("snapshot_storage") in ("memory", "disk") else None
        swap = facts.get("swap_encrypted") if isinstance(facts, dict) and facts.get("swap_encrypted") in ("yes", "no") else "unknown"      # (RC-F2h: a worker that sends none reads as unknown)
        try:
            asked = {(item["job_id"], item["manifest_digest"]): item for item in FolderCopyRemovals(self.db, clock=self._clock).recent(machine_id)}
            with self.db.transaction(immediate=False) as connection:
                found = [item for item in folder_snapshot.copies_for(connection, machine_id) if item["state"] in ("SENT", "UNCONFIRMED")]
                names = {str(row[0]): row[1] for row in connection.execute("SELECT grant_id,name FROM project_path_grants").fetchall()}
        except Exception:  # noqa: BLE001 - the page shows the machine without it
            return {"snapshot_storage": storage, "swap_encrypted": swap, "copies": []}
        copies = []
        for item in found[-50:]:
            removal = asked.get((item["job_id"], item["manifest_digest"]))
            waiting = removal is not None and removal["state"] == "sent"
            copies.append({"grant_id": item["grant_id"], "grant_name": names.get(item["grant_id"]) or "a shared folder", "job_id": item["job_id"], "manifest_digest": item["manifest_digest"],
                           "state": item["state"], "held": item["state"] == "UNCONFIRMED", "files": item["files"], "bytes": item["bytes"], "storage": item["storage"],
                           "storage_expected": item["storage_expected"], "storage_differs": item["storage_differs"], "removal": removal,
                           "can_remove": item["state"] in REMOVABLE and health == "connected" and not waiting, "can_write_off": item["state"] == "UNCONFIRMED"})
            if isinstance(item.get("present"), bool):
                copies[-1]["present"] = item["present"]
            if item.get("reported_state") in ("live", "held", "removing"):
                copies[-1]["reported_state"] = item["reported_state"]
        return {"snapshot_storage": storage, "swap_encrypted": swap, "copies": copies}

    def _copy_params(self, target: str, params: dict[str, Any], *, reason_required: bool) -> None:
        from .folder_copy_removal import DIGEST, JOB_ID, MAX_REASON
        extra = sorted(set(params) - {"job_id", "manifest_digest", "reason", "actor"})
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. Allowed: job_id, manifest_digest, reason.")
        try:
            check_machine_id(target)
        except MachineAuthorityError as exc:
            raise AdminInvalid(str(exc)) from None
        if not isinstance(params.get("job_id"), str) or not JOB_ID.fullmatch(params["job_id"]):
            raise AdminInvalid("params.job_id is the copy's job id, as the machine's card lists it.")
        if not isinstance(params.get("manifest_digest"), str) or not DIGEST.fullmatch(params["manifest_digest"]):
            raise AdminInvalid("params.manifest_digest is the copy's digest (64 lower-case hex characters), as the machine's card lists it.")
        reason = params.get("reason")
        if reason is not None and (not isinstance(reason, str) or len(reason) > MAX_REASON):
            raise AdminInvalid(f"reason must be short text of at most {MAX_REASON} characters.")
        if reason_required and (not isinstance(reason, str) or not reason.strip()):
            raise AdminInvalid(f"params.reason is required: short text of 1 to {MAX_REASON} characters saying why the copy may be written off.")

    def _copy_problem(self, machine_id: str, params: dict[str, Any], *, remove: bool) -> str | None:
        from .folder_copy_removal import FolderCopyRemovals
        if self._identity_row(machine_id) is None:
            return f"No machine called {machine_id} has enrolled. Nothing was changed."
        job_id, digest = str(params.get("job_id")), str(params.get("manifest_digest"))
        if remove:
            return FolderCopyRemovals(self.db, clock=self._clock).problem_for(machine_id, job_id, digest)
        found = self._copy_of(machine_id, job_id, digest)
        if found is None or found["state"] != "UNCONFIRMED":
            return "Only a copy no machine confirmed gone can be written off. Nothing was changed."
        return None

    def _copy_of(self, machine_id: str, job_id: str, digest: str) -> dict[str, Any] | None:
        from . import folder_snapshot
        with self.db.transaction(immediate=False) as connection:
            return next((item for item in folder_snapshot.copies_for(connection, machine_id) if item["job_id"] == job_id and item["manifest_digest"] == digest), None)

    def _v_remove_copy(self, target: str, params: dict[str, Any]) -> None:
        self._copy_params(target, params, reason_required=False)

    def _f_remove_copy(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return {"machine_id": target, "job_id": params.get("job_id"), "manifest_digest": params.get("manifest_digest"), "refused": self._copy_problem(target, params, remove=True)}

    def _p_remove_copy(self, target: str, params: dict[str, Any], _principal: Any) -> dict[str, Any]:
        job_id = str(params.get("job_id"))
        changes = [f"On {target}: the copy of a shared folder for {job_id[:60]} → removed by the machine (only that copy)."]
        warnings = ["The machine checks again before it removes anything, and refuses while the job's processes may still be running. What it answers is shown on the card.",
                    "A request the machine does not answer within an hour expires: it is recorded, no longer sent, and you may ask again."]
        return _view(f"Remove the folder copy for {job_id[:60]} on {target}", changes, warnings=warnings, blocked=self._copy_problem(target, params, remove=True), confirm="Remove the copy")

    def _x_remove_copy(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from .folder_copy_removal import FolderCopyRemovals, RemovalRefused
        try:
            made = FolderCopyRemovals(self.db, clock=self._clock).request(target, str(params.get("job_id")), str(params.get("manifest_digest")), requested_by=principal.principal_id,
                                                                         reason=str(params.get("reason") or ""), is_admin=True)
        except RemovalRefused as exc:
            raise AdminError(str(exc)) from None
        return {**made, "state": "sent", "words": "The machine was asked to remove the copy; it answers in its next report. Nothing is removed until it does."}

    def _v_write_off(self, target: str, params: dict[str, Any]) -> None:
        self._copy_params(target, params, reason_required=True)

    def _f_write_off(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return {"machine_id": target, "job_id": params.get("job_id"), "manifest_digest": params.get("manifest_digest"), "refused": self._copy_problem(target, params, remove=False)}

    def _p_write_off(self, target: str, params: dict[str, Any], _principal: Any) -> dict[str, Any]:
        job_id = str(params.get("job_id"))
        changes = [f"On {target}: the copy of a shared folder for {job_id[:60]} → written off. The reason is kept with your name."]
        warnings = ["Writing off does not remove anything. The copy may still be on the machine; the attention item closes and the record keeps the reason.",
                    "If the machine later confirms the copy gone, the record shows that too."]
        return _view(f"Write off the folder copy for {job_id[:60]} on {target}", changes, warnings=warnings, blocked=self._copy_problem(target, params, remove=False), confirm="Write off the copy")

    def _x_write_off(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from . import folder_snapshot
        found = self._copy_of(target, str(params.get("job_id")), str(params.get("manifest_digest")))
        problem = self._copy_problem(target, params, remove=False)
        if found is None or problem:
            raise AdminError(problem or "The controller sent no such copy to this machine. Nothing was changed.")
        key = {name: found[name] for name in ("grant_id", "job_id", "machine_id", "manifest_digest")}
        try:
            done = folder_snapshot.write_off_copy(self.db, key, actor=principal.principal_id, is_admin=True, reason=str(params.get("reason") or ""))
        except ConductorError as exc:
            raise AdminError(str(exc)) from None
        if not done:
            raise AdminError("That copy cannot be written off now (it is already removed or written off). Nothing was changed.")
        return {"machine_id": target, "job_id": key["job_id"], "manifest_digest": key["manifest_digest"], "state": "written_off", "words": "The copy was written off. The reason is in the audit trail."}

    # ================================================================================================= clearing a machine's skills flag (RC-S3b)
    def _v_clear_skills(self, target: str, params: dict[str, Any]) -> None:
        from .skills_flag import MAX_REASON
        extra = sorted(set(params) - {"reason", "actor"})
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. Allowed: reason.")
        try:
            check_machine_id(target)
        except MachineAuthorityError as exc:
            raise AdminInvalid(str(exc)) from None
        reason = params.get("reason")
        if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > MAX_REASON:
            raise AdminInvalid(f"params.reason is required: short text of 1 to {MAX_REASON} characters saying why the flag may be cleared.")

    def _clear_skills_problem(self, machine_id: str) -> str | None:
        from .skills_flag import NOT_FLAGGED_WORDS, is_flagged
        if self._identity_row(machine_id) is None:
            return f"No machine called {machine_id} has enrolled. Nothing was changed."
        return None if is_flagged(self.db, machine_id) else NOT_FLAGGED_WORDS.format(machine=machine_id)

    def _f_clear_skills(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        problem = self._clear_skills_problem(target)
        return {"machine_id": target, "flagged": problem is None, "reason": str(params.get("reason") or "").strip(), "refused": problem}

    def _p_clear_skills(self, target: str, params: dict[str, Any], _principal: Any) -> dict[str, Any]:
        changes = [f"On {target}: the skills flag → cleared, and the count of mismatches in a row goes back to 0. Steps that need skills may be sent to it again."]
        warnings = ["If the machine still cannot place the skills it is sent, two more mismatches in a row set the flag again.",
                    f"Who cleared it, when, and the reason are recorded in the history. Reason: {str(params.get('reason') or '').strip()[:300]}"]
        return _view(f"Clear the skills flag on {target}", changes, warnings=warnings, blocked=self._clear_skills_problem(target), confirm="Clear the flag")

    def _x_clear_skills(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from .skills_flag import ClearRefused, clear
        problem = self._clear_skills_problem(target)
        if problem is not None:
            raise AdminError(problem)
        try:
            made = clear(self.db, target, by=principal.principal_id, reason=str(params.get("reason") or ""), now=self._clock().astimezone(UTC).isoformat(timespec="seconds"))
        except ClearRefused as exc:
            raise AdminError(str(exc)) from None
        return {**made, "words": "The flag is cleared. Steps that need skills may be sent to this machine again."}

    # ================================================================================================= clearing a machine's folders flag (RC-F3d)
    def _v_clear_folders(self, target: str, params: dict[str, Any]) -> None:
        from .folders_flag import MAX_REASON
        extra = sorted(set(params) - {"reason", "actor"})
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. Allowed: reason.")
        try:
            check_machine_id(target)
        except MachineAuthorityError as exc:
            raise AdminInvalid(str(exc)) from None
        reason = params.get("reason")
        if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > MAX_REASON:
            raise AdminInvalid(f"params.reason is required: short text of 1 to {MAX_REASON} characters saying why the flag may be cleared.")

    def _clear_folders_problem(self, machine_id: str) -> str | None:
        from .folders_flag import NOT_FLAGGED_WORDS, is_flagged
        if self._identity_row(machine_id) is None:
            return f"No machine called {machine_id} has enrolled. Nothing was changed."
        return None if is_flagged(self.db, machine_id) else NOT_FLAGGED_WORDS.format(machine=machine_id)

    def _f_clear_folders(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        problem = self._clear_folders_problem(target)
        return {"machine_id": target, "flagged": problem is None, "reason": str(params.get("reason") or "").strip(), "refused": problem}

    def _p_clear_folders(self, target: str, params: dict[str, Any], _principal: Any) -> dict[str, Any]:
        changes = [f"On {target}: the folders flag → cleared, and the count of mismatches in a row goes back to 0. Steps that use shared folders may be sent to it again."]
        warnings = ["If copies sent to the machine still do not match their manifest, two more mismatches in a row set the flag again.",
                    f"Who cleared it, when, and the reason are recorded in the history. Reason: {str(params.get('reason') or '').strip()[:300]}"]
        return _view(f"Clear the folders flag on {target}", changes, warnings=warnings, blocked=self._clear_folders_problem(target), confirm="Clear the flag")

    def _x_clear_folders(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from .folders_flag import ClearRefused, clear
        problem = self._clear_folders_problem(target)
        if problem is not None:
            raise AdminError(problem)
        try:
            made = clear(self.db, target, by=principal.principal_id, reason=str(params.get("reason") or ""), now=self._clock().astimezone(UTC).isoformat(timespec="seconds"))
        except ClearRefused as exc:
            raise AdminError(str(exc)) from None
        return {**made, "words": "The flag is cleared. Steps that use shared folders may be sent to this machine again."}

    # ================================================================================================= forgetting a machine's project copies (PX-11 W3, D9 r1)
    @staticmethod
    def _forget_ids(params: dict[str, Any]) -> list[str] | None:
        ids = params.get("repository_ids")
        return None if ids is None else list(ids)

    def _v_forget(self, target: str, params: dict[str, Any]) -> None:
        from .project_forget import MAX_IDS, REPOSITORY_ID
        extra = sorted(set(params) - {"repository_ids", "actor"})
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. Allowed: repository_ids (a list of repository ids, or null for all of them).")
        try:
            check_machine_id(target)
        except MachineAuthorityError as exc:
            raise AdminInvalid(str(exc)) from None
        if "repository_ids" not in params:
            raise AdminInvalid("Say which projects: params.repository_ids is a list of repository ids, or null for every project copy on the machine.")
        ids = params["repository_ids"]
        if ids is not None and (not isinstance(ids, list) or not ids or len(ids) > MAX_IDS or not all(isinstance(item, str) and REPOSITORY_ID.fullmatch(item) for item in ids)):
            raise AdminInvalid(f"params.repository_ids is a list of 1 to {MAX_IDS} repository ids, or null for all of them.")

    def _forget_problem(self, machine_id: str) -> str | None:
        return f"No machine called {machine_id} has enrolled. Nothing was changed." if self._identity_row(machine_id) is None else None

    def _f_forget(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        return {"machine_id": target, "repository_ids": self._forget_ids(params), "refused": self._forget_problem(target)}

    def _p_forget(self, target: str, params: dict[str, Any], _principal: Any) -> dict[str, Any]:
        ids = self._forget_ids(params)
        what = "every project copy" if ids is None else f"the project copies of {', '.join(ids[:5])}" + (f" and {len(ids) - 5} more" if len(ids) > 5 else "")
        changes = [f"On {target}: {what} → deleted by the machine. The controller stops using them at once; the machine answers in its next report."]
        warnings = ["Nothing else is deleted. The next job that needs one of these projects is sent in full again (a full transfer, which can take longer).",
                    "This only removes, so it needs no password or code."]
        return _view(f"Forget project copies on {target}", changes, warnings=warnings, blocked=self._forget_problem(target), confirm="Forget project copies")

    def _x_forget(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from .project_forget import ForgetRefused, ProjectForgets
        controller = self.machine_controller() if self.machine_controller else None
        try:
            made = ProjectForgets(self.db, clock=self._clock, project_cache=getattr(controller, "project_cache", None)).request(
                target, self._forget_ids(params), requested_by=principal.principal_id, reason=str(params.get("reason") or ""))
        except ForgetRefused as exc:
            raise AdminError(str(exc)) from None
        return {**made, "state": "sent", "words": "The controller no longer uses those project copies. The machine was asked to delete them; it answers in its next report."}

    # ================================================================================================= the process-group opt-in (PX-R9 S1, ECO-D-148)
    def _v_optin(self, target: str, params: dict[str, Any], *, name: str) -> None:
        from .process_group_optin import MAX_REASON
        extra = sorted(set(params) - {"reason", "actor"})
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. Allowed: reason.")
        try:
            check_machine_id(target)
        except MachineAuthorityError as exc:
            raise AdminInvalid(str(exc)) from None
        reason = params.get("reason")
        if reason is not None and (not isinstance(reason, str) or len(reason) > MAX_REASON):
            raise AdminInvalid(f"reason must be short text of at most {MAX_REASON} characters.")

    def _guard_off_grant_refusal(self, target: str) -> str | None:
        """PX-R9 S4 (ECO-D-157): a grant has no effect on a worker whose latest report is guard-off, so it is not taken (a revoke always is)."""
        from .retained_release import guard_off
        if guard_off(self._space_guard_of(target)):
            return f"{target} reports its runtime stop guard off (Preview), so allowing process-group identity would have no effect. Nothing was changed. Turn the guard on, then allow it."
        return None

    def _guard_order(self, target: str) -> Any:
        """P12-S4-R5 (ECO-D-167): the machine's guard order lock from the controller's ProjectCache (see ``ProjectCache.guard_order``), or a no-op when this process keeps no
        guard reports (no controller or no cache here: then no report can be remembered in this process either, so there is nothing to order)."""
        try:
            controller = self.machine_controller() if self.machine_controller else None
            cache = getattr(controller, "project_cache", None)
        except Exception:  # noqa: BLE001 - the same reading as _space_guard_of
            cache = None
        return cache.guard_order(target) if cache is not None else contextlib.nullcontext()

    def _optin_view(self, target: str, name: str) -> tuple[dict[str, Any], str | None]:
        from . import process_group_optin
        from .process_group_optin import ProcessGroupOptIns, refusal
        view = ProcessGroupOptIns(self.db, clock=self._clock).state(target)
        problem = f"No machine called {target} has enrolled. Nothing was changed." if self._identity_row(target) is None else refusal(view, grant=name == OPTIN_SET_INTENT)
        if name == OPTIN_SET_INTENT:
            if not process_group_optin.GRANT_AVAILABLE:
                return view, process_group_optin.GRANT_UNAVAILABLE_WORDS        # F1 (ECO-D-168): the preview is blocked with the same words
            if problem is None:
                problem = self._guard_off_grant_refusal(target)
        return view, problem

    def _f_optin(self, target: str, params: dict[str, Any], *, name: str) -> dict[str, Any]:
        view, problem = self._optin_view(target, name)
        return {"machine_id": target, "state": view["state"], "revision": view["revision"], "next_revision": view["next_revision"], "identity": view["identity"], "refused": problem}

    def _p_optin(self, target: str, params: dict[str, Any], _principal: Any, *, name: str) -> dict[str, Any]:
        from .process_group_optin import PREVIEW_OFF_WORDS, UNQUALIFIED_WORDS
        from .retained_release import guard_off
        view, problem = self._optin_view(target, name)
        identity = view["identity"] or {}
        if name == OPTIN_SET_INTENT:
            changes = [f"On {target}: run on process-group identity → allowed (revision {view['next_revision']}), only for this identity: enrollment {str(identity.get('enrollment_uuid') or '?')[:12]}…, "
                       f"key {str(identity.get('key_fingerprint') or '?')[:23]}…."]
            warnings = [UNQUALIFIED_WORDS, "The opt-in is not qualification evidence: it does not change the machine's approval or its test job, and it cannot satisfy the runtime-stop or M1 proof.",
                        "It is audited and can be revoked from this card. The worker takes it only while the controller keeps sending it (it ends on the worker within 900 s otherwise)."]
            if guard_off(self._space_guard_of(target)):
                warnings.insert(0, PREVIEW_OFF_WORDS + ": this worker reports its runtime stop guard off.")
            return _view(f"Allow {target} to run on process-group identity", changes, warnings=warnings, blocked=problem, confirm="Allow")
        changes = [f"On {target}: run on process-group identity → revoked (revision {view['next_revision']}). The worker refuses untrusted agent jobs without a job cgroup again."]
        warnings = ["Jobs already running are not stopped by a revoke."]
        return _view(f"Revoke the process-group opt-in of {target}", changes, warnings=warnings, blocked=problem, confirm="Revoke")

    def _x_optin(self, principal: Any, target: str, params: dict[str, Any], *, name: str) -> dict[str, Any]:
        from . import process_group_optin
        from .process_group_optin import OptInRefused, ProcessGroupOptIns
        if self._identity_row(target) is None:
            raise AdminError(f"No machine called {target} has enrolled. Nothing was changed.")
        grant = name == OPTIN_SET_INTENT
        if grant and not process_group_optin.GRANT_AVAILABLE:
            raise AdminError(process_group_optin.GRANT_UNAVAILABLE_WORDS)       # F1 (ECO-D-168): before any lock, guard-report read or write
        optins = ProcessGroupOptIns(self.db, clock=self._clock)
        # P12-S4-R5 (ECO-D-167): a grant holds the machine's guard order lock across [latest report -> refuse if guard-off -> write -> commit], so a guard-off report lands
        # before the check (refused, nothing written) or after the commit (never sent while guard-off).  No compensation.  A revoke takes no lock: it must always work.
        with self._guard_order(target) if grant else contextlib.nullcontext():
            if grant:
                problem = self._guard_off_grant_refusal(target)
                if problem is not None:
                    raise AdminError(problem)
            try:
                made = optins.change(target, grant=grant, by=principal.principal_id, reason=str(params.get("reason") or ""))
            except OptInRefused as exc:
                raise AdminError(str(exc)) from None
        return {**made, "words": "The worker is told in its next answer from the controller. It stays unqualified." if made["state"] == "granted" else
                "The worker is told in its next answer from the controller; it refuses untrusted agent jobs without a job cgroup again."}

    def certificates_overview(self) -> dict[str, Any]:
        """SOL-MAX H-05 h05g1: the certificate table the command ``forgecommand certificates list`` prints, read-only, same rows and states.  It needs the controller's configuration, which only a
        controller running in this process has; without it, or when a file cannot be read, the section says so and the rest of the overview still draws."""
        from . import certificates_cli
        try:
            controller = self.machine_controller() if self.machine_controller else None          # in production this may build the Controller from its configuration, which can fail
            settings = getattr(controller, "settings", None)
            if settings is None:
                return {"readable": False, "problem": "The certificates are not available here because the controller is not running in this process. Run forgecommand certificates list at the workstation.",
                        "certificates": [], "needs_attention": [], "next": []}
            listed = certificates_cli.list_certificates(settings, now=self._clock())
        except (ConductorError, MachineAuthorityError, OSError, ValueError) as exc:
            return {"readable": False, "problem": f"The certificates could not be read ({str(exc)[:160]}). Run forgecommand certificates list at the workstation.",
                    "certificates": [], "needs_attention": [], "next": []}
        return {"readable": True, "problem": None, **listed}

    def _reach_of(self, machine_id: Any) -> dict[str, Any]:
        """RC-S7, read only: whether the machine's accepted report lists ``skills`` and ``folders``, and whether skill steps are kept off it.  Nothing is written."""
        from . import folders_flag
        from .skills_flag import is_flagged
        from .worker_service import WorkerService
        if not isinstance(machine_id, str):
            return {}
        try:
            reported = WorkerService(self.db, self._enrollment(), Path(self.db.path).parent, clock=self._clock).reported_features(machine_id)
            return {"reports_skills": "skills" in reported, "reports_folders": "folders" in reported, "skills_flagged": is_flagged(self.db, machine_id),
                    "folders_flagged": folders_flag.is_flagged(self.db, machine_id)}
        except Exception:  # noqa: BLE001 - the card then falls back to its general words
            return {}

    def _clusters_overview(self) -> list[dict[str, Any]]:
        """The Kubernetes clusters (Stage 18b): configuration version, last check, isolation, pods against the limit, and the lower-trust marking."""
        from .kube_cluster import ClusterStore, describe_cluster
        store = ClusterStore(self.db, clock=self._clock)
        found: list[dict[str, Any]] = []
        for cluster_id in store.ids()[:_MAX_MACHINES]:
            try:
                found.append(describe_cluster(self.db, store, cluster_id))
            except ConductorError as exc:       # one cluster whose stored configuration cannot be read must not take the whole Machines section with it
                found.append({"cluster_id": cluster_id, "unreadable": True, "problem": str(exc)[:200]})
        return found

    def _ssh_overview(self) -> list[dict[str, Any]]:
        """The machines reached over SSH (Stage 18c): the pinned host key's fingerprint, the session, the last contact and the last check.  They are added at the workstation (forgecommand
        ssh-machine add); approving, refusing and revoking one are the machine actions."""
        from .ssh_machines import SshMachineError, SshStore, describe_ssh_machine
        store = SshStore(self.db, clock=self._clock)
        found: list[dict[str, Any]] = []
        for machine_id in store.ids()[:_MAX_MACHINES]:
            try:
                found.append(describe_ssh_machine(self.db, store, machine_id))
            except (SshMachineError, ValueError, KeyError) as exc:       # one machine whose stored configuration cannot be read must not take the whole Machines section with it
                found.append({"machine_id": machine_id, "unreadable": True, "problem": str(exc)[:200]})
        return found

    def _services_overview(self) -> dict[str, Any]:
        """The model services declared restartable on remote machines (Stage 18c), what each machine reports about its unit, whether the endpoint is held and where a restart stands."""
        from .service_restart import ServiceRestartMixin

        class _Reader(ServiceRestartMixin):
            def __init__(self, db: Any) -> None:
                self.db = db
        return _Reader(self.db).services_overview()

    # ================================================================================================= the changes
    def _v_machine(self, target: str, params: dict[str, Any], *, name: str) -> None:
        extra = sorted(set(params) - MACHINE_PARAMS[name] - {"actor"})
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. Allowed: {', '.join(sorted(MACHINE_PARAMS[name]))}.")
        if name == "admin.machines.revoke_code":
            if not _TOKEN.fullmatch(target):
                raise AdminInvalid("The target is an enrollment code's token: six lower-case letters or digits (the admin page fills it in).")
        else:
            try:
                check_machine_id(target)
            except MachineAuthorityError as exc:
                raise AdminInvalid(str(exc)) from None
        ttl = params.get("ttl_seconds")
        if ttl is not None and (isinstance(ttl, bool) or not isinstance(ttl, int) or not MIN_CODE_SECONDS <= ttl <= MAX_CODE_SECONDS):
            raise AdminInvalid(f"ttl_seconds must be a whole number of seconds between {MIN_CODE_SECONDS} and {MAX_CODE_SECONDS}.")
        reason = params.get("reason")
        if reason is not None and (not isinstance(reason, str) or not reason.strip() or len(reason) > 500):
            raise AdminInvalid("reason must be short text.")

    def _f_machine(self, target: str, params: dict[str, Any], *, name: str) -> dict[str, Any]:
        if name == "admin.machines.revoke_code":
            rows = self.db.query("SELECT state,machine_id FROM enrollment_codes WHERE token_id=?", (target,))
            return {"token_id": target, "state": rows[0]["state"] if rows else None, "machine_id": rows[0]["machine_id"] if rows else None}
        identity = self.db.query("SELECT state,qualification FROM machine_identities WHERE machine_id=?", (target,))
        active = self.db.query("SELECT token_id FROM enrollment_codes WHERE machine_id=? AND state='ACTIVE' ORDER BY created_at DESC LIMIT 1", (target,))
        busy = self.db.query("SELECT COUNT(*) FROM worker_jobs WHERE machine_id=? AND state IN ('OFFERED','GRANTED','ACCEPTED')", (target,))[0][0]
        claims = self.db.query("SELECT COUNT(*) FROM capability_claims WHERE machine_id=? AND state='ACTIVE'", (target,))[0][0]
        return {"machine_id": target, "state": identity[0]["state"] if identity else None, "qualification": identity[0]["qualification"] if identity else None,
                "waiting_code": active[0]["token_id"] if active else None, "jobs": int(busy), "claims": int(claims)}

    def _identity_row(self, machine_id: str) -> Any:
        rows = self.db.query("SELECT * FROM machine_identities WHERE machine_id=?", (machine_id,))
        return rows[0] if rows else None

    def _p_machine(self, target: str, params: dict[str, Any], principal: Any, *, name: str) -> dict[str, Any]:
        if name == "admin.machines.create_code":
            ttl = int(params.get("ttl_seconds") or DEFAULT_CODE_SECONDS)
            blocked = None
            if self._identity_row(target) is not None:
                blocked = f"A machine called {target} is already enrolled. Choose another ID for a new machine (for example {target}-2), or revoke the existing one first."
            else:
                waiting = self.db.query("SELECT token_id FROM enrollment_codes WHERE machine_id=? AND state='ACTIVE' AND expires_at>?", (target, self._clock().astimezone(UTC).isoformat(timespec="seconds")))
                if waiting:
                    blocked = f"There is already an unused code for {target} (token {waiting[0]['token_id']}). Use it, or revoke it first."
            listener = self._listener_view("<code>")
            if blocked is None and listener["state"] == "off":
                blocked = NO_LISTENER
            hours = ttl / 3600
            span = f"{ttl // 60} minutes" if ttl < 3600 else (f"{int(hours)} hour(s)" if ttl % 3600 == 0 else f"{ttl // 60} minutes")
            return _view(f"Create an enrollment code for {target}", [
                f"A one-time code for a machine called {target}: none → one that works once and for {span}.",
                "The code is shown once on this page. Only a digest of its secret is kept, so it cannot be shown again.",
                "The machine starts quarantined: it is visible but gets no work until an administrator or an operator approves it.",
                f"On the machine, the person runs: {listener['command'] or worker_command('<code>')}", listener["words"]], blocked=blocked, confirm="Create the code")
        if name == "admin.machines.revoke_code":
            rows = self.db.query("SELECT machine_id,state FROM enrollment_codes WHERE token_id=?", (target,))
            if not rows:
                return _view("Revoke an enrollment code", [], blocked=f"No enrollment code has the token {target}. The list on the page may be out of date: refresh it.")
            blocked = None if rows[0]["state"] == "ACTIVE" else f"That code is already {rows[0]['state'].lower()}."
            return _view(f"Revoke the code for {rows[0]['machine_id']}", [f"Code {target}: unused → revoked", "A machine can no longer enroll with it."], blocked=blocked, confirm="Revoke the code")
        row = self._identity_row(target)
        if row is None:
            return _view("Change a machine", [], blocked=f"No machine called {target} has enrolled. The list on the page may be out of date: refresh it.")
        jobs = int(self.db.query("SELECT COUNT(*) FROM worker_jobs WHERE machine_id=? AND state IN ('GRANTED','ACCEPTED')", (target,))[0][0])
        if name == "admin.machines.revoke":
            blocked = f"{target} is already {row['state'].lower()}." if row["state"] in ("REFUSED", "REVOKED") else None
            changes = [f"Machine {target}: {row['state'].lower()} → revoked", "Its certificate is refused on its next request, and it is offered no new work."]
            warnings = []
            if jobs:
                changes.append(f"{jobs} running step(s) are asked to stop, as a cancel does.")
                warnings.append(f"A revoked machine cannot answer, so those steps stay 'stopping' until you declare the machine's work lost (Abandon) or you know it has stopped: "
                                f"forgecommand machine abandon --machine-id {target} --actor operator --reason 'revoked'")
            warnings.append("This cannot be undone. To use the machine again, enroll it again with a new code under a new ID.")
            return _view(f"Revoke {target}", changes, warnings=warnings, blocked=blocked, confirm="Revoke the machine")
        claims = int(self.db.query("SELECT COUNT(*) FROM capability_claims WHERE machine_id=? AND state='ACTIVE'", (target,))[0][0])
        return _view(f"Declare {target}'s work lost", [
            f"Steps held on {target}: {claims} → released, and handed to a person for review",
            "The controller stops waiting for this machine. Nothing it sends later is accepted without the usual checks."],
            warnings=["Use this only when the machine is permanently gone or you know its agents have stopped. Work it did stays as evidence but is never applied automatically."],
            blocked=None if claims or jobs else f"Nothing is held on {target}, so there is nothing to release.", confirm="Declare the work lost")

    def _x_machine(self, principal: Any, target: str, params: dict[str, Any], *, name: str) -> dict[str, Any]:
        actor = principal.principal_id
        try:
            if name == "admin.machines.create_code":
                if self._listener_addresses() == ():
                    raise AdminError(NO_LISTENER + " Nothing was changed.")
                issued = self._machine_controller().create_enrollment_code(target, actor=actor, ttl_seconds=int(params.get("ttl_seconds") or DEFAULT_CODE_SECONDS))
                listener = self._listener_view(issued["code"])
                once = {"code": issued["code"], "command": listener["command"], "commands": listener["commands"], "command_words": listener["words"], "expires_at": issued["expires_at"], "authority_fingerprint": issued["authority_fingerprint"]}
                return {"machine_id": target, "token_id": issued["token_id"], "expires_at": issued["expires_at"], "valid_for_seconds": issued["valid_for_seconds"],
                        "secret_shown_once": True, "once": once}
            if name == "admin.machines.revoke_code":
                return self._enrollment().revoke_code(target, actor=actor, reason=params.get("reason") or "revoked on the admin page")
            if name == "admin.machines.revoke":
                return self._machine_controller().revoke_machine(target, actor=actor, reason=params.get("reason") or "revoked on the admin page")
            return self._machine_controller().abandon_machine(target, actor=actor, reason=params.get("reason") or "declared lost on the admin page")
        except (EnrollmentError, MachineAuthorityError) as exc:
            raise AdminError(str(exc)) from None

    # ================================================================================================= renewing a certificate (SOL-MAX H-05 h05g2a)
    def _certificate_settings(self) -> Any:
        controller = self.machine_controller() if self.machine_controller else None
        return getattr(controller, "settings", None)

    def _v_certificate(self, target: str, params: dict[str, Any]) -> None:
        extra = sorted(set(params) - {"actor"})
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. This change takes none.")
        # Any ID the list shows is accepted so that the preview can say, in the command's own words, why a CA, a model host's or a pinned certificate is not renewed here.
        if target not in ("listener", "machine-ca") and not target.startswith(("inference-client:", "front:", "pin:")):
            raise AdminInvalid("The target is a certificate's ID, as the first column of: forgecommand certificates list")
        if target.startswith(("inference-client:", "front:")):
            try:
                check_machine_id(target.split(":", 1)[1])
            except MachineAuthorityError as exc:
                raise AdminInvalid(str(exc)) from None
        elif len(target) > 100 or not re.fullmatch(r"[A-Za-z0-9:._-]+", target):
            raise AdminInvalid("The target is a certificate's ID, as the first column of: forgecommand certificates list")

    def _certificate_plan(self, target: str) -> tuple[dict[str, Any] | None, str | None]:
        """(plan, None) or (None, the sentence saying why there is no plan).  Never raises."""
        from . import certificates_cli
        try:
            settings = self._certificate_settings()
        except (ConductorError, MachineAuthorityError, OSError, ValueError):
            settings = None
        if settings is None:
            return None, "Certificates cannot be renewed here because the controller is not running in this process. Run forgecommand certificates renew at the workstation."
        try:
            return certificates_cli.plan_renewal(settings, target, now=self._clock()), None
        except (ConductorError, MachineAuthorityError, OSError, ValueError) as exc:
            return None, str(exc)[:600]

    def _f_certificate(self, target: str, _params: dict[str, Any]) -> dict[str, Any]:
        plan, problem = self._certificate_plan(target)
        if plan is None:
            return {"id": target, "plan_digest": None, "problem": problem}
        return {"id": target, "plan_digest": plan["digest"]}

    def _p_certificate(self, target: str, _params: dict[str, Any], _principal: Any) -> dict[str, Any]:
        plan, problem = self._certificate_plan(target)
        if plan is None:
            return _view("Renew a certificate", [], blocked=problem, confirm="Renew the certificate")
        return _view(f"Renew {plan['what']}", [
            f"Fingerprint {plan['current_sha256'][:16]} (expires {plan['current_not_after']}) → a new certificate", plan["what_changes"], plan["what_keeps_working"]],
            confirm="Renew the certificate")

    def _x_certificate(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from . import certificates_cli
        from .model_change import ModelChangeRefusal
        settings = self._certificate_settings()
        if settings is None:
            raise AdminError("Certificates cannot be renewed here because the controller is not running in this process. Nothing was changed.")
        digest = self._f_certificate(target, params)["plan_digest"]
        try:
            return certificates_cli.confirm_renewal(settings, target, digest or "", actor=principal.principal_id, now=self._clock())
        except ModelChangeRefusal as exc:
            raise AdminError(str(exc)) from None

    # ================================================================================================= replacing a pin (SOL-MAX H-05 h05g2b)
    def _v_replace(self, target: str, params: dict[str, Any]) -> None:
        if not target.startswith("pin:"):
            if target in ("listener", "machine-ca") or target.startswith(("inference-client:", "front:")):
                raise AdminInvalid(f"{target[:80]} is not a pin. Only a model server's pin is replaced here; a certificate this controller issued is renewed with: forgecommand certificates renew {target[:80]} --plan "
                                   "(or with the Renew change). Pins are the ids that start with pin: in: forgecommand certificates list")
            raise AdminInvalid("The target is a pin's ID (it starts with pin:), as the first column of: forgecommand certificates list")
        if not re.fullmatch(r"pin:[0-9a-f]{64}", target):
            raise AdminInvalid("The target is a pin's ID: pin: and 64 lowercase hex characters, as the first column of: forgecommand certificates list")
        extra = sorted(set(params) - {"actor", "fingerprint"})
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. Give only the fingerprint; a PEM file, an authority file or discovery are used with the command forgecommand certificates replace.")
        if _clean_fingerprint(params.get("fingerprint")) is None:
            raise AdminInvalid("params.fingerprint is the sha256 fingerprint of the server's new certificate: 64 hex characters (colons are fine), as the server's own console shows them.")

    def _f_replace(self, target: str, params: dict[str, Any]) -> dict[str, Any]:
        """Local reads only (never the network, never raises): what the stored pin and the configuration are now, so a change in either makes the preview's digest stale."""
        facts: dict[str, Any] = {"id": target, "fingerprint": _clean_fingerprint(params.get("fingerprint")), "pin_stored": False, "entries_digest": None}
        try:
            from . import model_change as mc
            from .inference_policy import TRUST_DIRECTORY
            settings = self._certificate_settings()
            if settings is None:
                facts["problem"] = "Certificates cannot be changed here because the controller is not running in this process. Run forgecommand certificates replace at the workstation."
                return facts
            old = target[4:]
            trust = Path(settings.database).parent / TRUST_DIRECTORY / f"{old}.pem"
            facts["pin_stored"] = trust.is_file() and not trust.is_symlink()
            _before, body, _status = mc.read_config(mc.controller_config_path(settings))
            policy = body.get("inference_network_policy")
            tls = policy.get("tls", []) if isinstance(policy, dict) and isinstance(policy.get("tls"), list) else []
            used = [entry for entry in tls if isinstance(entry, dict) and old in (entry.get("pin_sha256"), entry.get("ca_pem_sha256"))]
            facts["entries_digest"] = hashlib.sha256(json.dumps(used, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
        except Exception as exc:        # noqa: BLE001 - facts never raise: whatever cannot be read is named, and the preview and confirm say why
            facts["problem"] = f"The configuration could not be read ({type(exc).__name__}: {str(exc)[:160]}). Run forgecommand certificates list at the workstation."
        return facts

    def _replace_plan(self, target: str, params: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        """(plan, None) or (None, the sentence saying why there is none).  Reads the server over the network: never call it with the execution lock held."""
        from . import certificates_cli, setup_endpoint
        try:
            settings = self._certificate_settings()
        except (ConductorError, MachineAuthorityError, OSError, ValueError):
            settings = None
        if settings is None:
            return None, "Certificates cannot be changed here because the controller is not running in this process. Run forgecommand certificates replace at the workstation."
        try:
            return certificates_cli.plan_replacement(settings, target, setup_endpoint.PinRequest("fingerprint", _clean_fingerprint(params.get("fingerprint"))), now=self._clock()), None
        except (ConductorError, MachineAuthorityError, OSError, ValueError) as exc:
            return None, str(exc)[:600]

    def _prepare_certificate_replace(self, _principal: Any, target: str, params: dict[str, Any]) -> None:
        """The network read of the server, run before the execution lock is taken; execute applies this plan, checking only local files again."""
        self._prepared.value = None
        plan, problem = self._replace_plan(target, params)
        self._prepared.value = {"kind": "certificate_replace", "target": target, "fingerprint": _clean_fingerprint(params.get("fingerprint")), "plan": plan, "problem": problem}

    def _p_replace(self, target: str, params: dict[str, Any], _principal: Any) -> dict[str, Any]:
        plan, problem = self._replace_plan(target, params)
        if plan is None:
            return _view(f"Replace {target[:12]}", [], blocked=problem, confirm="Replace the pin")
        entries = [f"{item['address']}:{item['port']}" + (f" ({', '.join(item['endpoints'])})" if item["endpoints"] else "") for item in plan["entries_rewritten"]]
        old, new = plan["old_certificate"], plan["new_certificate"]
        return _view(f"Replace {target}", [
            f"Fingerprint {old['sha256'][:16]} (expires {old.get('not_after', 'unknown')}) → {new['sha256'][:16]} (expires {new.get('not_after', 'unknown')}), the certificate the server presents now and the fingerprint you gave",
            f"Entries rewritten: {', '.join(entries)}", plan["what_changes"],
            f"A PEM file, an authority file or first-use discovery are not offered here; use the command forgecommand certificates replace {target} --plan."],
            confirm="Replace the pin")

    def _x_replace(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        from . import certificates_cli
        from .model_change import ModelChangeRefusal
        prepared = getattr(self._prepared, "value", None)
        self._prepared.value = None
        settings = self._certificate_settings()
        if settings is None:
            raise AdminError("Certificates cannot be changed here because the controller is not running in this process. Nothing was changed.")
        fingerprint = _clean_fingerprint(params.get("fingerprint"))
        if not isinstance(prepared, dict) or prepared.get("kind") != "certificate_replace" or prepared.get("target") != target or prepared.get("fingerprint") != fingerprint:
            raise AdminError("The server's certificate was not read for this change. Nothing was changed. Make a new preview and confirm again.")
        if prepared["plan"] is None:
            raise AdminError(str(prepared["problem"]))
        try:
            return certificates_cli.confirm_prepared_replacement(settings, target, prepared["plan"], actor=principal.principal_id, now=self._clock())
        except ModelChangeRefusal as exc:
            raise AdminError(str(exc)) from None


def _clean_fingerprint(value: Any) -> str | None:
    """The 64 lowercase hex characters of a sha256 fingerprint, written the way the command line accepts it (colons and spaces dropped), or None."""
    cleaned = re.sub(r"[:\s]", "", value).lower() if isinstance(value, str) else ""
    return cleaned if re.fullmatch(r"[0-9a-f]{64}", cleaned) else None
