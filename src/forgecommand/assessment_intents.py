"""The security-assessment connection intents (FC-27.1, D-076, ECO-D-013).

Four ordinary intents: ``assessments.add``, ``assessments.change``, ``assessments.remove`` (each edits the setting ``security.assessment_connections``) and ``assessments.probe`` (read-only).  They have
the access kind ``registry`` and are built on the same pipeline as the skill and tool-server registry (``registry_intents.RegistryIntents`` hands every ``assessments.*`` request to this module), so
each has a preview, a precondition digest bound to the exact request and the settings version, and the usual audit rows.

* **Rights.**  Always an administrator (an administrator account with its session, or the workstation), because an entry always names a stored key (``needed_for``); the emergency administrator,
  an automation token, a device that belongs to no account and a disabled account can do none of it.  A person only: never automation.
* **Registering is recording.**  Add, change and remove start no scan, reach no address and read no key.  The settings store judges the key when an entry is added or changed: it must exist, be an
  API key and be bound to the address's host.  Removing is refused while anything refers to the connection (``assessment_connections.referrers``; nothing does yet).
* **The probe is read-only.**  ``assessments.probe`` asks the service for its targets and its scanners (``assessment_client``: two ``GET`` calls, never a run), and reports which of the connection's
  configured targets exist and which are missing, and how many scanners it offers.  Its network work is done in ``prepare`` (after authorization, before the execution lock is taken, as the
  identity-provider test and the tool-server probe are), and ``execute`` records one ``ASSESSMENT_PROBED`` audit row and returns the result; it changes no setting.  FC-27.1 adds no table: the audit
  row and the intent's own stored result are the record (a table for run evidence comes with FC-27.2).
* **The owner is the submitting principal** and never changes afterwards.
"""
from __future__ import annotations

import hashlib
import threading
from typing import Any, Mapping

from . import __version__
from . import assessment_connections as connections_module
from . import skill_store as skill_module
from .admin_errors import AdminError, AdminInvalid
from .registry_intents import ASSESSMENT_PARAMS, NOTHING_WOULD_CHANGE, SET_STATUSES, STAND_IN_OWNER, _preview, request_digest
from .settings_store import ASSESSMENTS, OUTDATED, POLICY, SettingsError, SettingsStore

MAX_SHOWN = 10
STAND_IN = {"id": "stand-in", "name": "stand-in", "owner": STAND_IN_OWNER, "scope": "deployment", "url": connections_module.EXAMPLE_URL, "auth_key": "stand-in-key",
            "targets": ["stand-in"], "profiles": [{"name": "stand-in", "config": {}}], "status": "registered"}


def _client() -> Any:
    """The client module, imported when a probe needs it (it brings in the network client and the key store)."""
    from . import assessment_client
    return assessment_client


def _url_digest(url: str) -> str:
    return hashlib.sha256(str(url).encode("utf-8")).hexdigest()


class AssessmentIntents:
    """The validators, facts, previews and executors of the four assessment intents, bound to one ``IntentService``."""

    def __init__(self, service: Any) -> None:
        self.service = service
        self.client_seams: dict[str, Any] = {}               # (tests replace the name lookup, the certificate context and the cloud decision)
        self._prepared = threading.local()                    # the probe made before the execution lock, for the execute step of the same request

    @property
    def db(self) -> Any:
        return self.service.db

    def _settings(self) -> SettingsStore:
        return SettingsStore(self.db, clock=self.service._clock)

    def _current(self) -> Any:
        return self.service.admin.settings.current()

    # ================================================================================================= validation (the request on its own)
    def validate(self, verb: str, target: str, params: dict[str, Any]) -> None:
        if not isinstance(target, str) or not skill_module.ENTRY_ID.fullmatch(target):
            raise AdminInvalid("The target of this change is the assessment connection's id: 1 to 48 lowercase letters, digits or hyphens, starting with a letter or digit.")
        extra = sorted(set(params) - ASSESSMENT_PARAMS[verb] - {"actor"})
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. Allowed: {', '.join(sorted(ASSESSMENT_PARAMS[verb]))}.")
        based_on = params.get("based_on")
        if isinstance(based_on, bool) or not isinstance(based_on, int) or based_on < 0:
            raise AdminInvalid("Say which version of the settings you looked at (based_on). Look at the connections again and try again.")
        given = set(params) - {"based_on", "actor"}
        if verb in {"probe", "remove"}:
            if given:
                raise AdminInvalid(f"{'Checking' if verb == 'probe' else 'Removing'} an assessment connection takes no other value. Nothing was changed.")
            return
        if verb == "add":
            missing = [name for name in ("name", "url", "auth_key", "targets", "profiles") if params.get(name) in (None, "", [])]
            if missing:
                raise AdminInvalid(f"Say {', '.join(missing)} for the new assessment connection. Nothing was changed.")
        if verb == "change" and not given:
            raise AdminInvalid("Say what to change about the assessment connection. Nothing was changed.")
        if "status" in params and params["status"] not in SET_STATUSES:
            raise AdminInvalid("A status is set only by enabling or disabling the entry (enabled or disabled). `registered` is how an entry starts. Nothing was changed.")
        try:
            base = {**STAND_IN, "id": target}
            for name in ("name", "url", "auth_key", "targets", "profiles", "scope", "status"):
                if name in params:
                    base[name] = params[name]
            connections_module.canonical_connection(base)
        except skill_module.SkillEntryInvalid as exc:
            raise AdminInvalid(str(exc)) from None

    # ================================================================================================= facts (what makes a plan stale)
    def facts(self, verb: str, target: str, params: dict[str, Any]) -> dict[str, Any]:
        record = self._current()
        found = connections_module.by_id(record.assessment_connections).get(target)
        return {"entry": target, "settings_version": record.version, "readable": record.readable, "exists": found is not None,
                "now": None if found is None else connections_module.audit_summary([found]), "request": request_digest(params)}

    # ================================================================================================= the settings update
    def _update(self, verb: str, target: str, params: Mapping[str, Any], principal: Any) -> tuple[dict[str, Any], Any, dict[str, Any] | None]:
        """``(updates, record, entry)``: the settings update this request would make from the current settings, and the entry it leaves (``None`` for a removal)."""
        record = self._settings().current()
        if not record.readable:
            raise AdminInvalid("The stored settings could not be read, so the assessment connections cannot be changed until an administrator fixes them (forgecommand settings show).")
        items = record.assessment_connections
        known = connections_module.by_id(items)
        try:
            if verb == "add":
                if target in known:
                    raise AdminInvalid(f"There is already an assessment connection called {target!r}. Change it instead. Nothing was changed.")
                owner = self.service.registry_intents._person(principal)      # (as skills and tool connections: a password sign-in is named by its account id, not its session id)  # noqa: SLF001 - the registry's own owner rule, shared on purpose
                entry = connections_module.canonical_connection({
                    "id": target, "name": params.get("name"), "owner": owner, "scope": params.get("scope", "deployment"), "url": params.get("url"), "auth_key": params.get("auth_key"),
                    "targets": params.get("targets"), "profiles": params.get("profiles"), "status": "registered"})
                self._project_scope_check(entry["scope"])
                return {ASSESSMENTS: [*items, entry]}, record, entry
            current = known.get(target)
            if current is None:
                raise AdminInvalid(f"There is no assessment connection called {target!r}. The list may be out of date: look at it again. Nothing was changed.")
            if verb == "remove":
                return {ASSESSMENTS: [item for item in items if item["id"] != target]}, record, None
            changed = {**current, **{name: params[name] for name in ("name", "url", "auth_key", "targets", "profiles", "scope", "status") if name in params}}
            entry = connections_module.canonical_connection(changed)
            self._project_scope_check(entry["scope"])
            return {ASSESSMENTS: [entry if item["id"] == target else item for item in items]}, record, entry
        except skill_module.SkillEntryInvalid as exc:
            raise AdminInvalid(str(exc)) from None

    def _project_scope_check(self, scope: Any) -> None:
        projects = connections_module.projects_of(scope)
        if projects is None:
            return
        registered = set(self.service._project_ids())
        for repository in projects:
            if repository not in registered:
                raise AdminInvalid(f"The repository {repository!r} is not registered, so nothing can be limited to it. See the registered repositories with: forgecommand repo list. Nothing was changed.")

    # ================================================================================================= the preview
    @staticmethod
    def _titles(verb: str, target: str, params: Mapping[str, Any]) -> tuple[str, str]:
        if verb == "add":
            return f"Register the assessment connection {target}", "Register it"
        if verb == "remove":
            return f"Remove the assessment connection {target}", "Remove it"
        if verb == "probe":
            return f"Check the assessment connection {target}", "Check it"
        status = params.get("status")
        if status == "enabled" and set(params) <= {"based_on", "status", "actor"}:
            return f"Enable the assessment connection {target}", "Enable it"
        if status == "disabled" and set(params) <= {"based_on", "status", "actor"}:
            return f"Disable the assessment connection {target}", "Disable it"
        return f"Change the assessment connection {target}", "Save the change"

    @staticmethod
    def _detail_lines(entry: Mapping[str, Any] | None) -> list[str]:
        if entry is None:
            return ["Nothing at the assessment service is changed: this only forgets the connection here."]
        shown = ", ".join(entry["targets"][:MAX_SHOWN]) + (f" and {len(entry['targets']) - MAX_SHOWN} more" if len(entry["targets"]) > MAX_SHOWN else "")
        return [f"Address: {entry['url']} (the controller adds /v1/... to it).",
                f"The stored key `{entry['auth_key']}` is read just before each request and sent only to {connections_module.host_of(entry)}; its value is never shown or kept in the settings.",
                f"Targets this connection may name ({len(entry['targets'])}): {shown}.",
                f"Profiles ({len(entry['profiles'])}): {', '.join(item['name'] for item in entry['profiles'])}. A profile's options are checked for shape and size only; the service judges their content.",
                "Registering starts no scan and reaches no address. Only the controller calls the service; an agent never does."]

    def preview(self, verb: str, target: str, params: dict[str, Any], principal: Any) -> dict[str, Any]:
        if verb == "probe":
            return self._probe_preview(target, params)
        updates, record, entry = self._update(verb, target, params, principal)
        try:
            plan = self._settings().plan(updates, record=record)
        except SettingsError as exc:
            raise AdminInvalid(str(exc)) from None
        blocked = plan.blocked
        if blocked is None and int(params.get("based_on", -1)) != plan.based_on:
            blocked = OUTDATED
        if blocked is None and not plan.changed:
            blocked = NOTHING_WOULD_CHANGE
        title, confirm = self._titles(verb, target, params)
        return _preview(title, [*plan.lines, *self._detail_lines(entry)] or [NOTHING_WOULD_CHANGE], warnings=list(plan.notes), blocked=blocked, confirm=confirm)

    # ================================================================================================= the execution
    @staticmethod
    def _slim(entry: Mapping[str, Any] | None) -> Any:
        """The entry as a result shows it: the profiles by name only (their options are in the settings), and the key by its name."""
        if not isinstance(entry, Mapping):
            return entry
        return {**{name: entry[name] for name in ("id", "name", "owner", "scope", "url", "auth_key", "targets", "status")}, "profiles": [item["name"] for item in entry["profiles"]]}

    def execute(self, verb: str, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:
        if verb == "probe":
            return self._probe_execute(target, params, principal)
        updates, record, entry = self._update(verb, target, params, principal)
        store = self._settings()
        title, _ = self._titles(verb, target, params)
        try:
            plan = store.plan(updates, record=record)
            done = store.change(updates, based_on=int(params["based_on"]), actor=principal.principal_id, reason=title[:300], may_remove_lock=False)
        except SettingsError as exc:
            raise AdminError(str(exc)) from None
        return {"kind": "assessment", "action": verb, "id": target, "version": done["version"], "was_version": done["was_version"], "changed": done["changed"], "unchanged": done["unchanged"],
                "lines": [*plan.lines, *self._detail_lines(entry)], "notes": list(plan.notes), "entry": self._slim(entry)}

    # ================================================================================================= the probe (read-only)
    def _connection(self, target: str) -> tuple[Any, dict[str, Any]]:
        record = self._settings().current()
        if not record.readable:
            raise AdminInvalid("The stored settings could not be read, so an assessment connection cannot be checked until an administrator fixes them (forgecommand settings show).")
        entry = connections_module.by_id(record.assessment_connections).get(target)
        if entry is None:
            raise AdminInvalid(f"There is no assessment connection called {target!r}. The list may be out of date: look at it again. Nothing was changed.")
        return record, entry

    def _probe_preview(self, target: str, params: Mapping[str, Any]) -> dict[str, Any]:
        record, entry = self._connection(target)
        blocked = OUTDATED if int(params.get("based_on", -1)) != record.version else None
        changes = [f"Ask the assessment service at {entry['url']} which targets it lists and which scanners it offers, and report which of this connection's {len(entry['targets'])} configured targets exist.",
                   "The controller makes read-only calls only (the API version, the target list and the scanner list). It never starts a run and never changes anything at the service.",
                   "The controller works out first whether the address is on this machine or the private network (local) or anywhere else (a cloud target). A cloud target is checked against the cloud "
                   "policy immediately before each request, needs https, and is refused (nothing sent) when cloud connections are off, locked, or not granted to every project the connection is limited to.",
                   f"The stored key {entry['auth_key']} is read just before each request that carries it and sent only to {connections_module.host_of(entry)}; its value is never shown or kept.",
                   "The result is recorded in the audit trail. No setting changes."]
        return _preview(f"Check the assessment connection {target}", changes, blocked=blocked, confirm="Check it")

    def _client_for(self, entry: Mapping[str, Any]) -> Any:
        return _client().AssessmentClient(self.db, lambda: self.service.admin.keys.store, entry, **self.client_seams)

    def prepare(self, verb: str, principal: Any, target: str, params: Mapping[str, Any]) -> None:
        """The network work of ``assessments.probe``, done after the request is authorized and before the execution lock is taken (a probe can take 30 seconds and the lock is shared with
        scheduling).  Nothing is sent for a request that is out of date or a connection that is not stored.  Its result is used by the execute step of the same request."""
        self._prepared.value = None
        if verb != "probe":
            return
        try:
            record = self._settings().current()
            entry = connections_module.by_id(record.assessment_connections).get(target) if record.readable else None
            if entry is None or int(params.get("based_on", -1)) != record.version:
                return
            client = self._client_for(entry)
            targets = client.list_targets()
            tools = client.list_tools() if targets.ok else None
            self._prepared.value = (target, _url_digest(str(entry["url"])), targets, tools)
        except Exception:        # noqa: BLE001 - whatever went wrong, the request ends with plain words in execute and nothing is recorded
            self._prepared.value = (target, None, None, None)

    def _probe_execute(self, target: str, params: Mapping[str, Any], principal: Any) -> dict[str, Any]:
        record, entry = self._connection(target)
        if int(params.get("based_on", -1)) != record.version:
            raise AdminError(OUTDATED)
        prepared, self._prepared.value = getattr(self._prepared, "value", None), None
        if prepared is None or prepared[0] != target:
            raise AdminError("The check was not run, so nothing was recorded. Send the request again.")
        _name, digest, targets, tools = prepared
        if targets is None:
            raise AdminError("The check could not be completed, so nothing was recorded. Try again; if it keeps failing, see the controller's log.")
        if digest != _url_digest(str(entry["url"])):
            raise AdminError("The connection's address changed while it was being checked, so nothing was recorded. Check it again.")
        failed = next((answer for answer in (targets, tools) if answer is not None and not answer.ok), None)
        sent = sum(answer.requests_sent for answer in (targets, tools) if answer is not None)
        probe: dict[str, Any] = {"ok": failed is None, "outcome": (failed or targets).code, "words": (failed or targets).words, "requests_sent": sent, "local": (failed or targets).local,
                                 "api_version": (failed or targets).api_version, "targets_configured": len(entry["targets"]), "targets_present": [], "targets_missing": [], "targets_archived": [], "targets_listed": None,
                                 "tool_count": None, "tools_active": None}
        if failed is not None and failed.problems:
            probe["problems"] = list(failed.problems)
        lines = []
        if failed is None:
            listed = {item["id"]: item["archived"] for item in targets.data["targets"]}
            probe["targets_present"] = [item for item in entry["targets"] if item in listed and not listed[item]]
            probe["targets_missing"] = [item for item in entry["targets"] if item not in listed]
            probe["targets_archived"] = [item for item in entry["targets"] if listed.get(item)]          # (FC-27.3: an archived target is listed but refuses new runs; it is neither present nor missing)
            probe["targets_listed"] = targets.data["total"]
            probe["tool_count"] = tools.data["total"]
            probe["tools_active"] = sum(1 for item in tools.data["tools"] if item["is_active"])
            missing, archived = probe["targets_missing"], probe["targets_archived"]
            probe["words"] = (f"the service answered (API version {targets.api_version}): {len(probe['targets_present'])} of the {len(entry['targets'])} configured targets exist"
                              + (f"; missing: {', '.join(missing[:MAX_SHOWN])}" + (f" and {len(missing) - MAX_SHOWN} more" if len(missing) > MAX_SHOWN else "") if missing else "")
                              + (f"; archived: {', '.join(archived[:MAX_SHOWN])}" + (f" and {len(archived) - MAX_SHOWN} more" if len(archived) > MAX_SHOWN else "") if archived else "")
                              + f"; it offers {probe['tool_count']} scanner{'s' if probe['tool_count'] != 1 else ''} ({probe['tools_active']} active)")
            lines.append(f"Checked the assessment connection `{target}`: {probe['words']}.")
            if missing:
                lines.append("A missing target cannot be named by any step. Add it at the service, or remove it from this connection (assessments.change).")
            if archived:
                lines.append("An archived target refuses new runs. An administrator can restore it at the service, or remove it from this connection (`assessments.change`).")
        else:
            lines.append(f"Checked the assessment connection `{target}`: {probe['words']}.")
        where = {True: "The address is on this machine or the private network (local).", False: "The address is outside this machine and the private network, so it is a cloud target."}.get(probe["local"])
        if where:
            lines.append(where)
        lines.append("The result is recorded in the audit trail. Nothing was changed, and no run was started.")
        actor = getattr(principal, "principal_id", None) or "controller"
        with self.db.transaction() as connection:
            self.db.audit(connection, actor=actor, event_type="ASSESSMENT_PROBED", reason=f"Checked the assessment connection {target}"[:300], controller_version=__version__, policy_version=POLICY,
                          details={"connection": target, "outcome": probe["outcome"], "url_digest": digest, "requests_sent": sent, "local": probe["local"], "api_version": probe["api_version"],
                                   "targets_configured": probe["targets_configured"], "targets_present": len(probe["targets_present"]), "targets_missing": probe["targets_missing"][:MAX_SHOWN], "targets_archived": probe["targets_archived"][:MAX_SHOWN],
                                   "tool_count": probe["tool_count"]})
        return {"kind": "assessment", "action": "probe", "id": target, "version": record.version, "was_version": record.version, "changed": False, "unchanged": True, "lines": lines, "notes": [],
                "entry": self._slim(entry), "probe": probe}
