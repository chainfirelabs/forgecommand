"""``setup setting KEY --set VALUE [--reason TEXT]`` and ``setup setting list`` (FC-NOFILE NF3a, NF3b): the guided way to change controller.json settings.

The agent tool's program path and configuration folder (``omp_executable``, ``omp_configuration_root``) are scalar keys checked as the guided setup wizard checks them.

NF3b adds two list keys (``directory_grant_roots``, ``writable_folders``; changed with ``--add``/``--remove``) and the per-endpoint ``capability_tier`` (``--endpoint ENDPOINT_ID --set TIER``). HO-RUN-12 adds the per-endpoint ``max_risk`` (``--endpoint ENDPOINT_ID --set RISK``).

The pattern is the telemetry source's: the plan shows the before and after and a digest and writes nothing; ``--confirm DIGEST`` makes the change with a
verified backup in a ``setting-change`` record folder, one atomic replace through the shared writer, a load check, and the old file put back if it does not load
(``setup_endpoint.apply`` is reused for all of that).  Each key has its own check, which is the check config.py makes at load, so a value this accepts loads.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import directory_grants as dg
from . import model_change as mc
from . import policy_store
from . import project_sources as ps
from . import setup_endpoint as se
from . import writable_folders as wf
from .capabilities import is_known_tier, normalize_tier
from .policy import RISK_ORDER
from .config import WORKSPACE_ESTIMATE_MAX, Settings, _protected_folders, _qualification_parallel as _config_qualification_parallel, _workspace_estimate as _config_workspace_estimate, _workspace_root, check_review_adapter, default_workspace_root, require_allowed_inference_url
from .errors import ConductorError, ConfigurationError
from .legacy_translation import LEGACY_SETTINGS_KEYS

CODE = "SETUP_SETTING"
RECORD_DIRECTORY = "setting-change"
_PROFILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
LIVE_NEXT_WORK = "before the next work starts, once no worker is running; no restart is needed"
LIVE_NEXT_QUALIFICATION = "at the next guided setup qualification step; no restart is needed"
LIVE_NEXT_CYCLE = "at the controller's next dispatch cycle, once no worker is running; no restart is needed"
RESTART_NEEDED = "after the controller restarts; restart the controller to apply it (the sign-in listener reads this list when it starts)"
LIVE_AGENT_PROGRAM = "for new qualification only: work keeps running the qualified copy of the agent tool; the new program is used once it is qualified with `forgecommand agent-tool qualify` and made active with `forgecommand agent-tool activate`; no restart is needed"
RESTART_HTTPS = "after the controller restarts; restart the controller to apply it (the https listener reads this setting when it starts)"
LIVE_SIGN_IN = "for new sign-ins, and for remembered sign-ins at their next use, at once from the Admin card or at the running controller's next dispatch cycle from the command line; no restart is needed"
# ECO-D-289: only a workstation install has ``setup api-listener``; a container and a Kubernetes install change the start line in their own place.
START_LINE_STEPS = ("on a workstation install, run forgecommand setup api-listener --no-origins --plan (it takes every address off the start line and keeps the listener on); "
                    "in a container, unset FORGECOMMAND_API_ALLOW_ORIGIN in the compose environment and start again; "
                    "on Kubernetes, change the chart value listener.allowOrigins and run helm upgrade")
LIVE_BROWSER = "for the next browser request, at once from the Admin card or at the running controller's next dispatch cycle from the command line; no restart is needed; an address on the service start line changes only when the start line changes"
LIVE_NOW = "for new work, at once from the Admin card or at the running controller's next dispatch cycle from the command line; a running step keeps what it started with; no restart is needed"


def page_words(text: str) -> str:
    """RC-ADMIN-SETTINGS-WORDS: a refusal names a setting by the name the Admin page shows, not by its config key (``directory_grant_roots[0]`` becomes ``Folders agents may read, entry 1``).  Keys without an underscore (``slots``) are plain English words and stay."""
    names = sorted((name for name, known in KEYS.items() if "_" in name and not known.terminal_only), key=len, reverse=True)
    if not names:
        return text
    pattern = re.compile(r"(?:controller config )?\b(" + "|".join(re.escape(name) for name in names) + r")\b(?:\[(\d+)\])?")
    return pattern.sub(lambda m: KEYS[m.group(1)].title + (f", entry {int(m.group(2)) + 1}" if m.group(2) is not None else ""), text)


def _no(code: str, what: str, why: str, nxt: str, *, raw: bool = False) -> mc.ModelChangeRefusal:
    """``raw`` keeps the config keys: a refusal that lists the keys a person may type on the command line (the unknown-key refusal)."""
    if raw:
        return mc.refuse(f"{CODE}_{code}", what + " Nothing was changed.", why, nxt)
    return mc.refuse(f"{CODE}_{code}", page_words(what) + " Nothing was changed.", page_words(why), nxt)


def _plain_no(code: str, sentence: str) -> mc.ModelChangeRefusal:
    """A refusal that is already written in full in the page's words (its own way out included)."""
    return mc.ModelChangeRefusal(f"{CODE}_{code}", sentence + " Nothing was changed.")


_FOLDER_LISTS = ("directory_grant_roots", "writable_folders", "project_roots")


def _entry_paths(items: Any) -> list[str]:
    paths = [item.get("path") if isinstance(item, dict) else item for item in (items or [])]
    return [path for path in paths if isinstance(path, str)]


def _workspace_clash(settings: Settings, workspace: Path | None, paths: list[str]) -> tuple[str, str] | None:
    """The first of ``paths`` that the load check refuses against the workspace root, with how it relates: ``same``, ``inside`` (the folder for new projects lies inside it) or ``around`` (it lies inside the folder for new projects).  The very rule ``_protected_folders`` holds, checked for both spellings of the workspace root."""
    guards = []
    for name, path, _both in _protected_folders(Path(settings.root), workspace):
        if name == "the workspace root" and isinstance(path, str) and path.startswith("/"):
            guards.append(dg.components(os.path.normpath(path)))
    for path in paths:
        try:
            parts = dg.components(path)
        except dg.DirectoryGrantError:
            continue
        for guard in guards:
            if parts == guard:
                return path, "same"
            if dg.inside(guard, parts):
                return path, "inside"
            if dg.inside(parts, guard):
                return path, "around"
    return None


def _new_projects_folder_refusal(settings: Settings, workspace: Path | None, new_body: dict[str, Any]) -> mc.ModelChangeRefusal | None:
    """Issue 181: a folder for new projects that equals, contains or lies inside a folder in one of the three folder lists is refused here, at the preview, in the page's words."""
    for key in _FOLDER_LISTS:
        clash = _workspace_clash(settings, workspace, _entry_paths(new_body.get(key)))
        if clash is None:
            continue
        path, how = clash
        title = KEYS[key].title
        if key == "directory_grant_roots":
            relation = {"same": "cannot be a folder agents may read", "inside": "cannot be inside a folder agents may read", "around": "cannot contain a folder agents may read"}[how]
            way = {"around": "Choose a folder that does not contain it", "inside": "Choose a folder outside it", "same": "Choose a different folder"}[how]
            return _plain_no("FOLDER", f"The folder for new projects {relation} ({path}), or agents could read other projects. {way}, or first remove {path} from {title}.")
        relation = {"same": "cannot be a folder listed in", "inside": "cannot be inside a folder listed in", "around": "cannot contain a folder listed in"}[how]
        way = {"around": "Choose a folder that does not contain it", "inside": "Choose a folder outside it", "same": "Choose a different folder"}[how]
        return _plain_no("FOLDER", f"The folder for new projects {relation} {title} ({path}), because those folders must stay apart from the projects. {way}, or first remove {path} from {title}.")
    return None


def _added_folder_refusal(settings: Settings, key: str, planned: list[Any]) -> mc.ModelChangeRefusal | None:
    """The mirror of ``_new_projects_folder_refusal``: a folder added to one of the lists that equals, contains or lies inside the folder for new projects."""
    workspace = settings.workspace_root if settings.workspace_root is not None else default_workspace_root()
    clash = _workspace_clash(settings, settings.workspace_root, _entry_paths(planned))
    if clash is None:
        return None
    path, how = clash
    first = {"directory_grant_roots": "A folder agents may read", "writable_folders": "A folder for receiving work", "project_roots": "A folder people may add projects from"}[key]
    tail = ", or agents could read other projects" if key == "directory_grant_roots" else ", because those folders must stay apart from the projects"
    relation = {"same": "cannot be the folder for new projects", "inside": "cannot contain the folder for new projects", "around": "cannot be inside the folder for new projects"}[how]
    way = "Choose a different folder" if how == "same" else "Choose a folder outside it"
    return _plain_no("FOLDER", f"{first} ({path}) {relation} ({workspace}){tail}. {way}, or first change Folder for new projects.")


@dataclass(frozen=True)
class Key:
    name: str
    title: str
    does: str
    effect: str
    parse: Callable[[Settings, dict[str, Any], str], Any]
    current: Callable[[Settings], Any]
    clearable: bool = False
    terminal_only: bool = False  # True: changed only at the controller's own terminal, never from the web Admin page
    kind: str = "scalar"        # "scalar" (--set/--clear), "list" (--add/--remove) or "endpoint" (--endpoint ENDPOINT_ID --set)


def _worker_limit(_settings: Settings, _body: dict[str, Any], text: str) -> int:
    if not re.fullmatch(r"[0-9]+", text.strip()):
        raise _no("VALUE", f"{text[:60]!r} is not a usable worker limit.", "worker_limit is a whole number of workers, 1 or more.", "give digits only, for example --set 3.")
    value = int(text)
    if value < 1:
        raise _no("VALUE", "A worker limit of 0 would allow no work to start.", "worker_limit is how many workers may run at once, so it is 1 or more.", "give a number from 1 up, for example --set 3.")
    return value


def _qualification_parallel(_settings: Settings, _body: dict[str, Any], text: str) -> int:
    if not re.fullmatch(r"[0-9]+", text.strip()):
        raise _no("VALUE", f"{text[:60]!r} is not a usable number of servers.", "qualification_parallel is a whole number of servers, from 1 to 8.", "give digits only, for example --set 2.")
    value = int(text)
    if value < 1 or value > 8:
        raise _no("VALUE", f"{value} servers at the same time is outside what guided setup allows.", "qualification_parallel is how many servers guided setup qualifies at once, from 1 to 8; 0 would qualify none and a very high number could overload the machine.", "give a number from 1 to 8, for example --set 2.")
    return value


def _whole_number(text: str, what: str, rule: str, example: str) -> int:
    if not re.fullmatch(r"[0-9]+", text.strip()):
        raise _no("VALUE", f"{text[:60]!r} is not a usable {what}.", f"{rule}, as a whole number.", f"give digits only, for example --set {example}.")
    return int(text)


def _project_size_cap(_settings: Settings, _body: dict[str, Any], text: str) -> int:
    value = _whole_number(text, "number of MiB", f"project_size_cap_mib is the most an added project may hold, {ps.SIZE_MIN} to {ps.SIZE_MAX} MiB", str(ps.SIZE_DEFAULT))
    try:
        return ps.check_size_cap(value)
    except ps.ProjectSourceError as exc:
        raise _no("VALUE", f"{value} MiB is outside what a project size cap may be.", str(exc)[:400], f"give a number from {ps.SIZE_MIN} to {ps.SIZE_MAX}, for example --set {ps.SIZE_DEFAULT}.") from None


_GIB = 1024 ** 3


def gib_words(value: int) -> str:
    """A byte count in GiB for people: whole GiB as is, otherwise two decimals (a very small one in MiB or bytes)."""
    if value >= _GIB // 100:
        return f"{value // _GIB} GiB" if value % _GIB == 0 else f"{value / _GIB:.2f} GiB"
    return f"{value} bytes"


def _workspace_estimate(_settings: Settings, _body: dict[str, Any], text: str) -> int:
    """GiB or bytes: a whole number up to 1024 is GiB (so 4 is 4 GiB), a larger one is bytes; an optional unit (GiB, MiB or bytes) says which."""
    match = re.fullmatch(r"([0-9]+)\s*(gib|mib|bytes|byte|b)?", text.strip().lower())
    if match is None:
        raise _no("VALUE", f"{text[:60]!r} is not a usable workspace estimate.", "workspace_estimate_default_bytes is the default estimate of a job's workspace: a whole number of GiB (1 to 1024) or of bytes, 2 GiB unless changed.", "give digits only, for example --set 2 (GiB) or --set 4294967296 (bytes).")
    number, unit = int(match.group(1)), match.group(2)
    value = number * _GIB if unit == "gib" or (unit is None and number <= 1024) else number * 1024 ** 2 if unit == "mib" else number
    if not 1 <= value <= WORKSPACE_ESTIMATE_MAX:
        raise _no("VALUE", f"{text.strip()[:60]} is outside what a workspace estimate may be.", "The estimate is at least 1 byte and at most 1 TiB (1024 GiB); 0 or a negative number is not an estimate, and an absurdly large one would make every job look too big to run.", "give a number from 1 to 1024 (GiB), for example --set 2.")
    return value


def _model_watch_seconds(_settings: Settings, _body: dict[str, Any], text: str) -> int:
    value = _whole_number(text, "number of seconds", "model_watch_seconds is how often the model servers are checked: 0 (never) or 60 to 3600 seconds", "300")
    if value != 0 and not 60 <= value <= 3600:
        raise _no("VALUE", f"{value} seconds is outside what the model check allows.", "The check reads each model server; it is 0 (switched off) or from 60 seconds (1 minute) to 3600 seconds (1 hour), so it is neither too busy nor too rare to be useful. The check never stops work.", "give 0 to switch it off, or a number from 60 to 3600, for example --set 300.")
    return value


def _assessment_timeout(_settings: Settings, _body: dict[str, Any], text: str) -> int:
    value = _whole_number(text, "number of seconds", "assessment_run_timeout_seconds is the longest an assessment run may take: 900 to 172800 seconds", "21600")
    if not 900 <= value <= 172_800:
        raise _no("VALUE", f"{value} seconds is outside what an assessment run may be given.", "A run that has no final status in this time ends as an error; below 900 seconds (15 minutes) a normal run would be cut off, and above 172800 seconds (2 days) a stuck one would hold its place for too long.", "give a number from 900 to 172800, for example --set 21600 (six hours).")
    return value


def _advance_request_hours(_settings: Settings, _body: dict[str, Any], text: str) -> int:
    value = _whole_number(text, "number of hours", "environment_advance_request_hours is how long a requested start of an environment's parts stays valid: 1 to 168 hours", "24")
    if not 1 <= value <= 168:
        raise _no("VALUE", f"{value} hours is outside what a start request may be given.", "environment_advance_request_hours must be between 1 and 168 (one week). A start request older than this is dropped and asked for again, so a stale request never starts work long after it was asked for.", "give a number from 1 to 168, for example --set 24.")
    return value


def _strict_transport(_settings: Settings, _body: dict[str, Any], text: str) -> bool:
    word = text.strip().lower()
    if word not in ("true", "false"):
        raise _no("VALUE", f"{text[:40]!r} is not true or false.", "listener_strict_transport_security makes the https listener tell browsers to use https only for this name.", "give --set true or --set false.")
    return word == "true"


def _remembered_days(_settings: Settings, _body: dict[str, Any], text: str) -> int:
    value = _whole_number(text, "number of days", "remembered_sign_in_days is how many days a remembered sign-in lasts: 0 to 30 (0: not offered)", "30")
    if not 0 <= value <= 30:
        raise _no("VALUE", f"{value} days is outside what a remembered sign-in may be given.", "remembered_sign_in_days must be 0 to 30 days; 0 means remembering is not offered.", "give a whole number from 0 to 30.")
    return value


def _inference_slots(_settings: Settings, _body: dict[str, Any], text: str) -> int:
    value = _whole_number(text, "number of requests", "inference_slots is how many model requests may run at the same time: 1 to 64", "2")
    if not 1 <= value <= 64:
        raise _no("VALUE", f"{value} model requests at the same time is outside what the controller allows.", "inference_slots is how many requests may reach the model at once, from 1 to 64; 0 would allow none and a very high number would only queue them at the model server.", "give a number from 1 to 64, for example --set 2.")
    return value


def _workspace_folder(settings: Settings, _body: dict[str, Any], text: str) -> str:
    value = (text or "").strip()
    try:
        _workspace_root(Path(settings.root).expanduser().resolve(), value)      # the check the controller makes at load, so a folder this accepts loads
    except ConfigurationError as exc:
        raise _no("VALUE", f"{value[:80]!r} cannot be the folder for new projects.", str(exc).replace("controller config ", "")[:400],
                  "give an absolute folder path, or one that starts with ~/, that is a dedicated projects folder, for example ~/dev/projects (not your home folder, the controller folder or a folder around it).") from None
    return value


def _service_units(settings: Settings) -> dict[str, str]:
    """Each endpoint's qualification service, in words (the local unit, or the enrolled machine's service)."""
    found = {endpoint: unit + (" (system service)" if system else "") for endpoint, unit, system in settings.qualification_service_units}
    found.update({endpoint: f"{service} on machine {machine}" for endpoint, machine, service in settings.qualification_machine_services})
    return dict(sorted(found.items()))


def _full_path(text: str, label: str) -> str:
    """The wizard's check for a path: written in full (``~`` allowed), then normalised."""
    given = text.strip()
    path = os.path.expanduser(given) if given else ""
    if not path.startswith("/"):
        raise _no("VALUE", f"{given[:80]!r} is not a full path.", f"{label} must be written as a full path starting with /, not a name or a relative path.", "give the full path, for example --set /opt/example/bin/agent.")
    return os.path.normpath(path)


def _agent_program(_settings: Settings, _body: dict[str, Any], text: str) -> str:
    path = _full_path(text, "The agent tool's program")
    if not (os.path.isfile(path) and os.access(path, os.X_OK)):
        raise _no("VALUE", f"{path[:80]!r} is not a program that can be run.", "Workers are launched with this program, so it must be an existing file the controller can run.", "give the full path of the installed agent command-line tool, then try again.")
    return path


def _agent_config_folder(_settings: Settings, _body: dict[str, Any], text: str) -> str:
    path = _full_path(text, "The agent tool's configuration folder")
    if not os.path.isdir(path):
        raise _no("VALUE", f"{path[:80]!r} is not an existing folder.", "This command only points at a folder that is already there; it does not create one.", "create the folder yourself, or run the agent tool once so it makes its own, then try again.")
    return path


def _profile(settings: Settings, _body: dict[str, Any], text: str) -> str:
    name = text.strip()
    if not _PROFILE_NAME.fullmatch(name):
        raise _no("VALUE", f"{name[:60]!r} is not a usable policy profile name.", "A profile name uses letters, digits, dots, dashes and underscores.", "give the name of a profile the controller defines (forgecommand setup setting list shows them).")
    try:
        raw = policy_store.live_policies_body(settings)   # the controller's current version (policy_store), not a file that may be older
        profiles = raw.get("profiles") if isinstance(raw, dict) else None
    except (OSError, ValueError, ConductorError):
        raise _no("PROFILES", "The controller's operating-policy file could not be read.", "The profile can only be set to one that file lists.",
                  "check that the controller's policies are in place (forgecommand doctor), then try again.") from None
    names = sorted(profiles) if isinstance(profiles, dict) else []
    if name not in names:
        raise _no("PROFILE_UNKNOWN", f"The controller defines no operating-policy profile called {name!r}.", "New projects and imported folders are registered with this profile, so it must exist.",
                  "use one of: " + (", ".join(names) if names else "(none defined)") + ".")
    return name


def _utility_url(settings: Settings, body: dict[str, Any], text: str) -> str:
    url = text.strip()
    state = Path(settings.database).parent
    try:
        policy = se.bind_policy(body.get("inference_network_policy"), state, state, settings.endpoint_urls())   # the controller's own seam, so a machine or pinned TLS address is judged as the controller will
        require_allowed_inference_url(url, policy, "inference_utility_url")
    except ConfigurationError as exc:
        raise _no("VALUE", f"{url[:80]!r} is not an address the controller accepts for the utility model.", str(exc)[:300],
                  "give the model server's address with a literal IP, for example http://127.0.0.1:8000/v1 (an address off this machine must first be declared with: forgecommand setup endpoint add).") from None
    return url


def _utility_enabled(_settings: Settings, _body: dict[str, Any], text: str) -> bool:
    word = text.strip().lower()
    if word not in ("true", "false"):
        raise _no("VALUE", f"{text[:40]!r} is not true or false.", "inference_utility_enabled switches the optional utility model on or off.", "give --set true or --set false.")
    return word == "true"


def _protected(settings: Settings) -> list[tuple[str, str, bool]]:
    return _protected_folders(Path(settings.root), settings.workspace_root)


def _clean_path(text: str) -> str:
    value = (text or "").strip()
    if not value:
        raise _no("VALUE", "No folder path was given.", "A folder is named by its absolute path.", "give the path, for example /srv/example/shared.")
    return value


def _checked_list(key: str, planned: list[Any], settings: Settings) -> None:
    """The planned list must pass the very checks the controller makes when it starts (``directory_grants.load_roots`` / ``writable_folders.load``)."""
    refusal = _added_folder_refusal(settings, key, planned)
    if refusal is not None:
        raise refusal
    try:
        (dg.load_roots if key == "directory_grant_roots" else wf.load)(planned, protected=_protected(settings))
    except dg.DirectoryGrantError as exc:
        raise _no("VALUE", f"That folder cannot be used for {key}.", str(exc).replace(" " + dg.REPAIR_NEXT, "")[:600], "fix the path (it must be an existing folder, not inside the project, controller or system folders) and try again.") from None


def _origin(text: str, key: str) -> str:
    """NF3f: one origin in the form a browser sends it, by the one check the controller makes at load and start (``workstation_setup.normalize_api_origin``)."""
    from . import workstation_setup as ws
    try:
        return ws.typed_origin(text or "")[0]
    except ConfigurationError as exc:
        raise _no("VALUE", f"{(text or '')[:80]!r} cannot be used for {key}.", str(exc).removeprefix("setup: ")[:400], "give the address the browser shows, scheme://host[:port], for example https://ops.example.internal (no path, no wildcard).") from None


def _origin_plan(items: list[Any], key: str, add: str | None, remove: str | None) -> list[Any]:
    from . import workstation_setup as ws
    if remove is not None:
        try:
            wanted = _origin(remove, key)
        except mc.ModelChangeRefusal:
            wanted = remove.strip()          # (a saved entry that is not an origin can still be removed by its text)
        matches = [item for item in items if item == wanted or item == remove.strip()]
        if not matches:
            raise _no("ABSENT", f"{wanted!r} is not in {key}.", "Only a listed entry can be removed.", "use one of: " + (", ".join(map(str, items)) if items else "(the list is empty)") + ".")
        return [item for item in items if item not in matches]
    origin = _origin(add or "", key)
    if origin in items:
        return items
    planned = [*items, origin]
    if len(planned) > ws.MAX_API_ORIGINS:
        raise _no("VALUE", f"{key} would list more than {ws.MAX_API_ORIGINS} addresses.", "The list is kept short on purpose.", "remove one first: forgecommand setup setting api_allow_origins --remove ADDRESS.")
    return planned


def _proxy_plan(items: list[Any], key: str, add: str | None, remove: str | None) -> list[Any]:
    from . import workstation_setup as ws
    if remove is not None:
        try:
            wanted = ws.normalize_trusted_proxy(remove)
        except ConfigurationError:
            wanted = remove.strip()          # (a saved entry that is not valid can still be removed by its text)
        matches = [item for item in items if item == wanted or item == remove.strip()]
        if not matches:
            raise _no("ABSENT", f"{wanted[:80]!r} is not in {key}.", "Only a listed entry can be removed.", "use one of: " + (", ".join(map(str, items)) if items else "(the list is empty)") + ".")
        return [item for item in items if item not in matches]
    try:
        entry = ws.normalize_trusted_proxy(add or "")
    except ConfigurationError as exc:
        raise _no("VALUE", f"{(add or '')[:80]!r} cannot be used for {key}.", str(exc).removeprefix("setup: ")[:400], "give the gateway's address or network, for example 192.0.2.0/24 or 2001:db8::/32 (no names, and not 0.0.0.0/0).") from None
    if entry in items:
        return items
    planned = [*items, entry]
    if len(planned) > ws.MAX_TRUSTED_PROXIES:
        raise _no("VALUE", f"{key} would list more than {ws.MAX_TRUSTED_PROXIES} entries.", "The list is kept short on purpose.", "remove one first: forgecommand setup setting trusted_proxies --remove VALUE.")
    return planned


def _known_accounts(settings: Settings) -> set[str]:
    """The ids of the accounts that exist and are not removed, read from the controller database without writing (none when it cannot be read)."""
    from .database import ReadOnlyDatabase
    try:
        db = ReadOnlyDatabase(settings.database)
        removed = {str(row[0]) for row in db.query("SELECT account_id FROM account_removals")}
        return {str(row[0]) for row in db.query("SELECT account_id FROM accounts")} - removed
    except Exception:  # noqa: BLE001 - an unreadable database means no account can be named (fail closed)
        return set()


def _names(value: Any) -> list[str]:
    """Names given as repeated options, comma-separated text, or a list; empty items are dropped."""
    items = [value] if isinstance(value, str) else list(value or [])
    return [part.strip() for item in items for part in str(item).split(",") if part.strip()]


def _allowed(settings: Settings, text: str | None, key: str) -> str | list[str]:
    if text is None or not text.strip():
        raise _no("ALLOWED", f"A folder in {key} needs to say who may add projects from it.", "Without that, anyone or no one could, and neither is chosen for you.", "add --allowed everyone, or --allowed ID[,ID] with the account ids.")
    names = _names(text)
    if [name.lower() for name in names] == [ps.EVERYONE]:
        return ps.EVERYONE
    if not names or any(name.lower() == ps.EVERYONE for name in names):
        raise _no("ALLOWED", "--allowed is either everyone or a list of account ids, not both.", "A list that includes everyone is the same as everyone.", "give --allowed everyone, or only account ids.")
    known = _known_accounts(settings)
    missing = [name for name in names if name not in known]
    if missing:
        raise _no("ACCOUNT", f"There is no account {', '.join(repr(name[:80]) for name in missing[:5])}.", "An unknown account could never use the folder, and a mistyped id would hide that.",
                  "use the id the Admin page shows for the person (forgecommand account list), or --allowed everyone.")
    return list(dict.fromkeys(names))


def _roots_plan(settings: Settings, items: list[Any], key: str, add: str | None, remove: str | None, allowed: str | None) -> list[Any]:
    if remove is not None:
        if allowed is not None:
            raise _no("FORM", "--allowed is only for adding a folder.", "A removal names the folder by its path.", "leave --allowed out.")
        path = _clean_path(remove)
        matches = [item for item in items if isinstance(item, dict) and item.get("path") == path]
        if not matches:
            listed = [str(item.get("path")) for item in items if isinstance(item, dict)]
            raise _no("ABSENT", f"{path!r} is not in {key}.", "Only a listed entry can be removed.", "use one of: " + (", ".join(listed) if listed else "(the list is empty)") + ".")
        return [item for item in items if item not in matches]
    path = _clean_path(add or "")
    entry: Any = {"path": path, "allowed": _allowed(settings, allowed, key)}
    existing = [item for item in items if isinstance(item, dict) and item.get("path") == path]
    if existing and existing[0] == entry:
        return items
    if existing:
        raise _no("EXISTS", f"{path!r} is already in {key} with a different choice of who may add from it.", "Each folder has one choice.", f"remove it first: forgecommand setup setting {key} --remove {shlex.quote(path)}, then add it again.")
    planned = [*items, entry]
    refusal = _added_folder_refusal(settings, key, planned)
    if refusal is not None:
        raise refusal
    try:
        ps.load_roots(planned, protected=_protected(settings))
    except dg.DirectoryGrantError as exc:
        raise _no("VALUE", f"That folder cannot be used for {key}.", str(exc).replace(" " + dg.REPAIR_NEXT, "")[:600], "fix the path (an existing folder that the controller's account owns, not inside the project, controller or system folders) and try again.") from None
    return planned


def _hosts_plan(items: list[Any], key: str, add: str | None, remove: str | None, provider: str | None, profiles: Any, networks: Any) -> list[Any]:
    try:
        if remove is not None:
            if provider is not None or profiles or networks:
                raise _no("FORM", "--provider, --profile and --network are only for adding a host.", "A removal names the host by its address.", "leave them out.")
            wanted = ps.parse_host_text(remove)
            matches = [item for item in items if isinstance(item, dict) and _entry_key(item) == wanted]
            if not matches:
                listed = [f"{item.get('scheme')}://{item.get('host')}:{item.get('port')}" for item in items if isinstance(item, dict)]
                raise _no("ABSENT", f"{remove[:80]!r} is not in {key}.", "Only a listed host can be removed.", "use one of: " + (", ".join(listed) if listed else "(the list is empty)") + ".")
            return [item for item in items if item not in matches]
        scheme, host, port = ps.parse_host_text(add)
        names, nets = _names(profiles), _names(networks)
        if provider is None:
            raise _no("PROVIDER", "A Git host needs its provider.", "The provider says how the host's repository addresses are read.", f"add --provider {' or --provider '.join(ps.provider_names())}.")
        entry = ps.build_host(scheme, host, port, provider.strip().lower(), names, nets, f"{key} entry").to_fact()
        existing = [item for item in items if isinstance(item, dict) and _entry_key(item) == (scheme, host, port)]
        if existing and existing[0] == entry:
            return items
        if existing:
            raise _no("EXISTS", f"{scheme}://{host}:{port} is already in {key} with different details.", "A host is approved once.", f"remove it first: forgecommand setup setting {key} --remove-host {shlex.quote(host)}, then add it again.")
        planned = [*items, entry]
        ps.load_git_hosts(planned)
        return planned
    except ps.ProjectSourceError as exc:
        raise _no("VALUE", f"That host cannot be used for {key}.", str(exc)[:600], "fix the value and try again; for example: forgecommand setup setting project_git_hosts --add-host git.example.test --provider gitlab --profile none.") from None


def _entry_key(item: dict[str, Any]) -> tuple[Any, ...]:
    try:
        return ps.canonical_host(item.get("scheme"), item.get("host"), item.get("port"))
    except ps.ProjectSourceError:
        return (item.get("scheme"), item.get("host"), item.get("port"))


_LIST_EXAMPLES = {"api_allow_origins": "http://example.test:3000", "trusted_proxies": "192.0.2.0/24", "project_roots": "/srv/projects --allowed everyone",
                  "project_git_hosts": "git.example.test --provider gitlab --profile none"}     # every other list setting is a folder list


def _list_plan(settings: Settings, body: dict[str, Any], key: str, add: str | None, remove: str | None, account: str | None, allowed: str | None = None,
               provider: str | None = None, profiles: Any = None, networks: Any = None) -> list[Any]:
    """The list as it would be written; raises a refusal for a bad value.  A duplicate add returns the list unchanged (a no-change plan)."""
    if (add is None) == (remove is None):
        raise _no("FORM", f"Give either --add or --remove for {key}, one of the two.", f"{key} is a list, so it is changed one entry at a time.", f"for example: forgecommand setup setting {key} --add {_LIST_EXAMPLES.get(key, '/srv/example/shared')}" + (" --account none" if key == "writable_folders" else "") + ".")
    current = body.get(key)
    items: list[Any] = list(current) if isinstance(current, list) else []
    if key in ("project_roots", "project_git_hosts"):
        if account is not None:
            raise _no("FORM", f"--account is only for adding a writable folder, not {key}.", f"{key} entries use --allowed (folders) or no account (hosts).", "leave --account out.")
        if key == "project_roots":
            if provider is not None or profiles or networks:
                raise _no("FORM", "--provider, --profile and --network are for project_git_hosts.", "A project folder has none of them.", "leave them out.")
            return _roots_plan(settings, items, key, add, remove, allowed)
        if allowed is not None:
            raise _no("FORM", "--allowed is for project_roots.", "A Git host is not limited to some accounts.", "leave --allowed out.")
        return _hosts_plan(items, key, add, remove, provider, profiles, networks)
    if allowed is not None or provider is not None or profiles or networks:
        raise _no("FORM", "--allowed, --provider, --profile and --network are for project_roots and project_git_hosts.", f"{key} takes none of them.", "leave them out.")
    if key == "trusted_proxies":
        if account is not None:
            raise _no("FORM", "--account is only for adding a writable folder.", "trusted_proxies entries have no account.", "leave --account out.")
        return _proxy_plan(items, key, add, remove)
    if key == "api_allow_origins":
        if account is not None:
            raise _no("FORM", "--account is only for adding a writable folder.", "api_allow_origins entries have no account.", "leave --account out.")
        return _origin_plan(items, key, add, remove)
    folders = key == "writable_folders"
    if account is not None and not (folders and add is not None):
        raise _no("FORM", "--account is only for adding a writable folder.", "directory_grant_roots entries have no account, and a removal names the folder by its path.", "leave --account out.")
    if remove is not None:
        path = _clean_path(remove)
        matches = [item for item in items if (item.get("path") if isinstance(item, dict) else item) == path]
        if not matches:
            listed = [item.get("path") if isinstance(item, dict) else item for item in items]
            raise _no("ABSENT", f"{path!r} is not in {key}.", "Only a listed entry can be removed.", "use one of: " + (", ".join(map(str, listed)) if listed else "(the list is empty)") + ".")
        return [item for item in items if item not in matches]
    path = _clean_path(add or "")
    if folders:
        if account is None:
            raise _no("ACCOUNT", "A writable folder needs an account.", "Each folder belongs to one person's account, or to the workstation only.", "add --account ACCOUNT_ID, or --account none for the workstation only.")
        who: str | None = None if account.strip().lower() == "none" else account.strip()
        entry: Any = {"path": path, "account": who}
        existing = [item for item in items if isinstance(item, dict) and item.get("path") == path]
        if existing and existing[0] == entry:
            return items
        if existing:
            raise _no("EXISTS", f"{path!r} is already a writable folder for a different account.", "Each folder belongs to one account.", f"remove it first: forgecommand setup setting writable_folders --remove {shlex.quote(path)}, then add it again.")
    else:
        entry = path
        if path in items:
            return items
    planned = [*items, entry]
    _checked_list(key, planned, settings)
    return planned


def _endpoint_tier(settings: Settings, body: dict[str, Any], endpoint: str | None, text: str | None, key: str = "capability_tier") -> tuple[list[Any], str]:
    known = [item.endpoint_id for item in settings.inference_endpoints]
    what = {"capability_tier": "tier", "max_risk": "max risk", "slots": "slot count"}[key]
    if not endpoint or not endpoint.strip():
        raise _no("ENDPOINT", f"{key} is set per model server, and none was named.", f"Each endpoint has its own {what}.", "add --endpoint ENDPOINT_ID, one of: " + (", ".join(known) if known else "(none configured)") + ".")
    endpoint = endpoint.strip()
    if endpoint not in known:
        raise _no("ENDPOINT", f"There is no model server called {endpoint[:80]!r}.", f"The {what} belongs to a configured endpoint.", "use one of: " + (", ".join(known) if known else "(none configured)") + ".")
    if key == "slots":
        count_text = (text or "").strip()
        if not count_text.isascii() or not count_text.isdigit() or int(count_text) < 1:
            raise _no("VALUE", f"{(text or '')[:40]!r} is not a whole number above zero.", "The slot count is how many requests the controller sends this server at once.",
                      "give --set 2, for example, and make sure the model server itself allows that many requests at once.")
        return _endpoint_entries(body), int(count_text)
    if key == "max_risk":
        risk = (text or "").strip().upper()
        if risk not in RISK_ORDER:
            raise _no("VALUE", f"{(text or '')[:40]!r} is not a risk.", "The risks are LOW, MEDIUM, HIGH and CRITICAL.", "give --set LOW, --set MEDIUM, --set HIGH or --set CRITICAL.")
        entries = _endpoint_entries(body)
        return entries, risk
    tier = (text or "").strip()
    if not is_known_tier(tier):
        raise _no("VALUE", f"{tier[:40]!r} is not a capability tier.", "The tiers are basic, standard and advanced.", "give --set basic, --set standard or --set advanced.")
    return _endpoint_entries(body), normalize_tier(tier)


def _endpoint_entries(body: dict[str, Any]) -> list[Any]:
    pool = body.get("inference_endpoints")
    entries = pool.get("endpoints") if isinstance(pool, dict) else None
    if not isinstance(entries, list):
        raise _no("LEGACY", "This configuration describes its model with the older inference_primary_* keys, which carry no per-server setting.", "There is no entry to change.", "move the model into inference_endpoints first (forgecommand model change does this), then run this again.")
    return entries


def _endpoint_service_clear(settings: Settings, body: dict[str, Any], endpoint: str | None, text: str | None) -> list[str]:
    """The endpoints that keep a qualification service once ``endpoint``'s entry is removed.  Clear only: an entry is set with ``setup endpoint telemetry``."""
    known = [item.endpoint_id for item in settings.inference_endpoints]
    units = body.get("qualification_service_units")
    listed = sorted(units) if isinstance(units, dict) else []
    if text is not None:
        raise _no("FORM", "qualification_service_units can only be cleared here, not set.", "Choosing a service needs the machine or unit name checked, which the telemetry setup does.", "to choose one, see: forgecommand setup endpoint telemetry --help. To stop using one, give --clear with --endpoint and one of: " + (", ".join(listed) if listed else "(none has a service)") + ".")
    if not endpoint or not endpoint.strip():
        raise _no("ENDPOINT", "The model server service is cleared per model server, and none was named.", "Each endpoint has its own entry.", "add --endpoint ENDPOINT_ID, one of: " + (", ".join(listed) if listed else "(none has a service)") + ".")
    endpoint = endpoint.strip()
    if endpoint not in known:
        raise _no("ENDPOINT", f"There is no model server called {endpoint[:80]!r}.", "A service belongs to a configured endpoint.", "use one of: " + (", ".join(known) if known else "(none configured)") + ".")
    if not isinstance(units, dict) or endpoint not in units:
        raise _no("ABSENT", f"{endpoint!r} has no qualification service to stop using.", "Only an endpoint that has one can be cleared.", "use one of: " + (", ".join(listed) if listed else "(none has a service)") + ".")
    return [name for name in listed if name != endpoint]


def _not_scalar(_settings: Settings, _body: dict[str, Any], _text: str) -> Any:
    raise AssertionError("list and endpoint keys are planned by _list_plan / _endpoint_tier, never parsed as one value")


def _tiers(settings: Settings) -> dict[str, str]:
    return {item.endpoint_id: item.capability_tier for item in settings.inference_endpoints}


def _risks(settings: Settings) -> dict[str, str]:
    return {item.endpoint_id: item.max_risk for item in settings.inference_endpoints}


def _slots(settings: Settings) -> dict[str, int]:
    return {item.endpoint_id: item.slots for item in settings.inference_endpoints}


KEYS: dict[str, Key] = {key.name: key for key in (
    Key("worker_limit", "Workers at the same time", "How many workers may run work at the same time.", LIVE_NEXT_WORK, _worker_limit, lambda s: s.worker_limit),
    Key("qualification_parallel", "Servers qualified at the same time", "How many servers' qualification runs guided setup may run at the same time (1 to 8; 2 unless changed).", LIVE_NEXT_QUALIFICATION, _qualification_parallel, lambda s: s.qualification_parallel),
    Key("omp_executable", "Agent tool program", "The full path of the agent command-line tool program that workers are launched with.", LIVE_AGENT_PROGRAM, _agent_program, lambda s: s.omp_executable, terminal_only=True),
    Key("omp_configuration_root", "Agent tool configuration folder", "The existing folder that holds the agent tool's configuration (it is not created for you).", LIVE_NEXT_WORK, _agent_config_folder, lambda s: str(s.omp_configuration_root), terminal_only=True),
    Key("workspace_policy_profile", "Policy for new projects", "The operating-policy profile that new projects and imported folders are registered with.", LIVE_NEXT_WORK, _profile, lambda s: s.workspace_policy_profile),
    Key("inference_utility_url", "Utility model address", "The address of the optional utility model server (none is configured by default).", LIVE_NEXT_WORK, _utility_url, lambda s: s.inference_utility_url, clearable=True),
    Key("inference_utility_enabled", "Use the utility model", "Whether the optional utility model is used; it also needs an address.", LIVE_NEXT_WORK, _utility_enabled, lambda s: s.inference_utility_enabled),
    Key("directory_grant_roots", "Folders agents may read", "The folders agents may be given read-only access to (none by default). Change with --add FOLDER or --remove FOLDER.", LIVE_NOW, _not_scalar, lambda s: list(s.directory_grant_roots), kind="list"),
    Key("writable_folders", "Folders for receiving work", "The folders where a person may receive an approved result, each with its account. Change with --add FOLDER --account ID|none or --remove FOLDER.", LIVE_NOW, _not_scalar,
        lambda s: [item.to_fact() for item in s.writable_folders], kind="list"),
    Key("project_roots", "Folders people may add projects from", "The folders a person may add a project from, and who may (everyone or chosen accounts); none by default. Change with --add FOLDER --allowed everyone|ID[,ID] or --remove FOLDER.", LIVE_NOW, _not_scalar,
        lambda s: [item.to_fact() for item in s.project_roots], kind="list"),
    Key("project_git_hosts", "Git hosts projects may come from", "The Git hosts a project may be added from, each with its provider, credential profile names and extra allowed networks; none by default. Change with --add-host ADDRESS --provider NAME --profile NAME (or none) [--network CIDR] or --remove-host ADDRESS.", LIVE_NOW, _not_scalar,
        lambda s: [item.to_fact() for item in s.project_git_hosts], kind="list"),
    Key("project_size_cap_mib", "Largest project that may be added (MiB)", "How large an added project may be, from 1 to 102400 MiB; 2048 unless changed.", LIVE_NOW, _project_size_cap, lambda s: s.project_size_cap_mib),
    Key("workspace_estimate_default_bytes", "Default workspace estimate (GiB)", "The default estimate of the disk a job's workspace needs, given to the worker with each job. It applies only to workers that use the project cache (secure-connection workers that are ready for it); other workers use 2 GiB. 1 byte to 1 TiB, shown in GiB; 2 GiB unless changed. Give GiB (up to 1024) or bytes.", LIVE_NOW, _workspace_estimate, lambda s: s.workspace_estimate_default_bytes, clearable=True),
    Key("api_allow_origins", "Dashboard addresses behind a proxy", "Browser addresses (scheme://host[:port]) that may use the dashboard through a reverse proxy; none by default. An address given with --api-allow-origin when the controller started stays allowed even after you remove it from this list. Change with --add ADDRESS or --remove ADDRESS. To withdraw those addresses, " + START_LINE_STEPS + ". The addresses in this list stay allowed after that.", LIVE_BROWSER, _not_scalar,
        lambda s: list(s.api_allow_origins), kind="list"),
    Key("model_watch_seconds", "How often the model servers are checked", "How often the controller reads each model server to see it is still the one that was qualified: 0 (never) or 60 to 3600 seconds; 300 unless changed. The check never stops work.", LIVE_NEXT_CYCLE, _model_watch_seconds, lambda s: s.model_watch_seconds, clearable=True),
    Key("assessment_run_timeout_seconds", "Longest an assessment run may take", "How long an assessment run may go without a final status before its step ends as an error: 900 to 172800 seconds; 21600 (six hours) unless changed.", LIVE_NEXT_CYCLE, _assessment_timeout, lambda s: s.assessment_run_timeout_seconds, clearable=True),
    Key("environment_advance_request_hours", "How long a requested start of environment parts stays valid", "How long a request to start the ready parts of an environment waits for the controller's next pass before it is dropped and has to be asked for again: 1 to 168 hours; 24 unless changed.", LIVE_NEXT_CYCLE, _advance_request_hours, lambda s: s.environment_advance_request_hours, clearable=True),
    Key("inference_slots", "Model requests at the same time", "How many requests may reach the model at once, from 1 to 64; 2 unless changed. A model server set up with its own slot count keeps that count.", LIVE_NEXT_CYCLE, _inference_slots, lambda s: s.inference_slots, clearable=True),
    Key("workspace_root", "Folder for new projects", "The folder new projects and imported folders are created in (an absolute path, or one starting with ~/); when it is not set the default folder is used. Projects that already exist stay where they are.", LIVE_NEXT_CYCLE, _workspace_folder,
        lambda s: str(s.workspace_root) if s.workspace_root is not None else None, clearable=True),
    Key("trusted_proxies", "Gateways whose forwarded address is believed", "Addresses or networks (such as 192.0.2.0/24) of the gateway or Ingress in front of the controller, so each person's own address is used for the sign-in wait and the audit trail; none by default (only a proxy on this machine is believed). Change with --add VALUE or --remove VALUE.", RESTART_NEEDED, _not_scalar,
        lambda s: list(s.trusted_proxies), kind="list"),
    Key("listener_strict_transport_security", "Tell browsers to use https only", "Whether the controller's own https listener sends Strict-Transport-Security (one year, this name only), so a browser that used https never falls back to plain http for this name; off unless changed. Never sent on plain http. Turn it on only when no plain-http listener shares the name and the certificate is trusted by every browser that uses it.", RESTART_HTTPS, _strict_transport,
        lambda s: s.listener_strict_transport_security, clearable=True),
    Key("remembered_sign_in_days", "How long a remembered sign-in lasts (days)", "How many days a sign-in made with Remember this device lasts, 0 to 30; 30 unless changed. It also ends after 7 days without use (or sooner when this is lower). 0 means Remember this device is not offered. A lower value applies to remembered sign-ins that already exist at their next use.", LIVE_SIGN_IN, _remembered_days,
        lambda s: s.remembered_sign_in_days, clearable=True),
    Key("capability_tier", "Model server capability tiers", "A model server's capability tier (basic, standard or advanced). Change with --endpoint ENDPOINT_ID --set TIER.", LIVE_NOW, _not_scalar, _tiers, kind="endpoint"),
    Key("max_risk", "Model server max risk", "The highest risk of work a model server takes (LOW, MEDIUM, HIGH or CRITICAL); a model server set up with `setup endpoint add` takes LOW. Change with --endpoint ENDPOINT_ID --set RISK.", LIVE_NOW, _not_scalar, _risks, kind="endpoint"),
    Key("slots", "Model server slots", "How many requests the controller sends a model server at once (a whole number, 1 or more); the model server itself must allow that many. Dispatch reads the new count at once; the Fleet record shows it after the server's next qualification. Change with --endpoint ENDPOINT_ID --set N.", LIVE_NOW, _not_scalar, _slots, kind="endpoint"),
    Key("qualification_service_units", "Model server service used by qualification", "The service qualification watches for each model server (a restart of it is evidence for the qualification). Change with --endpoint ENDPOINT_ID --clear to stop using one; choose one with: forgecommand setup endpoint telemetry.", LIVE_NEXT_CYCLE, _not_scalar, _service_units, clearable=True, kind="endpoint"),
)}


LIVE_KEYS = frozenset(name for name, known in KEYS.items() if known.effect in {LIVE_NOW, LIVE_SIGN_IN, LIVE_BROWSER})


def key_names() -> str:
    return ", ".join(KEYS)


def _profile_names(settings: Settings) -> list[str]:
    try:
        raw = policy_store.live_policies_body(settings)
    except (OSError, ValueError, ConductorError):
        return []
    profiles = raw.get("profiles") if isinstance(raw, dict) else None
    return sorted(profiles) if isinstance(profiles, dict) else []


def _written_keys(settings: Settings) -> set[str] | None:
    """The top-level keys controller.json writes now, or None when it cannot be read (a clearable key then counts as written, so Clear stays offered)."""
    try:
        body = json.loads(mc.controller_config_path(settings).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return set(body) if isinstance(body, dict) else None


def _is_written(name: str, written: set[str] | None) -> bool:
    """Whether clearing ``name`` would change the file: it (or, for the utility address, its older spelling) is written.  Unwritten means its default applies already."""
    if written is None:
        return True
    return name in written or (name == "inference_utility_url" and LEGACY_SETTINGS_KEYS["utility_url"] in written)


def listing(settings: Settings) -> dict[str, Any]:
    written = _written_keys(settings)
    rows = [{"key": key.name, "title": key.title, "current": key.current(settings), "does": key.does, "takes_effect": key.effect,
             **({"clearable": True, "written": _is_written(key.name, written)} if key.clearable else {}),
             **({"choices": _profile_names(settings)} if key.name == "workspace_policy_profile" else {})} for key in KEYS.values()]
    return {"settings": rows, "note": "Change one with: forgecommand setup setting KEY --set VALUE (it shows the change first; nothing is written until you confirm). If the controller does not start because one of these settings is invalid, run: forgecommand setup setting repair (it shows what it removes first). Nothing was changed."}


def build(settings: Settings, *, key: str, value: str | None, clear: bool, reason: str | None, add: str | None = None, remove: str | None = None,
          account: str | None = None, endpoint: str | None = None, allowed: str | None = None, provider: str | None = None, profiles: Any = None, networks: Any = None) -> dict[str, Any]:
    """The plan for one key.  Pure reads; the planned file must load before it is offered."""
    known = KEYS.get(key)
    if known is None:
        from .settings_store import SETTINGS_SET_KEYS
        if key in SETTINGS_SET_KEYS:
            raise _no("KEY", f"{key} is kept in the controller's stored settings, so this command does not change it.", "It has its own command, which shows the change and asks y/N.", f"run: forgecommand settings set {key} VALUE (see its values with: forgecommand settings set --help).")
        raise _no("KEY", f"{key[:60]!r} is not a setting this command changes.", f"The settings it changes are: {key_names()}.", "use one of those, or run: forgecommand setup setting list.", raw=True)
    if known.kind != "list" and (add is not None or remove is not None or account is not None):
        raise _no("FORM", f"--add, --remove and --account are for the list settings, not {key}.", "Only directory_grant_roots, writable_folders, api_allow_origins, trusted_proxies, project_roots and project_git_hosts are lists.", f"use --set VALUE for {key}.")
    if known.kind != "list" and (allowed is not None or provider is not None or profiles or networks):
        raise _no("FORM", "--allowed, --provider, --profile and --network are for project_roots and project_git_hosts.", f"{key} takes none of them.", f"use --set VALUE for {key}.")
    if known.kind != "endpoint" and endpoint is not None:
        raise _no("FORM", f"--endpoint is for capability_tier, max_risk, slots and qualification_service_units, not {key}.", "Only those are set per model server.", f"leave --endpoint out for {key}.")
    if known.kind == "list" and (value is not None or clear):
        raise _no("FORM", f"{key} is a list: use --add or --remove, not --set or --clear.", "A list is changed one entry at a time.", f"for example: forgecommand setup setting {key} --add {_LIST_EXAMPLES.get(key, '/srv/example/shared')}.")
    if known.kind != "list" and clear == (value is not None):
        raise _no("FORM", "Give either --set VALUE or --clear, one of the two.", "Both, or neither, does not say what to change.", f"for example: forgecommand setup setting {key} --set VALUE.")
    if clear and not known.clearable:
        raise _no("CLEAR", f"{key} cannot be cleared.", "It always has a value (a default applies when none is written).", "give --set VALUE; run forgecommand setup setting list to see what it does.")
    path = mc.controller_config_path(settings)
    before, body, _status = mc.read_config(path)
    new_body = json.loads(before.decode("utf-8"))
    previous = known.current(settings)
    if known.kind == "list":
        new_value: Any = _list_plan(settings, body, key, add, remove, account, allowed, provider, profiles, networks)
    elif key == "qualification_service_units":
        kept = _endpoint_service_clear(settings, body, endpoint, value)
        new_value = kept
        units = {name: new_body["qualification_service_units"][name] for name in kept}
        if units:
            new_body["qualification_service_units"] = units
        else:
            new_body.pop("qualification_service_units")      # (absent means none)
    elif known.kind == "endpoint":
        entries, new_value = _endpoint_tier(settings, body, endpoint, value, key)
        for item in new_body["inference_endpoints"]["endpoints"]:
            if isinstance(item, dict) and str(item.get("endpoint_id", "")).strip() == (endpoint or "").strip() and item.get("retired") is not True:
                item[key] = new_value
    else:
        new_value = None if clear else known.parse(settings, body, value or "")
    if known.kind != "scalar":
        if known.kind == "list":
            new_body[key] = new_value
    elif clear:
        new_body.pop(key, None)
        if key == "inference_utility_url":
            new_body.pop(LEGACY_SETTINGS_KEYS["utility_url"], None)      # an older spelling of the same setting would otherwise bring the address back
    else:
        new_body[key] = new_value
    after = mc.render_config(new_body)
    if key == "workspace_root":
        try:
            workspace_after = _workspace_root(Path(settings.root).expanduser().resolve(), new_body.get("workspace_root"))
        except ConfigurationError:
            workspace_after = None      # (the load check below words a bad folder)
        refusal = _new_projects_folder_refusal(settings, workspace_after, new_body)
        if refusal is not None:
            raise refusal
    try:
        loaded = Settings.from_body(Path(settings.root), json.loads(after.decode("utf-8")))
    except ConfigurationError as exc:
        raise _no("INVALID", "The configuration this would write does not load.", str(exc)[:400], "check the value and try again, or report this message.") from None
    after_value = known.current(loaded)
    inputs = {"key": key, "value": new_value, "clear": clear, "reason": reason}
    if key == "qualification_service_units":
        inputs = {"key": key, "endpoint": (endpoint or "").strip(), "clear": True, "keeps": new_value, "reason": reason}
    if known.kind == "list" or key in ("capability_tier", "max_risk", "slots"):
        inputs = {"key": key, "add": add, "remove": remove, "account": account, "endpoint": endpoint, "value": new_value, "reason": reason}
        if key in ("project_roots", "project_git_hosts"):
            inputs.update({"allowed": allowed, "provider": provider, "profiles": _names(profiles), "networks": _names(networks)})
    digest = se._sha(se._canonical({"action": "setting", "before_sha256": se._sha(before), "after_sha256": se._sha(after), "inputs": inputs}))
    note = None
    if key == "inference_utility_enabled" and after_value is True and not loaded.inference_utility_url:
        note = "The utility model is switched on but has no address, so doctor will report it as not set up. Give it one with: forgecommand setup setting inference_utility_url --set URL."
    if key == "api_allow_origins" and add is not None:
        from . import workstation_setup as ws
        saved, slash = ws.typed_origin(add)
        if slash:
            note = f"Saved as {saved} (the trailing / is not part of a dashboard address)."
    if key == "api_allow_origins" and remove is not None:
        note = _start_line_note([item for item in previous if item not in after_value], Path(settings.database).parent)
    if key == "workspace_root":
        note ="Projects that already exist stay where they are; only new projects and imported folders use the new folder. A folder left over from a crash in the old place is cleaned up only when the controller next starts."
    return {"key": key, "changed_keys": {key: {"before": previous, "after": after_value}}, "takes_effect": known.effect, "before_sha256": se._sha(before), "after_sha256": se._sha(after),
            "unchanged": previous == after_value and before == after, "inputs": inputs, "digest": digest, "note": note, "_after": after, "_before": before, "_expected": after_value}


def _start_line_note(removed: list[Any], state_dir: Path) -> str | None:
    """Issues row 151: a removed dashboard address that the running controller's start line (``--api-allow-origin``) also allows stays allowed; say so and name the way to withdraw it."""
    from .intents import api_listener_status
    try:
        line = {str(item).rstrip("/") for item in api_listener_status(state_dir).get("start_line_origins") or []}
    except (OSError, ValueError):
        return None
    kept = [str(item) for item in removed if str(item).rstrip("/") in line]
    if not kept:
        return None
    return (f"{kept[0]} stays allowed after this change, because the controller's start line also allows it. "      # (a remove takes one address)
            "To withdraw it, " + START_LINE_STEPS + ".")


AGENT_PATH_KEYS =tuple(name for name, key in KEYS.items() if key.title.startswith("Agent tool"))


def apply(settings: Settings, plan: dict[str, Any], *, actor: str) -> dict[str, Any]:
    key = plan["key"]
    return se.apply(settings, plan, actor=actor, action="setup setting", record_directory=RECORD_DIRECTORY,
                    check=lambda loaded: _check_loaded(loaded, key, plan["_expected"]))


def _check_loaded(loaded: Settings, key: str, expected: Any) -> None:
    if KEYS[key].current(loaded) != expected:
        raise ConfigurationError(f"{key} did not read back as the value that was written")


def add_parser(setup_sub: Any) -> None:
    parser = setup_sub.add_parser("setting", help="change one controller setting, or `repair` one that stops the controller loading (worker_limit, qualification_parallel, omp_executable, omp_configuration_root, workspace_policy_profile, inference_utility_url, inference_utility_enabled, directory_grant_roots, writable_folders, api_allow_origins, trusted_proxies, capability_tier, max_risk, model_watch_seconds, assessment_run_timeout_seconds, inference_slots, workspace_root, qualification_service_units) without editing a file",
                                  description="`setup setting KEY --set VALUE` shows the exact change and a digest and writes nothing; run it again with --confirm DIGEST to make it. "
                                              "`setup setting repair` is for a configuration that does not load: it shows which invalid entries or sections it would drop and why, and writes nothing until you run it again with --confirm DIGEST. "
                                              "`setup setting list` shows each setting, its current value, what it does and when a change takes effect. "
                                              "The two folder lists, api_allow_origins and trusted_proxies take --add and --remove (writable_folders also --account ID, or --account none for the workstation only); capability_tier takes --endpoint ENDPOINT_ID --set basic|standard|advanced, and max_risk --endpoint ENDPOINT_ID --set LOW|MEDIUM|HIGH|CRITICAL. model_watch_seconds, assessment_run_timeout_seconds, inference_slots and workspace_root take --set VALUE, or --clear to go back to the default. qualification_service_units takes --endpoint ENDPOINT_ID --clear only (choose a service with: forgecommand setup endpoint telemetry).")
    parser.add_argument("key", metavar="KEY", help=f"a setting ({key_names()}), `list` to show them all, or `repair` to drop what stops the configuration loading")
    parser.add_argument("--set", dest="value", metavar="VALUE", help="the new value")
    parser.add_argument("--add", metavar="FOLDER_OR_ADDRESS", help="add a folder to directory_grant_roots or writable_folders, or an address to api_allow_origins or trusted_proxies")
    parser.add_argument("--remove", metavar="FOLDER_OR_ADDRESS", help="remove a folder from directory_grant_roots or writable_folders, or an address from api_allow_origins or trusted_proxies")
    parser.add_argument("--add-host", metavar="ADDRESS", help="project_git_hosts: approve a Git host, as a URL (ssh://git.example.test:2222) or host[:port] (https unless a URL says otherwise)")
    parser.add_argument("--remove-host", metavar="ADDRESS", help="project_git_hosts: stop approving a Git host")
    parser.add_argument("--allowed", metavar="WHO", help="project_roots --add: everyone, or the account ids (comma-separated) that may add projects from the folder")
    parser.add_argument("--provider", metavar="NAME", help=f"project_git_hosts --add-host: {' or '.join(ps.provider_names())}")
    parser.add_argument("--profile", metavar="NAME", action="append", help="project_git_hosts --add-host: a credential profile name the host may use, or none (repeat for more)")
    parser.add_argument("--network", metavar="CIDR", action="append", help="project_git_hosts --add-host: an extra network the host may be reached on, such as 10.1.2.0/24 (repeat for more; none means public addresses only)")
    parser.add_argument("--account", metavar="ID", help="writable_folders --add: the account that may use the folder, or none for the workstation only")
    parser.add_argument("--endpoint", metavar="ENDPOINT_ID", help="capability_tier, max_risk, slots or qualification_service_units: the model server it applies to")
    parser.add_argument("--clear", action="store_true", help="remove the value, so the default applies (inference_utility_url, model_watch_seconds, assessment_run_timeout_seconds, environment_advance_request_hours, inference_slots, workspace_root, listener_strict_transport_security, remembered_sign_in_days; with --endpoint ENDPOINT_ID for qualification_service_units)")
    parser.add_argument("--reason", help="why, recorded beside the backup")
    parser.add_argument("--plan", action="store_true", help="show the exact change and the digest that confirms it, then stop (the default)")
    parser.add_argument("--confirm", metavar="DIGEST", help="make the change the plan showed; refused if the file or an input differs from the plan")


def run(args: argparse.Namespace) -> int:
    if getattr(args, "key", None) in AGENT_PATH_KEYS:
        from .config import allowing_unset_agent_paths
        with allowing_unset_agent_paths():          # the shipped placeholder must not stop the command that replaces it
            return _run(args)
    return _run(args)


def _run(args: argparse.Namespace) -> int:
    from . import cli
    try:
        if args.key == "repair":
            return _run_repair(args)
        settings = Settings.from_root(cli._root(args.root))
        if args.key == "list":
            cli.emit(listing(settings))
            return cli.EXIT_OK
        confirm = args.confirm.strip().lower() if args.confirm else None
        if confirm is not None and not se.DIGEST.fullmatch(confirm):
            raise _no("DIGEST", "--confirm needs the 64-character digest that the plan printed.", "It binds the change to what you read.", "run the same command without --confirm and copy the digest.")
        add_host, remove_host = getattr(args, "add_host", None), getattr(args, "remove_host", None)
        if (add_host is not None or remove_host is not None) and args.key != "project_git_hosts":
            raise _no("FORM", "--add-host and --remove-host are for project_git_hosts.", f"{args.key} does not list Git hosts.", "use --add / --remove for folder lists.")
        if (add_host is not None and args.add is not None) or (remove_host is not None and args.remove is not None):
            raise _no("FORM", "Give the host once: --add-host or --add, not both.", "They mean the same thing for project_git_hosts.", "use only --add-host ADDRESS.")
        plan = build(settings, key=args.key, value=args.value, clear=args.clear, reason=args.reason, add=add_host if add_host is not None else args.add, remove=remove_host if remove_host is not None else args.remove,
                     account=args.account, endpoint=args.endpoint, allowed=getattr(args, "allowed", None), provider=getattr(args, "provider", None), profiles=getattr(args, "profile", None), networks=getattr(args, "network", None))
        base = {"key": plan["key"], "changes": plan["changed_keys"], "takes_effect": plan["takes_effect"], "unchanged": plan["unchanged"], **({"note": plan["note"]} if plan["note"] else {})}
        if plan["unchanged"]:
            cli.emit({"status": "NO_CHANGE", **base, "next": [f"{args.key} already has that value; nothing was written."]})
            return cli.EXIT_OK
        form = " ".join(part for part in (
            f"--add {shlex.quote(args.add)}" if args.add is not None else "", f"--remove {shlex.quote(args.remove)}" if args.remove is not None else "",
            f"--add-host {shlex.quote(add_host)}" if add_host is not None else "", f"--remove-host {shlex.quote(remove_host)}" if remove_host is not None else "",
            f"--allowed {shlex.quote(args.allowed)}" if getattr(args, "allowed", None) is not None else "", f"--provider {shlex.quote(args.provider)}" if getattr(args, "provider", None) is not None else "",
            " ".join(f"--profile {shlex.quote(name)}" for name in getattr(args, "profile", None) or []), " ".join(f"--network {shlex.quote(name)}" for name in getattr(args, "network", None) or []),
            f"--account {shlex.quote(args.account)}" if args.account is not None else "", f"--endpoint {shlex.quote(args.endpoint)}" if args.endpoint is not None else "",
            "--clear" if args.clear else (f"--set {shlex.quote(args.value)}" if args.value is not None else "")) if part)
        if confirm is None:
            command = f"forgecommand --root {cli._root(args.root)} setup setting {args.key} {form}"
            cli.emit({"status": "PLAN", **base, "digest": plan["digest"], "next": [f"Nothing was changed. To make this change run: {command} --confirm {plan['digest']}"]})
            return cli.EXIT_CONFIRMATION_REQUIRED
        if confirm != plan["digest"]:
            raise _no("PLAN_STALE", "That digest is not this change's digest.", "The file or an input is not what the plan described, or this is a different command.", "make a new plan (the same command without --confirm) and read it again.")
        from .intents import recorded_local_actor
        done = apply(settings, plan, actor=recorded_local_actor(Path(settings.database).parent))
        cli.emit({"status": "SETTING_CHANGED", **base, **done, "next": [f"{args.key} takes effect {plan['takes_effect']}. Undo it by setting the old value the same way."]})
        return cli.EXIT_OK
    except mc.ModelChangeRefusal as exc:
        return cli._refuse(exc.code, exc)
    except (ConductorError, OSError, ValueError) as exc:
        return cli._refuse(cli._error_code(exc), str(exc))


# ------------------------------------------------------------------------------------------------ repair (FC-NOFILE NF3d1)
REPAIR_EFFECTS = {
    "directory_grant_roots": "The dropped folders can no longer be shared with agents; the other folders stay. Add one back with: forgecommand setup setting directory_grant_roots --add FOLDER.",
    "writable_folders": "Approved results can no longer be delivered to the dropped folders; the other folders stay. Add one back with: forgecommand setup setting writable_folders --add FOLDER --account ACCOUNT.",
    "project_roots": "Projects can no longer be added from the dropped folders; the other folders stay. Add one back with: forgecommand setup setting project_roots --add FOLDER --allowed everyone.",
    "project_git_hosts": "Projects can no longer come from the dropped Git hosts; the other hosts stay. Add one back, for example: forgecommand setup setting project_git_hosts --add-host git.example.test --provider gitlab --profile none.",
    "project_size_cap_mib": "The project size cap goes back to its default, 2048 MiB. Change it with: forgecommand setup setting project_size_cap_mib --set N.",
    "workspace_estimate_default_bytes": "The default workspace estimate goes back to 2 GiB. Change it with: forgecommand setup setting workspace_estimate_default_bytes --set N.",
    "api_allow_origins": "The dropped addresses can no longer use the dashboard through a proxy; the other addresses stay. Add one back with: forgecommand setup setting api_allow_origins --add ADDRESS.",
    "trusted_proxies": "No gateway is believed beyond this machine, so sign-in waits and audit rows show the gateway's address until entries are added back with: forgecommand setup setting trusted_proxies --add VALUE.",
    "environment_review_adapter": "The environment review adapter goes back to its disabled default.",
    "inference_network_policy": "Only model servers on this machine are allowed. A model server on another machine is refused until it is declared again with: forgecommand setup endpoint add --private-target.",
    "inference_utility_url": "The utility model address is removed (it is optional and has no default).",
    "inference_utility_enabled": "The utility model setting goes back to its default, off.",
    "qualification_parallel": "Guided setup goes back to qualifying 2 servers at the same time. Change it with: forgecommand setup setting qualification_parallel --set N.",
}
REPAIR_WORDS = "after the controller restarts; restart the controller to apply it"


def _short(item: Any) -> str:
    text = item if isinstance(item, str) else json.dumps(item, sort_keys=True, default=str)
    return text if len(text) <= 160 else text[:157] + "..."


def _drop(repairs: list[dict[str, Any]], section: str, dropped: Any, exc: Exception, index: int | None = None, position: int = 0) -> None:
    reason = str(exc).removeprefix("setup: ").replace(" " + dg.REPAIR_NEXT, "")
    if index is not None:
        reason = reason.replace(f"{section}[{position}]", f"{section}[{index}]", 1)      # (the loader numbers entries among those kept; say the original position)
    repairs.append({"section": section, "dropped": dropped, "reason": reason[:300], "effect": REPAIR_EFFECTS[section]})


def build_repair(root: Path) -> dict[str, Any]:
    """The plan that drops what stops controller.json loading.  Reads the raw file (it need not load); each section is judged by its own load-time check; other sections are never touched."""
    root = Path(root).expanduser().resolve()
    path = root / "config" / "controller.json"
    before, body, _status = mc.read_config(path)
    try:
        Settings.from_body(root, json.loads(before.decode("utf-8")))
    except ConfigurationError:
        pass
    else:
        return {"unchanged": True, "repairs": [], "before_sha256": se._sha(before), "after_sha256": se._sha(before)}
    new_body = json.loads(before.decode("utf-8"))
    repairs: list[dict[str, Any]] = []
    try:
        workspace: Path | None = _workspace_root(root, body.get("workspace_root"))
    except ConfigurationError:
        workspace = None                      # (the load check below names a workspace_root fault; it is not repaired here)
    protected = _protected_folders(root, workspace)
    for key, check in (("directory_grant_roots", lambda entries: dg.load_roots(entries, protected=protected)), ("writable_folders", lambda entries: wf.load(entries, protected=protected)),
                       ("project_roots", lambda entries: ps.load_roots(entries, protected=protected)), ("project_git_hosts", ps.load_git_hosts)):
        items = body.get(key)
        if items is None:
            continue
        if not isinstance(items, list):
            try:
                check(items)
            except dg.DirectoryGrantError as exc:
                _drop(repairs, key, "the whole section", exc)
                new_body[key] = []
            continue
        kept: list[Any] = []
        for index, entry in enumerate(items):
            try:
                check([*kept, entry])           # (each entry is checked with the ones already kept, so an overlap or a repeat drops the later one)
            except dg.DirectoryGrantError as exc:
                _drop(repairs, key, _short(entry), exc, index, len(kept))
            else:
                kept.append(entry)
        if len(kept) != len(items):
            new_body[key] = kept
    origins = body.get("api_allow_origins")
    if origins is not None:
        from . import workstation_setup as ws
        if not isinstance(origins, list):
            try:
                ws.validate_api_allow_origins(origins)
            except ConfigurationError as exc:
                _drop(repairs, "api_allow_origins", "the whole section", exc)
                new_body["api_allow_origins"] = []
        else:
            kept_origins: list[Any] = []
            for entry in origins:
                try:
                    ws.validate_api_allow_origins([*kept_origins, entry])
                except ConfigurationError as exc:
                    _drop(repairs, "api_allow_origins", _short(entry), exc)
                else:
                    kept_origins.append(entry)
            if len(kept_origins) != len(origins):
                new_body["api_allow_origins"] = kept_origins
    proxies = body.get("trusted_proxies")
    if proxies is not None:
        from . import workstation_setup as ws
        if not isinstance(proxies, list):
            _drop(repairs, "trusted_proxies", "the whole section", ConfigurationError("trusted_proxies must be a list"))
            new_body["trusted_proxies"] = []
        else:
            kept_proxies: list[Any] = []
            for entry in proxies:
                try:
                    ws.validate_trusted_proxies([*kept_proxies, entry])
                except ConfigurationError as exc:
                    _drop(repairs, "trusted_proxies", _short(entry), exc)
                else:
                    kept_proxies.append(entry)
            if len(kept_proxies) != len(proxies):
                new_body["trusted_proxies"] = kept_proxies
    if "environment_review_adapter" in body:
        try:
            check_review_adapter(body["environment_review_adapter"])
        except ConfigurationError as exc:
            _drop(repairs, "environment_review_adapter", "the whole section", exc)
            new_body.pop("environment_review_adapter")
    policy = None
    if "inference_network_policy" in body:
        try:
            pool = body.get("inference_endpoints")
            known = {str(item["endpoint_id"]): item["url"] for item in (pool.get("endpoints") if isinstance(pool, dict) and isinstance(pool.get("endpoints"), list) else [])
                     if isinstance(item, dict) and isinstance(item.get("endpoint_id"), str) and isinstance(item.get("url"), str)}   # best effort: the file may not load
            policy = se.bind_policy(body["inference_network_policy"], root / "state", root / "state", known)   # the controller's own seam, so a machine or pinned TLS address is judged as the controller will
        except ConfigurationError as exc:
            _drop(repairs, "inference_network_policy", "the whole section", exc)
            new_body.pop("inference_network_policy")
    legacy = LEGACY_SETTINGS_KEYS["utility_url"]
    url = body.get("inference_utility_url", body.get(legacy))
    if url is not None:
        try:
            if not isinstance(url, str) or not url.strip():
                raise ConfigurationError("inference_utility_url must be a non-empty string when it is set")
            require_allowed_inference_url(url, policy, "inference_utility_url")
        except ConfigurationError as exc:
            _drop(repairs, "inference_utility_url", _short(url), exc)
            new_body.pop("inference_utility_url", None)
            new_body.pop(legacy, None)
    if "inference_utility_enabled" in body and not isinstance(body["inference_utility_enabled"], bool):
        _drop(repairs, "inference_utility_enabled", _short(body["inference_utility_enabled"]), ConfigurationError("inference_utility_enabled must be true or false"))
        new_body.pop("inference_utility_enabled")
    if "project_size_cap_mib" in body:
        try:
            ps.check_size_cap(body["project_size_cap_mib"])
        except ps.ProjectSourceError as exc:
            _drop(repairs, "project_size_cap_mib", _short(body["project_size_cap_mib"]), exc)
            new_body.pop("project_size_cap_mib")
    if "workspace_estimate_default_bytes" in body:
        try:
            _config_workspace_estimate(body["workspace_estimate_default_bytes"])
        except ConfigurationError as exc:
            _drop(repairs, "workspace_estimate_default_bytes", _short(body["workspace_estimate_default_bytes"]), exc)
            new_body.pop("workspace_estimate_default_bytes")
    if "qualification_parallel" in body:
        try:
            _config_qualification_parallel(body)
        except ConfigurationError as exc:
            _drop(repairs, "qualification_parallel", "the whole section", exc)
            new_body.pop("qualification_parallel")
    after = mc.render_config(new_body)
    try:
        Settings.from_body(root, json.loads(after.decode("utf-8")))
    except ConfigurationError as exc:
        if "/absolute/path/on/this/host" in str(exc):
            raise _no("REMAINING", "The agent tool path is not set yet, and repair cannot choose it for you.", str(exc)[:500],
                      "set it with the command above (one is the agent program, the other its configuration folder), then run repair again if anything else remains.") from None
        raise _no("REMAINING", "The configuration still does not load after dropping what this command can repair.", str(exc)[:500],
                  "this command only repairs the folder lists, the dashboard addresses, the review adapter, the network policy and the utility model and guided setup qualification settings; the setting named above needs another route.") from None
    inputs = {"action": "repair", "sections": [item["section"] for item in repairs]}
    digest = se._sha(se._canonical({"action": "repair", "before_sha256": se._sha(before), "after_sha256": se._sha(after), "inputs": inputs}))
    return {"unchanged": False, "repairs": repairs, "before_sha256": se._sha(before), "after_sha256": se._sha(after), "inputs": inputs, "digest": digest, "_after": after, "_before": before}


def _run_repair(args: argparse.Namespace) -> int:
    from . import cli
    root = Path(cli._root(args.root)).expanduser().resolve()
    confirm = args.confirm.strip().lower() if args.confirm else None
    if confirm is not None and not se.DIGEST.fullmatch(confirm):
        raise _no("DIGEST", "--confirm needs the 64-character digest that the plan printed.", "It binds the change to what you read.", "run the same command without --confirm and copy the digest.")
    if any(getattr(args, name) is not None for name in ("value", "add", "remove", "account", "endpoint")) or args.clear:
        raise _no("FORM", "repair takes no value; only --plan, --confirm DIGEST and --reason are used with it.", "It decides what to drop by checking each setting.", "run: forgecommand setup setting repair.")
    plan = build_repair(root)
    if plan["unchanged"]:
        cli.emit({"status": "NO_CHANGE", "repairs": [], "next": ["The configuration already loads; nothing was written."]})
        return cli.EXIT_OK
    base = {"repairs": plan["repairs"], "takes_effect": REPAIR_WORDS}
    if confirm is None:
        command = f"forgecommand --root {root} setup setting repair"
        cli.emit({"status": "PLAN", **base, "digest": plan["digest"], "next": [f"Nothing was changed. To make these changes run: {command} --confirm {plan['digest']}"]})
        return cli.EXIT_CONFIRMATION_REQUIRED
    if confirm != plan["digest"]:
        raise _no("PLAN_STALE", "That digest is not this repair's digest.", "The file is not what the plan described, or this is a different command.", "make a new plan (the same command without --confirm) and read it again.")
    plan["digest"] = confirm
    settings = Settings.from_body(root, json.loads(plan["_after"].decode("utf-8")))
    plan["inputs"] = {**plan["inputs"], "reason": args.reason}
    from .intents import recorded_local_actor
    done = se.apply(settings, plan, actor=recorded_local_actor(Path(settings.database).parent), action="setup setting repair", record_directory=RECORD_DIRECTORY, check=lambda _loaded: None)
    cli.emit({"status": "SETTING_REPAIRED", **base, **done, "next": ["Restart the controller so it starts with the repaired configuration. The previous file is kept in the backup named above."]})
    return cli.EXIT_OK
