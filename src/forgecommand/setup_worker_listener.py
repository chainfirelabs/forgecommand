"""``setup worker-listener --model-host IP [--address IP:PORT] [--name NAME]... --plan | --confirm DIGEST`` (FC-44e).

Adds the worker listener (``serve --worker-listen``) to the service unit the setup wizard wrote, restarts the service, and puts the old unit back if
anything fails.  It reuses the setup machinery: the unit is re-rendered by ``workstation_setup.render_user_unit`` from the inputs of the last applied setup
plan plus the three worker inputs, planned as a service-only REPAIR and written by ``workstation_setup.apply`` (so the journal, backup and apply record stay
correct and ``setup reset`` still recognises the unit).  Restoring the old unit uses ``workstation_setup.rollback`` on the apply record.

Only the wizard's own unit, at its default path, is touched, and only while its current bytes are exactly what the last applied setup plan wrote.  A unit whose bytes
setup cannot prove it wrote is refused with the changed lines; ``--adopt`` then replaces it (the old unit is kept by setup's backup and put back by the named ``setup rollback`` command).  Nothing is written before the service manager is proven
reachable and the address is proven to belong to the network interface that routes to the model host.

When the route to the model host is the loopback interface, the model host is this machine: the default listener is then 127.0.0.1 (not on the network at all),
and an explicit address must be a loopback address or one this machine owns.  Every refusal leaves ``run`` as the one JSON refusal shape with a non-zero exit.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import time
from pathlib import Path
from typing import Any, Callable, Mapping, NamedTuple

from . import model_change as mc
from . import setup_agent_path, setup_reset
from . import workstation_setup as ws
from .refusal_cut import REFUSAL_LIMIT      # the one refusal limit (issues row 151); cli.refuse makes the cut
from .environment_contracts import canonical_json_bytes
from .errors import ConductorError, ConfigurationError
from .setup_wizard import WizardError
from .setup_wizard_steps import ServiceRunner, run_systemctl

CODE = "SETUP_WORKER_LISTENER"
DEFAULT_PORT = 9443
HEALTH_SECONDS = 30
LINE_LIMIT = 40
UNPROVEN = "UNIT_UNPROVEN"      # the refusal code (SETUP_WORKER_LISTENER_UNIT_UNPROVEN) the wizard recognises: the unit differs from what setup wrote
DIGEST = re.compile(r"[0-9a-f]{64}")
_ROUTE_DEV = re.compile(r"\bdev\s+(\S+)")
_ROUTE_SRC = re.compile(r"\bsrc\s+(\S+)")
_ADDRESS_LINE = re.compile(r"\binet6?\s+([0-9A-Fa-f:.]+)/")
Connector = Callable[[str, int], bool]


def _no(code: str, what: str, why: str, nxt: str) -> mc.ModelChangeRefusal:
    return mc.refuse(f"{CODE}_{code}", what + " Nothing was changed.", why, nxt)


def _tcp_accepts(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=2):
            return True
    except OSError:
        return False


def _manual_line(address: str, names: list[str]) -> str:
    return "forgecommand serve --worker-listen " + address + "".join(f" --worker-name {name}" for name in names)


def _literal_ip(value: str, label: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        if "%" in value:
            raise ValueError(value)
        return ipaddress.ip_address(value.strip())
    except ValueError:
        raise _no("ADDRESS", f"{label} {value[:80]!r} is not a literal IP address.",
                  "Names are not looked up, so a typo cannot silently point the listener somewhere else.", f"give the address itself, for example 192.0.2.10 ({label}).") from None


# ------------------------------------------------------------------------------------------------ the network
def _ip_tool(env: Mapping[str, str]) -> str:
    found = shutil.which("ip", path=env.get("PATH"))
    if found is None:
        raise _no("NO_IP", "The `ip` tool is not installed here.", "It is how this command finds which network interface reaches the model host, so it cannot check the listener address.",
                  "install iproute2 (the package that provides `ip`), or start the controller by hand with `serve --worker-listen ADDRESS:PORT --worker-name ADDRESS`.")
    return found


def _ask_ip(runner: ServiceRunner, env: Mapping[str, str], argv: list[str], what: str) -> str:
    try:
        code, text = runner(argv, dict(env))
    except (WizardError, ConductorError, OSError) as exc:     # the runner's own failure (for example a timeout) is a refusal, never a guess
        code, text = 1, str(exc)
    if code != 0:
        raise _no("ROUTE", f"`{' '.join(['ip', *argv[1:]])}` failed ({' '.join((text or '').split())[:160] or 'no message'}).",
                  f"Without it the address cannot be checked against {what}.", "check the model host address and that this machine has a route to it, then run the command again.")
    return text


def route_to(runner: ServiceRunner, env: Mapping[str, str], model_host: str) -> tuple[str, str | None]:
    """``(interface, source address or None)`` of the route to ``model_host``, from ``ip route get``."""
    text = _ask_ip(runner, env, [_ip_tool(env), "route", "get", model_host], "the model host")
    device, source = _ROUTE_DEV.search(text), _ROUTE_SRC.search(text)
    if device is None:
        raise _no("ROUTE", "`ip route get` did not name a network interface.", "The listener address is checked against that interface.", "check that this machine has a route to the model host.")
    return device.group(1), (source.group(1) if source else None)


def interface_addresses(runner: ServiceRunner, env: Mapping[str, str], interface: str | None) -> set[str]:
    """The addresses assigned to ``interface``, or to every interface of this machine when ``interface`` is None."""
    argv = [_ip_tool(env), "-o", "addr", "show", *(["dev", interface] if interface else [])]
    text = _ask_ip(runner, env, argv, f"interface {interface}" if interface else "this machine's addresses")
    found: set[str] = set()
    for match in _ADDRESS_LINE.finditer(text):
        try:
            found.add(str(ipaddress.ip_address(match.group(1))))
        except ValueError:
            continue
    return found


# ------------------------------------------------------------------------------------------------ the last applied setup
def _saved_plan(state: Path, digest: str) -> dict[str, Any] | None:
    try:
        fd = ws._open_absolute_dir(state / "setup" / "plans", create=False)
    except ConfigurationError:
        return None
    try:
        data = ws.saved_plan_bytes(fd, digest)
        if data is None:
            return None
        envelope = ws.validate_envelope(json.loads(data), "WorkstationSetupPlan")
        if data != canonical_json_bytes(envelope) or envelope["payload_sha256"] != digest:
            return None
        return envelope
    except (ConfigurationError, ValueError, UnicodeDecodeError, KeyError, TypeError):
        return None
    finally:
        os.close(fd)


def last_applied_plan(state: Path, unit_path: str, unit_sha: str | None) -> dict[str, Any] | None:
    """The saved plan of the newest valid apply record whose unit digest equals ``unit_sha`` (and which the saved plan lists with the same digest), or None.

    With ``unit_sha`` None the unit's digest is not compared: the newest valid record that lists ``unit_path`` at all (the plan ``--adopt`` starts from).
    A record whose apply was rolled back is skipped in both cases (issues row 149): it stays as evidence, but a listener it turned on was taken off again."""
    try:
        fd = ws._open_absolute_dir(state / "setup" / "applies", create=False)
    except ConfigurationError:
        return None
    found: list[tuple[int, str, dict[str, Any]]] = []
    try:
        for name in sorted(os.listdir(fd)):
            if not name.endswith(".json"):
                continue
            try:
                data, _ = ws._read_at(fd, name, "apply record")
                if data is None:
                    continue
                payload = ws._apply_record(json.loads(data))["payload"]
                mtime = os.stat(name, dir_fd=fd, follow_symlinks=False).st_mtime_ns
            except (ConfigurationError, ValueError, UnicodeDecodeError, OSError):
                continue
            if any(item.get("path") == unit_path and (unit_sha is None or item.get("applied_sha256") == unit_sha) for item in payload["artifacts"]):
                found.append((mtime, payload["plan_digest"], payload))
    finally:
        os.close(fd)
    for _mtime, plan_digest, _payload in sorted(found, reverse=True):
        if ws.apply_rolled_back(state, plan_digest):
            continue
        plan = _saved_plan(state, plan_digest)
        if plan is None:
            continue
        if any(item["path"] == unit_path and (unit_sha is None or item["sha256"] == unit_sha) for item in plan["payload"]["mutations"]):
            return plan
    return None


def adoptable_plan(state: Path, unit_path: str) -> dict[str, Any] | None:
    """The saved plan of the newest valid apply record that lists the service unit at ``unit_path``, whatever the unit's bytes are now, or None."""
    return last_applied_plan(state, unit_path, None)


# ------------------------------------------------------------------------------------------------ listeners that `setup inspect` keeps and `setup plan` reports
LISTENER_INPUTS = ("api_listen", "api_allow_origins", "dashboard_port", "worker_listen", "worker_names", "worker_allow_unspecified")
_LISTENERS = (("--api-listen", "authenticated listener"), ("--worker-listen", "worker listener"))


def _recorded_listener_inputs(env: Mapping[str, str], unit_path: str | None, state_root: str | None) -> dict[str, Any]:
    """The listener inputs of the setup that wrote the service unit now on disk; nothing when no apply record proves who wrote it."""
    unit = Path(os.path.normpath(Path(unit_path or ws.service_artifact_paths(env)[1]).expanduser()))
    state = Path(os.path.normpath(Path(state_root or ws.xdg_paths(env)[1]).expanduser()))
    if not (unit.is_absolute() and state.is_absolute()):
        return {}        # ``inspect`` refuses the path itself
    kind, unit_sha = setup_reset.look_path(unit)
    if kind != "regular" or unit_sha is None:
        return {}
    last = last_applied_plan(state, str(unit), unit_sha)
    if last is None:
        return {}
    inputs = last["payload"]["inspection"]["payload"]["inputs"]
    return {name: inputs[name] for name in LISTENER_INPUTS if name in inputs}


recorded_listener_inputs = _recorded_listener_inputs     # for ``setup inspect``, which words the command that makes an inspection again


def recorded_listeners(env: Mapping[str, str], unit_path: str | Path | None, state_root: str | None = None) -> dict[str, Any]:
    """For a MISSING service unit only (ECO-D-249): the listener inputs of setup's last applied record of it, when that record turned on the authenticated or
    the worker listener; otherwise nothing.  A record whose apply was rolled back is never read (``last_applied_plan`` skips it), so a listener a rollback
    took off cannot come back this way.  A unit that is on disk is never carried from: the keep rule above decides for it."""
    unit = Path(os.path.normpath(Path(unit_path or ws.service_artifact_paths(env)[1]).expanduser()))
    state = Path(os.path.normpath(Path(state_root or ws.xdg_paths(env)[1]).expanduser()))
    if not (unit.is_absolute() and state.is_absolute()) or setup_reset.look_path(unit)[0] != "missing":
        return {}
    record = adoptable_plan(state, str(unit))
    if record is None:
        return {}
    inputs = record["payload"]["inspection"]["payload"]["inputs"]
    found = {name: inputs[name] for name in LISTENER_INPUTS if inputs.get(name) not in (None, "", [])}
    return found if found.get("api_listen") or found.get("worker_listen") else {}


def recorded_listener_names(inputs: Mapping[str, Any]) -> str:
    """The network listeners in listener inputs, in words with their addresses ("the authenticated listener on ADDRESS and the worker listener on ADDRESS"),
    or "" when there is none."""
    named = [f"the {name} on {_printable(inputs[key])}" for key, name in (("api_listen", "authenticated listener"), ("worker_listen", "worker listener")) if inputs.get(key)]
    return " and ".join(named)


def planned_listeners(unit: Path, plan_body: Mapping[str, Any]) -> dict[str, str]:
    """``{"api_listen": ADDRESS, "worker_listen": ADDRESS}`` for the network listeners the unit in ``plan_body`` starts (either may be absent)."""
    item = next((entry for entry in plan_body.get("mutations", []) if entry.get("path") == str(unit)), None)
    content = item.get("content") if item is not None else None
    settings = _unit_settings(content) if isinstance(content, str) else None
    if settings is None:
        return {}
    return {key: settings[short] for key, short in (("api_listen", "api"), ("worker_listen", "worker")) if settings[short]}


def inspect_listener_inputs(env: Mapping[str, str], *, unit_path: str | None, state_root: str | None, api_listen: str | None, api_allow_origins: list[str] | None,
                            dashboard_port: int | None, no_api_listen: bool, no_worker_listen: bool, carry_recorded: bool = False) -> dict[str, Any]:
    """The listener arguments ``forgecommand setup inspect`` passes to ``workstation_setup.inspect``: what the person gave, and for the rest what the last applied setup
    recorded.  Only the command line carries settings over; ``inspect`` itself, and the re-inspection ``apply`` makes, take exactly what they are given.
    ``carry_recorded`` (``--carry-recorded-listeners``) also carries them for a missing unit, from setup's last record of it (``recorded_listeners``)."""
    kept = _recorded_listener_inputs(env, unit_path, state_root)
    if carry_recorded and not kept:
        kept = recorded_listeners(env, unit_path, state_root)
    off: set[str] = set()
    if no_api_listen or api_listen == "":
        off |= {"api_listen", "api_allow_origins"}
    if no_worker_listen:
        off |= {"worker_listen", "worker_names", "worker_allow_unspecified"}
    given = {"api_listen": api_listen, "api_allow_origins": api_allow_origins or None, "dashboard_port": dashboard_port}
    return {**{name: value for name, value in kept.items() if name not in off}, **{name: value for name, value in given.items() if value is not None}}


def _exec_started(text: str) -> str:
    """Everything a unit's ``ExecStart`` lines run, with comments dropped and continued lines joined."""
    lines = [line.strip() for line in text.splitlines() if not line.lstrip().startswith(("#", ";"))]
    started = ""
    for line in "\n".join(lines).replace("\\\n", " ").splitlines():
        key, equals, value = line.partition("=")
        if equals and key.strip() == "ExecStart":
            started = f"{started} {value}" if value.strip() else ""        # an empty ExecStart= clears the ones before it
    return started


def _unit_listeners(text: str) -> dict[str, str]:
    """``{option: address}`` for the listeners a unit's ``ExecStart`` starts, read loosely because the unit may have been edited by hand."""
    started = _exec_started(text)
    found: dict[str, str] = {}
    for option, _name in _LISTENERS:
        matches = re.findall(re.escape(option) + r"""["']?(?:=|\s+)["']?([^\s"';]+)""", started)
        if matches:
            found[option] = matches[-1][:80]
    return found


def turned_off_lines(plan: Mapping[str, Any]) -> list[str]:
    """One line for each listener that the service unit now on disk starts and the unit ``plan`` writes does not.  The lines are printed beside the plan, never put
    in it, so no plan, digest or stored record changes."""
    unit = plan["payload"]["inspection"]["payload"]["inputs"]["unit_path"]
    new = next((item["content"] for item in plan["payload"]["mutations"] if item["path"] == unit), None)
    if new is None:
        return []
    kind, _digest, data = setup_reset.look_bytes(Path(unit))
    if kind != "regular" or data is None:
        return []
    old, planned = _unit_listeners(data.decode("utf-8", "replace")), _unit_listeners(new)
    return [f"Note: this plan turns off the {name} on {old[option]}. The service unit on disk starts it, and the unit this plan writes does not. Apply the plan only if you want it off."
            for option, name in _LISTENERS if option in old and option not in planned]


# ------------------------------------------------------------------------------------------------ listener settings the wizard's service repair does not keep
# The keep rule above carries settings over only from a unit an apply record proves.  When the unit is missing or unproven the wizard's repair drops them, so it
# says which ones, and the commands that put them back, before its yes/no question.  These functions only read; they change no plan and no keep rule.
DROPPED_HEADER = "Listener settings this repair does not keep:"
_SETTING_OPTIONS = ("--host", "--port", "--api-listen", "--api-allow-origin", "--worker-listen", "--worker-name")
_CANNOT_READ = {"symlink": "it is a link", "other": "it is not a regular file", "unreadable": "reading it failed"}
Note = tuple[str, list[str]]        # a sentence or two, and the commands that follow it


def _unit_settings(text: str) -> dict[str, Any] | None:
    """The listener settings of a unit's start line, read loosely because the unit may have been edited by hand.  None when there is no ``serve`` start line to read."""
    started = _exec_started(text)
    try:
        words = shlex.split(started)
    except ValueError:
        words = started.split()
    words = [word.replace("%%", "%").replace("$$", "$") for word in words]
    values: dict[str, list[str]] = {}
    for index, word in enumerate(words):
        option, equals, value = word.partition("=")
        if option in _SETTING_OPTIONS:
            value = value if equals else next(iter(words[index + 1:index + 2]), "")
            values.setdefault(option, []).append(_printable(value))
    if "serve" not in words and not any(option in values for option, _name in _LISTENERS):
        return None
    return _settings_of(**{option[2:].replace("-", "_"): found for option, found in values.items()}, every_interface="--worker-allow-unspecified-bind" in words)


def _settings_of(*, host: list[str] | None = None, port: list[str] | None = None, api_listen: list[str] | None = None, api_allow_origin: list[str] | None = None,
                 worker_listen: list[str] | None = None, worker_name: list[str] | None = None, every_interface: bool = False) -> dict[str, Any]:
    def last(found: list[str] | None, otherwise: str = "") -> str:
        return found[-1] if found else otherwise
    return {"host": last(host, "127.0.0.1"), "port": last(port, str(ws.DEFAULT_DASHBOARD_PORT)), "api": last(api_listen), "origins": list(api_allow_origin or []),
            "worker": last(worker_listen), "names": list(worker_name or []), "every_interface": every_interface}


def _printable(value: object) -> str:
    return "".join(char for char in str(value) if char.isprintable())[:200]


def _port_commands(port: str, confirmations: list[str]) -> list[str]:
    ids = "".join(f" --confirm-id {shlex.quote(item)}" for item in confirmations)
    return ["forgecommand setup profile --json > setup-profile.json",
            f"forgecommand setup inspect --profile setup-profile.json --dashboard-port {port} --json > setup-inspection.json",
            "forgecommand setup plan --inspection setup-inspection.json --mode REPAIR --only service --json > setup-service-plan.json",
            "forgecommand setup apply --plan setup-service-plan.json --confirm PAYLOAD_SHA256" + ids,
            "systemctl --user daemon-reload",
            f"systemctl --user restart {ws.UNIT_NAME}"]


class _How(NamedTuple):
    """The words before the commands that put a setting back; they say when to run them."""

    port: str
    listener: str


def _how(port_when: str, listener_when: str) -> _How:
    return _How(f"run these in one folder {port_when}. In the apply command, put the payload_sha256 value from setup-service-plan.json in place of PAYLOAD_SHA256:",
                f"run this {listener_when}, read the plan, then run it again with --confirm and the digest it prints in place of --plan:")


_WIZARD = _how("after the wizard has written and started the service", "once the wizard has started the service")
_ADOPT = _how("after --adopt is confirmed and the service has started", "after --adopt is confirmed and the service has started")
_MODEL_HOW = "Setup does not record the address of the machine that runs the model server, so put it in place of MODEL_HOST_IP."


def _dashboard_notes(before: Mapping[str, Any], planned: Mapping[str, Any], confirmations: list[str], how: _How = _WIZARD) -> list[Note]:
    notes: list[Note] = []
    if before["host"] != planned["host"]:
        notes.append((f"The dashboard on address {before['host']} moves to {planned['host']}. Setup writes a dashboard for this machine only, so no setup command puts that address back.", []))
    port = before["port"]
    if port != planned["port"]:
        moves = f"The dashboard on port {port} moves to port {planned['port']}."
        if port.isdigit() and 1024 <= int(port) <= 65535:
            notes.append((f"{moves} To put port {port} back, {how.port}", _port_commands(port, confirmations)))
        else:
            notes.append((f"{moves} Setup does not accept {port!r} as a dashboard port, so no setup command puts it back.", []))
    return notes


def _api_notes(before: Mapping[str, Any], web_tls: str | None, how: _How = _WIZARD, back: str = "To turn it back on") -> list[Note]:
    address, origins = before["api"], before["origins"]
    words = f"The authenticated listener on {address}" +(", with these dashboard addresses allowed to call it: " + ", ".join(origins) if origins else "") + "."
    try:
        usable = ws.validate_api_listen(address, web_tls=web_tls)
        then = f" {back}, {how.listener}"
    except ConfigurationError:
        port = address.rpartition(":")[2]
        usable = f"127.0.0.1:{port}" if port.isdigit() and 1024 <= int(port) <= 65535 else "127.0.0.1:8766"
        then = f" Setup does not accept {address} for this listener. To turn it on at {usable}, for this machine only, {how.listener}"
    allowed: list[str] = []
    for origin in origins:
        try:
            ws.validate_api_allow_origins([origin])
            allowed.append(origin)
        except ConfigurationError:
            words += f" Setup does not accept {origin} as a dashboard address, so the command leaves it out."
    command = f"forgecommand setup api-listener --address {shlex.quote(usable)}" + "".join(f" --origin {shlex.quote(origin)}" for origin in allowed) + " --plan"
    return [(words + then, [command])]


def _worker_notes(before: Mapping[str, Any]) -> list[Note]:
    address, names = before["worker"], before["names"]
    words = (f"The worker listener on {address}" +(", with these names in its certificate: " + ", ".join(names) if names else "")
             + ". Machines enrolled with this controller cannot connect to it while it is off.")
    from .worker_listener import parse_worker_listen
    try:
        parse_worker_listen(address, allow_unspecified=True)
        chosen = f" --address {shlex.quote(address)}"
    except ConductorError:
        chosen = ""
        words += f" Setup does not accept {address} as its address, so the command picks the address that reaches the model server."
    command = ("forgecommand setup worker-listener --model-host MODEL_HOST_IP" + chosen + "".join(f" --name {shlex.quote(name)}" for name in names)
               + (" --allow-unspecified-bind" if before["every_interface"] else "") + " --plan")
    return [(f"{words} {_MODEL_HOW} To turn it back on, {_WIZARD.listener}", [command])]


def _setting_notes(before: Mapping[str, Any], planned: Mapping[str, Any], web_tls: str | None, confirmations: list[str]) -> list[Note]:
    """One note for each setting ``before`` has and ``planned`` has not.  The dashboard port comes first: a listener may need the port it frees."""
    return [*_dashboard_notes(before, planned, confirmations),
            *(_api_notes(before, web_tls) if before["api"] and not planned["api"] else []),
            *(_worker_notes(before) if before["worker"] and not planned["worker"] else [])]


def _reported_settings(config_root: Path) -> dict[str, Any] | None:
    """What a controller last reported it listened on (the record files its running service leaves beside the database), or None when there is nothing."""
    from .config import Settings
    from .intents import API_LISTENER_RECORD, LOOPBACK_RECORD
    from .service import WORKER_LISTENER_RECORD
    try:
        folder = Path(Settings.from_root(config_root.parent).database).parent
    except (ConductorError, OSError, ValueError):
        return None

    def read(name: str) -> dict[str, Any]:
        kind, _digest, data = setup_reset.look_bytes(folder / name)
        try:
            body = json.loads(data) if kind == "regular" and data is not None else None
        except ValueError:
            return {}
        return body if isinstance(body, dict) else {}

    api, worker, loopback = read(API_LISTENER_RECORD), read(WORKER_LISTENER_RECORD), read(LOOPBACK_RECORD)
    address, origins, workers = api.get("address"), api.get("allowed_origins"), worker.get("addresses")
    found = _settings_of(port=[_printable(loopback["port"])] if "port" in loopback else None,
                         api_listen=[_printable(address)] if isinstance(address, str) else None,
                         api_allow_origin=[_printable(item) for item in origins] if isinstance(origins, list) else None,
                         worker_listen=[_printable(workers[0])] if isinstance(workers, list) and workers else None)
    return found if found["api"] or found["worker"] or found["port"] != str(ws.DEFAULT_DASHBOARD_PORT) else None


def _unknown_notes(why: str, confirmations: list[str], how: _How = _WIZARD) -> list[Note]:
    return [(f"{why} Count any authenticated listener, worker listener or dashboard port other than {ws.DEFAULT_DASHBOARD_PORT} it had as dropped: the unit this writes has none of them.", []),
            (f"If you used the authenticated listener, add --address and --origin for the ones you used. To turn it on, {how.listener}", ["forgecommand setup api-listener --plan"]),
            (f"If you used the worker listener, turn it on again afterward. {_MODEL_HOW} To turn it on, {how.listener}", ["forgecommand setup worker-listener --model-host MODEL_HOST_IP --plan"]),
            (f"If the dashboard used another port, put that port in place of PORT, and {how.port}", _port_commands("PORT", confirmations))]


# ------------------------------------------------------------------------------------------------ listener settings that --adopt does not keep
# --adopt writes the unit from setup's last record plus the new worker listener, so a setting added to the unit by hand is gone.  The plan and the result say which.
# These functions only read; the notes are printed beside the plan and are no part of its digest.
NOT_KEPT_HEADER = "Listener settings of the replaced unit that the new unit will not have:"


def _moved_worker_notes(before: Mapping[str, Any], planned: Mapping[str, Any], model_host: str) -> list[Note]:
    """The new unit has one worker listener, the one asked for.  What the replaced unit's listener had and the new one has not: its address, or names in its certificate."""
    address, names = before["worker"], before["names"]
    if not address:
        return []
    left_out = [name for name in names if name not in planned["names"]]
    moved = address != planned["worker"]
    every = before["every_interface"] and not planned["every_interface"]
    if not (moved or left_out or every):
        return []
    if moved:
        words = (f"The worker listener on {address}" + (", with these names in its certificate: " + ", ".join(names) if names else "")
                 + f". The new unit listens for machines on {planned['worker']} instead, so a machine that connects to {address} cannot reach this controller.")
    elif left_out:
        words = (f"The new unit's worker listener on {address} leaves {', '.join(left_out)} out of its certificate, "
                 "so a machine that connects by a name left out cannot verify this controller.")
    else:
        words = f"The new unit's worker listener on {address} no longer has --worker-allow-unspecified-bind."
    from .worker_listener import parse_worker_listen
    try:
        parse_worker_listen(address, allow_unspecified=True)
    except ConductorError:
        return [(f"{words} Setup does not accept {address} as a listener address, so no setup command puts it back.", [])]
    host = address.rpartition(":")[0]
    if host != planned["worker"].rpartition(":")[0] and host.strip("[]") not in ("0.0.0.0", "::"):
        words += f" Setup does not record which machine {address} serves, so put the address of a machine that is reached through it in place of MODEL_HOST_IP."
        model_host = "MODEL_HOST_IP"
    wanted = names if moved else [*names, *(name for name in planned["names"] if name not in names)]
    command = (f"forgecommand setup worker-listener --model-host {model_host} --address {shlex.quote(address)}" + "".join(f" --name {shlex.quote(name)}" for name in wanted)
               + (" --allow-unspecified-bind" if before["every_interface"] else "") + " --plan")
    return [(f"{words} A controller has one worker listener, so putting this one back changes the one --adopt writes. To put it back, {_ADOPT.listener}", [command])]


def _not_kept_by_adopt(old_text: str, new_text: str, *, model_host: str, config_root: Path, plan_body: Mapping[str, Any]) -> list[Note]:
    """One note for each listener setting ``old_text``, the unit --adopt replaces, has and ``new_text`` has not.  The dashboard port comes first: a listener may need
    the port it frees."""
    before, planned = _unit_settings(old_text), _unit_settings(new_text)
    if planned is None:
        return []
    confirmations = [str(entry) for entry in plan_body.get("confirmations", [])]
    if before is None:
        unknown = _unknown_notes("", confirmations, _ADOPT)
        return [("Setup cannot find a controller start line in the unit it replaces, so it cannot tell which listeners it has. The new unit has only what the start line "
                 "in this plan shows. The saved copy of the old unit holds the rest.", []), unknown[1], unknown[3]]
    try:
        web_tls = ws.web_tls_mode(config_root)
    except (ConductorError, OSError, ValueError):
        web_tls = None
    notes = _dashboard_notes(before, planned, confirmations, _ADOPT)
    missing = [origin for origin in before["origins"] if origin not in planned["origins"]]
    if before["api"] and (before["api"] != planned["api"] or missing):
        api = _api_notes(before, web_tls, _ADOPT, "To put it back")
        if planned["api"]:
            lead = (f"The new unit has its authenticated listener on {planned['api']}"
                    + (" and does not allow these dashboard addresses: " + ", ".join(missing) if missing else "") + ". The replaced unit has this: ")
            api = [(lead + words, commands) for words, commands in api]
        notes += api
    return [*notes, *_moved_worker_notes(before, planned, model_host)]


def unreadable_unit_words(unit: Path) -> str | None:
    """Why the unit at ``unit`` cannot be read and what that means, or None when it can be read or is simply missing."""
    kind, _digest = setup_reset.look_path(unit)
    if kind not in _CANNOT_READ:
        return None
    return (f"Setup cannot read the service unit at {_printable(unit)} ({_CANNOT_READ[kind]}), so it cannot tell what it listens on. The unit was left as it is. "
            "Make it a regular file that your account can read, then choose retry.")


def dropped_by_repair(env: Mapping[str, str], unit: Path, plan_body: Mapping[str, Any]) -> list[Note]:
    """What the unit a service repair writes no longer has: compared with the unit on disk, or for a missing unit with setup's last record of it.  An empty list when
    nothing is dropped, and for a missing unit when nothing suggests it ever listened on more than the plan's unit does."""
    item = next((entry for entry in plan_body.get("mutations", []) if entry.get("path") == str(unit)), None)
    new = item.get("content") if item is not None else None
    planned = _unit_settings(new) if isinstance(new, str) else None
    if item is None or planned is None:
        return []        # the plan does not rewrite the unit
    confirmations = [str(entry) for entry in plan_body.get("confirmations", [])]
    state, config_root = setup_reset.setup_roots(env)["state"], ws.xdg_paths(env)[0]
    try:
        web_tls = ws.web_tls_mode(config_root)
    except (ConductorError, OSError, ValueError):
        web_tls = None
    kind, unit_sha, data = setup_reset.look_bytes(unit)
    if kind == "regular" and data is not None:
        before = _unit_settings(data.decode("utf-8", "replace"))
        if before is None:
            if last_applied_plan(state, str(unit), unit_sha) is not None:
                return []
            return [*_unknown_notes("Setup cannot find a controller start line in the service unit on disk, so it cannot tell what it listens on.", confirmations),
                    (f"A yes first saves a copy of that unit at {_printable(item.get('backup'))}. To keep the unit as it is, answer no.", [])]
        notes = _setting_notes(before, planned, web_tls, confirmations)
        if not notes:
            return []
        return [("Setup cannot prove it wrote the service unit on disk (no record of an applied setup matches it), so it carries none of that unit's listener settings over.", []),
                *notes,
                (f"A yes first saves a copy of the unit as it is now at {_printable(item.get('backup'))}. To keep its settings where they are, answer no: nothing is written.", [])]
    if kind != "missing":
        return _unknown_notes(f"Setup cannot read the service unit on disk ({_CANNOT_READ.get(kind, kind)}), so it cannot tell what it listens on.", confirmations)
    record = adoptable_plan(state, str(unit))
    if record is not None:
        written = next(entry["content"] for entry in record["payload"]["mutations"] if entry["path"] == str(unit))
        before = _unit_settings(written)
        notes = _setting_notes(before, planned, web_tls, confirmations) if before is not None else []
        return [("The service unit is missing, so setup carries no listener settings over. According to setup's last record of this unit, it had the following, and the unit this writes does not.", []),
                *notes] if notes else []
    reported = _reported_settings(config_root)
    try:
        recorded = any(name.endswith(".json") for name in os.listdir(state / "setup" / "applies"))
    except FileNotFoundError:
        recorded = False
    except OSError:
        recorded = True        # records that cannot be listed do not prove there were none
    if reported is None and not recorded:
        return []
    notes = _unknown_notes("The service unit is missing and setup has no record of it that it can use, so it cannot tell what it listened on.", confirmations)
    if reported is None:
        return notes
    return [notes[0], ("The controller's own last report names these:", []), *_setting_notes(reported, planned, web_tls, confirmations), *notes[1:]]


def changed_lines(current: str, new: str) -> list[str]:
    """The lines a replacement changes, as ``- old`` and ``+ new`` lines: at most ``LINE_LIMIT`` of them, each cut to 200 characters (a last line says how many more there are)."""
    lines = [line for line in difflib.unified_diff(current.splitlines(), new.splitlines(), lineterm="", n=0) if line[:1] in "+-" and line[:3] not in ("+++", "---")]
    shown = [f"{line[0]} {line[1:][:200]}" for line in lines[:LINE_LIMIT]]
    if len(lines) > LINE_LIMIT:
        shown.append(f"... and {len(lines) - LINE_LIMIT} more changed lines")
    return shown


def fit_changed_lines(head: str, lines: list[str], why: str, nxt: str) -> str:
    """The ``what`` of a refusal that lists ``lines`` after ``head``, short enough that the whole refusal (``_no``'s words, ``why`` and ``Next: nxt``) fits in
    ``REFUSAL_LIMIT``.  Issues row 151: the lines give way first (the last ones go, and a count says how many more there are), so the command in ``nxt`` is never cut."""
    more = 0
    if lines and lines[-1].startswith("... and "):
        more = int(re.sub(r"\D", "", lines[-1]) or 0)
        lines = lines[:-1]

    def what(shown: list[str], extra: int) -> str:
        return head + " | ".join([*shown, *([f"... and {extra} more changed lines"] if extra else [])]) + "."

    def size(text: str) -> int:
        return len(f"{text} Nothing was changed. {why} Next: {nxt}")

    shown = list(lines)
    while shown and size(what(shown, more)) > REFUSAL_LIMIT:
        shown.pop()
        more += 1
    if not shown and lines:
        room = REFUSAL_LIMIT - size(what([""], more - 1)) - 3
        if room >= 20:
            return what([lines[0][:room] + "..."], more - 1)
    return what(shown, more)


def _rollback_command(state: Path, planned: Mapping[str, Any], record_digest: str) -> str | None:
    """The exact command that puts the unit back as it was before this plan was applied, or None when the saved plan cannot be found."""
    saved = ws.saved_plan_file(state, planned["payload_sha256"])
    if saved is None:
        return None
    return f"forgecommand setup rollback --plan {shlex.quote(str(saved))} --record {shlex.quote(str(planned['payload']['apply_record_path']))} --confirm {record_digest}"


def _exec_line(text: str) -> str:
    return next((line[len("ExecStart="):] for line in text.splitlines() if line.startswith("ExecStart=")), "")


# ------------------------------------------------------------------------------------------------ plan
def build_plan(env: Mapping[str, str], *, model_host: str, address: str | None, names: list[str], allow_unspecified: bool, ip_runner: ServiceRunner, adopt: bool = False) -> dict[str, Any]:
    host_ip = _literal_ip(model_host, "--model-host")
    if host_ip.is_unspecified or host_ip.is_loopback or host_ip.is_multicast:
        raise _no("ADDRESS", f"--model-host {model_host} is not the address of another machine.", "The listener must be reachable on the network that leads to the model host.", "give the model host's real address, for example 192.0.2.5.")
    roots = setup_reset.setup_roots(env)
    unit_path = roots["unit"]
    kind, unit_sha = setup_reset.look_path(unit_path)
    if kind != "regular" or unit_sha is None:
        raise _no("UNIT", f"The service unit {unit_path} is {'missing' if kind == 'missing' else 'not a regular file'}.", "This command only changes the unit the setup wizard wrote.",
                  "run: forgecommand setup wizard.")
    interface, source = route_to(ip_runner, env, str(host_ip))
    same_machine = interface == "lo"        # the route to the model host's address is the loopback interface: the model host is this machine
    chosen = address
    if chosen is None and same_machine:
        chosen = f"127.0.0.1:{DEFAULT_PORT}"        # secure default: the listener is not on the network at all
    if chosen is None:
        if source is None:
            raise _no("ADDRESS", f"`ip route get` did not give a source address for {model_host}.", "The listener address defaults to the address this machine uses to reach the model host.", "give it with --address IP:PORT, for example --address 192.0.2.10:9443.")
        chosen = (f"[{source}]" if ":" in source else source) + f":{DEFAULT_PORT}"
    from .worker_listener import parse_worker_listen
    try:
        listen_host, listen_port = parse_worker_listen(chosen, allow_unspecified=allow_unspecified)
    except ConductorError as exc:
        raise _no("ADDRESS", f"--address {chosen[:80]!r} was refused.", str(exc), "use IP:PORT with an address assigned to this machine, for example 192.0.2.10:9443.") from None
    wanted = ipaddress.ip_address(listen_host)
    if same_machine and not wanted.is_unspecified:
        if not (wanted.is_loopback or wanted == host_ip or str(wanted) in interface_addresses(ip_runner, env, None)):
            raise _no("ADDRESS", f"{listen_host} is not an address of this machine, and the model host {model_host} is this machine.",
                      "A listener must sit on an address this machine owns. Anything else would not start, or would be open to a network you did not choose.",
                      f"leave out --address to listen on 127.0.0.1:{DEFAULT_PORT} (this machine only), or use 127.0.0.1 or {host_ip} with a port.")
    elif not wanted.is_unspecified:
        assigned = interface_addresses(ip_runner, env, interface)
        if str(ipaddress.ip_address(listen_host)) not in assigned:
            raise _no("ADDRESS", f"{listen_host} is not an address of interface {interface}, the interface that reaches {model_host}.",
                      "A listener on another interface would not be reachable by the machines on that network, or would be open to a network you did not choose.",
                      f"use one of this interface's addresses ({', '.join(sorted(assigned)) or 'none found'}), or pick the model host that matches the network you mean.")
    elif not names:
        raise _no("NAMES", "Listening on every interface needs at least one --name.", "The controller's certificate must carry the name or address workers connect to, and 0.0.0.0 is not one.", "add --name with the address workers use, for example --name 192.0.2.10.")
    shown = f"[{listen_host}]" if ":" in listen_host else listen_host
    listen = f"{shown}:{listen_port}"
    worker_names = list(names) if names else [listen_host]
    last = last_applied_plan(roots["state"], str(unit_path), unit_sha)
    adopted = last is None
    if adopted:
        last = adoptable_plan(roots["state"], str(unit_path))
    if last is None:
        raise _no("UNIT", f"The service unit {unit_path} does not match any setup this install has a record of applying.",
                  "ForgeCommand only rewrites a unit it can prove it wrote, or one a setup it recorded had written, so that no change it did not make is lost.",
                  "run `forgecommand setup wizard`, which sets the service up and keeps a copy of what it replaces.")
    old = last["payload"]["inspection"]["payload"]
    inputs = old["inputs"]
    if inputs["unit_path"] != str(unit_path) or inputs["launcher_path"] != str(roots["launcher"]) or inputs["state_root"] != str(roots["state"]):
        raise _no("UNIT", "The last applied setup used non-default locations.", "This command only changes the wizard's own unit at its default path.", "run `forgecommand setup wizard`, which sets the service up at the default locations.")
    old_text = Path(unit_path).read_text(encoding="utf-8")
    left_off = setup_agent_path.left_off(env, inputs, old_text)        # R39 item 2: the configured agent program's folder would stay off the PATH
    if left_off is not None:
        raise _no("AGENT_PATH", *left_off)
    try:
        fresh = ws.inspect(old["profile"], config_root=inputs["config_root"], state_root=inputs["state_root"], repository_roots=inputs["repository_roots"],
                           endpoint_file=inputs["endpoint_file"], launcher_path=inputs["launcher_path"], unit_path=inputs["unit_path"],
                           omp_executable=setup_agent_path.kept_program(inputs, old_text), omp_configuration_root=inputs["omp_configuration_root"],
                           git_executable=inputs.get("git_executable"),
                           api_listen=inputs.get("api_listen"), api_allow_origins=inputs.get("api_allow_origins"), dashboard_port=inputs.get("dashboard_port"),
                           worker_listen=listen, worker_names=worker_names, worker_allow_unspecified=allow_unspecified,
                           env={"HOME": inputs["home"], "XDG_CONFIG_HOME": inputs["xdg_config_home"]})
        planned = ws.plan(fresh, mode="REPAIR", scope="SERVICE")
    except ConfigurationError as exc:
        raise _no("PLAN", f"The service could not be planned: {str(exc)[:300]}", "The earlier setup's choices are re-used unchanged, so a change in them has to be looked at first.", "run `forgecommand setup wizard` to repair the setup, then try again.") from None
    mutations = planned["payload"]["mutations"]
    if [item["path"] for item in mutations] != [str(unit_path)]:
        others = [item["path"] for item in mutations if item["path"] != str(unit_path)]
        if not mutations:
            raise _no("NOOP", "The service unit already has these worker listener settings.", "There is nothing to write.", "if the controller is not listening, look at `journalctl --user -u " + ws.UNIT_NAME + "`.")
        raise _no("PLAN", f"The change would also rewrite {', '.join(others)}.", "This command changes the service unit only.", "run `forgecommand setup wizard` to bring the launcher up to date first, then try again.")
    new_text = mutations[0]["content"]
    replaced = changed_lines(old_text, new_text) if adopted else []
    if adopted and not adopt:
        why = ("ForgeCommand only rewrites a unit it can prove it wrote, so that no change it did not make is lost silently. Adopting it keeps a copy of the unit as it is now and "
               "can put it back exactly.")
        nxt = f"run the same command with --adopt to see the plan that replaces it ({_command(model_host=str(host_ip), address=listen, names=worker_names, allow_unspecified=allow_unspecified)} --adopt --plan)."
        raise _no(UNPROVEN, fit_changed_lines(f"The service unit {unit_path} is not what setup last wrote: it was changed outside setup. These are the lines that would be replaced: ",
                                              replaced, why, nxt), why, nxt)
    # --confirm plans again at a later moment.  The plan's own digest covers the second it was made (which names its apply record and journal), so the digest a person
    # confirms is bound to what the plan would do and the facts it was made from, without that moment.  Nothing named after the moment may appear in the shown plan.
    binding = {"plan_facts": ws.plan_facts(planned["payload"]), "interface": interface, "model_host": str(host_ip), "previous_unit_sha256": unit_sha, "adopt": adopted}
    lost = _not_kept_by_adopt(old_text, new_text, model_host=str(host_ip), config_root=Path(inputs["config_root"]), plan_body=planned["payload"]) if adopted else []
    return {"adopted": adopted, "replaced_lines": replaced, "not_kept": [{"what": words, "commands": commands} for words, commands in lost],
            "state": str(roots["state"]), "digest": hashlib.sha256(canonical_json_bytes(binding)).hexdigest(), "plan": planned, "unit": str(unit_path), "interface": interface,
            "address": listen, "names": worker_names, "same_machine": same_machine, "exec_before": _exec_line(old_text), "exec_after": _exec_line(new_text), "model_host": str(host_ip)}


def _command(*, model_host: str, address: str, names: list[str], allow_unspecified: bool) -> str:
    return (f"forgecommand setup worker-listener --model-host {model_host} --address {address}" + "".join(f" --name {name}" for name in names)
            + (" --allow-unspecified-bind" if allow_unspecified else ""))


def _not_kept(plan: Mapping[str, Any]) -> dict[str, Any]:
    return {"listeners_not_kept": plan["not_kept"]} if plan["not_kept"] else {}


def _describe(plan: dict[str, Any]) -> dict[str, Any]:
    unit = ws.UNIT_NAME
    adopt = ({"adopted": True, "replaced_lines": plan["replaced_lines"],
              "adopt_note": "The unit was changed outside setup. Applying this replaces it; setup first keeps a copy of it exactly as it is now at "
                            f"{plan['plan']['payload']['mutations'][0]['backup']}, and the result names the one command that puts it back."} if plan["adopted"] else {})
    return {**adopt, **_not_kept(plan), "status": "PLAN", "unit": plan["unit"], "interface": plan["interface"], "listen": plan["address"], "names": plan["names"], "same_machine": plan["same_machine"],
            "exec_before": plan["exec_before"], "exec_after": plan["exec_after"],
            "restart": f"`systemctl --user daemon-reload` and `systemctl --user restart {unit}`: the controller stops and starts again, so it is briefly unavailable",
            "health_check": f"after the restart the service must report active and accept a TCP connection on {plan['address']} within {HEALTH_SECONDS} seconds",
            "rollback": "if the reload, restart or health check fails, the previous unit file is restored exactly (from the backup setup keeps), the manager reloads and the service restarts with the old settings",
            "digest": plan["digest"]}


# ------------------------------------------------------------------------------------------------ confirm
def _systemctl(env: Mapping[str, str], runner: ServiceRunner, *arguments: str) -> tuple[int, str]:
    found = shutil.which("systemctl", path=env.get("PATH"))
    if found is None:
        return 127, "systemctl is not installed here"
    try:
        return runner([found, "--user", *arguments], dict(env))
    except (WizardError, ConductorError, OSError) as exc:
        return 1, str(exc)


def _said(text: str) -> str:
    return " ".join((text or "").split())[:200] or "no message"


def _healthy(env: Mapping[str, str], runner: ServiceRunner, connector: Connector | None, host: str, port: int, clock: Callable[[], float],
             sleep: Callable[[float], None]) -> str | None:
    """None when the service is active (and, with a ``connector``, accepts a connection at ``host:port``) within the wait; else what was still wrong."""
    deadline = clock() + HEALTH_SECONDS
    problem = "no answer yet"
    while True:
        code, text = _systemctl(env, runner, "is-active", ws.UNIT_NAME)
        if code != 0 or text.strip() != "active":
            problem = f"the service manager says {_said(text) if code else text.strip() or 'not active'}"
        elif connector is not None and not connector(host, port):
            problem = f"the service is active but nothing accepts a connection on {host}:{port} yet"
        else:
            return None
        if clock() >= deadline:
            return problem
        sleep(1)


def confirm(env: Mapping[str, str], plan: dict[str, Any], *, runner: ServiceRunner, connector: Connector, clock: Callable[[], float], sleep: Callable[[float], None]) -> dict[str, Any]:
    view = setup_reset.systemd_view(env, setup_reset.setup_roots(env), runner)
    if view["state"] != "ok":
        raise _no("MANAGER", "The service manager cannot be reached" + (" (systemctl is not installed here)." if view["state"] == "no_systemctl" else "."),
                  "The service must be restarted for the listener to start, and a restart that cannot be checked could leave you without a controller.",
                  "log in through a normal session (a desktop login, or ssh), run `loginctl enable-linger $USER`, then try again.")
    if view["FragmentPath"] != plan["unit"] or view["ActiveState"] != "active":
        raise _no("MANAGER", f"The service is not running from {plan['unit']} (the manager says it is {view['ActiveState']}, unit file {view['FragmentPath'] or 'none'}).",
                  "The change restarts the service and checks it came back, which only means something for the wizard's unit that is running now.",
                  "start the service with `forgecommand setup wizard` (or `systemctl --user start " + ws.UNIT_NAME + "`), then try again.")
    planned = plan["plan"]
    listen_host, listen_port = plan["address"].rsplit(":", 1)
    listen_host = listen_host.strip("[]")
    probe_host = ("::1" if ":" in listen_host else "127.0.0.1") if ipaddress.ip_address(listen_host).is_unspecified else listen_host
    try:
        done = ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
    except ConfigurationError as exc:
        raise _no("APPLY", f"The unit could not be written ({str(exc)[:300]}).", "Setup puts back anything it had already changed, so the service and its unit are as they were.", "look at the message, then run the command with --plan again.") from None
    failed: str | None = None
    for step, arguments in (("reload", ("daemon-reload",)), ("restart", ("restart", ws.UNIT_NAME))):
        code, text = _systemctl(env, runner, *arguments)
        if code != 0:
            failed = f"`systemctl --user {' '.join(arguments)}` failed ({_said(text)})"
            break
    if failed is None:
        problem = _healthy(env, runner, connector, probe_host, int(listen_port), clock, sleep)
        if problem is not None:
            failed = f"the service did not become healthy within {HEALTH_SECONDS} seconds: {problem}"
    undo = _rollback_command(Path(plan["state"]), planned, done["record"]["payload_sha256"])
    if failed is None:
        return {**_not_kept(plan), "status": "LISTENING", "unit": plan["unit"], "listen": plan["address"], "names": plan["names"], "record_digest": done["record"]["payload_sha256"], "rollback_command": undo,
                "next": ([f"To undo this change and bring the previous service settings back exactly, run: {undo}, then `systemctl --user daemon-reload` and `systemctl --user restart {ws.UNIT_NAME}`."] if undo else []) + [f"The worker listener is up on {plan['address']}. Make a one-time code with `forgecommand machine code create --machine-id MACHINE_ID`, then enroll the other machine with `forgecommand-worker enroll --controller {plan['address']} --code -`."]}
    # Failure: put the previous unit back, reload, restart, and say plainly what happened.
    restored: list[str] = []
    problems: list[str] = []
    try:
        ws.rollback(planned, done["record"], confirmation=done["record"]["payload_sha256"])
        restored.append(f"the previous unit file {plan['unit']} was restored exactly")
    except (ConductorError, OSError, ValueError) as exc:
        problems.append(f"the previous unit could not be restored automatically ({str(exc)[:200]}). The backup is under {Path(planned['payload']['mutations'][0]['backup'])}; put it back with {undo or 'forgecommand setup rollback (the saved plan and apply record are under the setup folder of the state directory)'}")
    if not problems:
        for arguments in (("daemon-reload",), ("restart", ws.UNIT_NAME)):
            code, text = _systemctl(env, runner, *arguments)
            if code != 0:
                problems.append(f"`systemctl --user {' '.join(arguments)}` failed after the restore ({_said(text)})")
                break
        else:
            back = _healthy(env, runner, None, "", 0, clock, sleep)
            if back is None:
                restored.append("the service was restarted with the old settings and is active")
            else:
                problems.append(f"the service did not come back active after the restore ({back})")
    return {"status": "ROLLED_BACK" if not problems else "RESTORE_INCOMPLETE", "failed": failed, "restored": restored, "problems": problems, "unit": plan["unit"],
            "next": ([f"The listener was not enabled: {failed}. Your previous settings are back. Look at `journalctl --user -u {ws.UNIT_NAME}`, fix the cause, then run --plan again."]
                     if not problems else
                     [f"The listener was not enabled ({failed}) and the old settings are not fully back. Check `systemctl --user status {ws.UNIT_NAME}` and `journalctl --user -u {ws.UNIT_NAME}`, then run {undo} to put the previous unit back, and restart the service."]
                     if undo else
                     [f"The listener was not enabled ({failed}) and the old settings are not fully back. Check `systemctl --user status {ws.UNIT_NAME}` and `journalctl --user -u {ws.UNIT_NAME}`, then run `forgecommand setup wizard` to repair the service."])}


def add_parser(setup_sub: Any) -> None:
    parser = setup_sub.add_parser("worker-listener", help="turn on the worker listener in the service unit the wizard wrote, restart the service, and undo it if it fails",
                                  description="Adds --worker-listen (and the names its certificate carries) to the wizard's own service unit and restarts the service, so enrolled machines can connect to this controller. "
                                              "Run with --plan first, read it, then run it again with --confirm and the digest it printed. A unit that was edited by hand is refused.")
    parser.add_argument("--model-host", required=True, metavar="IP", help="address of the machine that runs the model (a literal IP); the listener goes on the interface that reaches it")
    parser.add_argument("--address", metavar="IP:PORT", help=f"where to listen (default: this machine's address towards the model host, port {DEFAULT_PORT}); 0.0.0.0 or :: only with --allow-unspecified-bind")
    parser.add_argument("--name", action="append", default=[], dest="names", metavar="NAME", help="a host name or address the listener's certificate carries, the one workers connect to (repeatable; default: the listen address)")
    parser.add_argument("--adopt", action="store_true", help="replace a unit that was changed outside setup: the plan shows the lines it replaces, setup keeps a copy of the unit first, and one command puts it back")
    parser.add_argument("--allow-unspecified-bind", action="store_true", help="allow listening on every interface (0.0.0.0 or ::); the traffic is still TLS 1.3 with a client certificate")
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--plan", action="store_true", help="show the change and the digest that confirms it; nothing changes")
    choice.add_argument("--confirm", metavar="DIGEST", help="make the change the plan showed; refused if anything differs")


def run(args: argparse.Namespace, *rest: Any, **seams: Any) -> int:
    """The command: ``execute``, with every refusal given the one JSON refusal shape and a non-zero exit (never a traceback)."""
    from . import cli
    try:
        return execute(args, *rest, **seams)
    except mc.ModelChangeRefusal as exc:
        return cli._refuse(exc.code, exc)
    except (ConductorError, OSError, ValueError) as exc:
        return cli._refuse(cli._error_code(exc), str(exc))


def execute(args: argparse.Namespace, runner: ServiceRunner | None = None, env: Mapping[str, str] | None = None, *, ip_runner: ServiceRunner | None = None,
        connector: Connector | None = None, clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep) -> int:
    from . import cli
    env = dict(os.environ if env is None else env)
    runner = runner or run_systemctl
    plan = build_plan(env, model_host=args.model_host, address=args.address, names=list(args.names), allow_unspecified=bool(args.allow_unspecified_bind), ip_runner=ip_runner or run_systemctl,
                      adopt=bool(getattr(args, "adopt", False)))
    if not args.confirm:
        cli.emit({**_describe(plan), "next": ["Nothing was changed. To make this change run: "
                                              + _command(model_host=plan["model_host"], address=plan["address"], names=plan["names"], allow_unspecified=bool(args.allow_unspecified_bind))
                                              + (" --adopt" if plan["adopted"] else "") + f" --confirm {plan['digest']}"]})
        return cli.EXIT_CONFIRMATION_REQUIRED
    given = args.confirm.strip().lower()
    if not DIGEST.fullmatch(given):
        raise _no("DIGEST", "--confirm needs the 64-character digest that --plan printed.", "It binds the change to what you read.", "run the same command with --plan and copy the digest.")
    if given != plan["digest"]:
        raise _no("PLAN_STALE", "That digest is not the current plan's digest.", "The unit, the setup, or the network differs from what the plan described.", "run the command with --plan again and read it.")
    result = confirm(env, plan, runner=runner, connector=connector or _tcp_accepts, clock=clock, sleep=sleep)
    cli.emit(result)
    return cli.EXIT_OK if result["status"] == "LISTENING" else cli.EXIT_REFUSED


# The helpers other setup commands that restart the service share (``setup api-listener``).
exec_line, systemctl, said, rollback_command, tcp_accepts = _exec_line, _systemctl, _said, _rollback_command, _tcp_accepts
