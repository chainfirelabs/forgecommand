"""``setup api-listener [--address 127.0.0.1:PORT] [--origin ORIGIN]... [--no-origins] --plan | --confirm DIGEST`` (R22; --no-origins ECO-D-248).

Turns on the authenticated listener (``serve --api-listen``) in the service unit the setup wizard wrote, without asking for the install inputs again.  The unit is
planned as a service-only REPAIR from the inputs of the last applied setup plan plus the listener address and the allowed dashboard origins, and written by
``workstation_setup.apply``.  That is what ``setup plan --mode REPAIR --only service`` and ``setup apply`` do, so the journal, backup and apply record stay right and a
later setup run starts from the new settings.  If the reload, the restart or the health check fails, ``workstation_setup.rollback`` puts the old unit and setup's
record of it back, and the service restarts with the old settings.

The listener starts only once a way to sign in exists (an active token, an account with a password or setup code, or a sign-in provider).  The plan says which case
applies, and the health check follows it: with a way to sign in, the port must accept a connection; without one, the listener record must say it is waiting.  When
no account exists, the command then offers the first administrator account through ``forgecommand account create`` and ``account setup-code``.  That happens only
on a terminal, and the setup code goes only to that terminal: never to JSON, the invocation log, a plan or a result.

The wizard calls ``make_plan`` and ``apply_plan``; both raise ``model_change.ModelChangeRefusal`` with plain words.
"""
from __future__ import annotations

import argparse
import hashlib
import inspect
import ipaddress
import os
import re
import shlex
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from . import model_change as mc
from . import operator_commands as oc
from . import setup_agent_path, setup_reset
from . import setup_worker_listener as swl
from . import workstation_setup as ws
from .environment_contracts import canonical_json_bytes
from .errors import ConductorError, ConfigurationError
from .setup_wizard_steps import ServiceRunner, run_systemctl

CODE = "SETUP_API_LISTENER"
DEFAULT_ADDRESS = "127.0.0.1:8766"
HEALTH_SECONDS = 30
DIGEST = re.compile(r"[0-9a-f]{64}")
Connector = Callable[[str, int], bool]
Facts = Callable[[], dict[str, bool]]
Status = Callable[[], dict[str, Any]]


def _no(code: str, what: str, why: str, nxt: str) -> mc.ModelChangeRefusal:
    return mc.refuse(f"{CODE}_{code}", what + " Nothing was changed.", why, nxt)


# ------------------------------------------------------------------------------------------------ sign-in facts
def _settings(controller_root: Path) -> Any:
    from .config import Settings
    return Settings.from_root(controller_root)


def sign_in_facts(controller_root: Path) -> dict[str, bool]:
    """``ready``: some way to sign in exists now.  ``accounts``: at least one account exists.  Read-only; a missing database means neither."""
    from .accounts import accounts_exist
    from .database import ReadOnlyDatabase
    from .intents import sign_in_methods
    try:
        database = Path(_settings(controller_root).database)
        if not database.exists():
            return {"ready": False, "accounts": False}
        db = ReadOnlyDatabase(database)
        return {"ready": sign_in_methods(db).any, "accounts": accounts_exist(db)}
    except (ConductorError, OSError, ValueError) as exc:
        raise _no("SIGN_IN", f"The controller database could not be read ({str(exc)[:200]}).",
                  "The plan has to say whether the listener starts right away or waits for a way to sign in, and that comes from the database.",
                  "run `forgecommand doctor` to see what is wrong with the controller, then try again.") from None


def listener_record(controller_root: Path) -> dict[str, Any]:
    """What the running service last said about its authenticated listener (``intents.api_listener_status``), or an empty answer when it cannot be read."""
    from .intents import api_listener_status
    try:
        return api_listener_status(Path(_settings(controller_root).database).parent)
    except (ConductorError, OSError, ValueError):
        return {"enabled": False}


def running_listener_state(env: Mapping[str, str], *, facts: Facts | None = None) -> dict[str, Any] | None:
    """USE-07: the sign-in facts of the listener that is on now, in the shape ``offer_first_account`` reads (``controller_root``, ``address``, ``ready``, ``accounts``).

    Read only, and no plan: a plan refuses when nothing would change, and here nothing does.  None when the unit is not one setup wrote or the database cannot be read."""
    roots = setup_reset.setup_roots(env)
    kind, unit_sha = setup_reset.look_path(roots["unit"])
    last = swl.last_applied_plan(roots["state"], str(roots["unit"]), unit_sha) if kind == "regular" and unit_sha is not None else None
    if last is None:
        return None
    inputs = last["payload"]["inspection"]["payload"]["inputs"]
    controller_root = Path(inputs["config_root"]).parent
    try:
        found = (facts or (lambda: sign_in_facts(controller_root)))()
    except (ConductorError, OSError, ValueError):
        return None
    return {"controller_root": str(controller_root), "address": str(inputs.get("api_listen") or ""), "ready": bool(found.get("ready")), "accounts": bool(found.get("accounts"))}


# ------------------------------------------------------------------------------------------------ plan
def _command(address: str, origins: list[str], withdraw: bool = False) -> str:
    if withdraw:
        return "forgecommand setup api-listener --no-origins"
    return f"forgecommand setup api-listener --address {address}" + "".join(f" --origin {shlex.quote(origin)}" for origin in origins)


def saved_origins(controller_root: Path) -> list[str] | None:
    """The dashboard addresses saved in the controller settings (``api_allow_origins``), which a change to the start line does not reach; None when unreadable."""
    try:
        return [str(item) for item in _settings(controller_root).api_allow_origins]
    except (ConductorError, OSError, ValueError):
        return None


def make_plan(env: Mapping[str, str], *, address: str | None, origins: list[str] | None, facts: Facts | None = None, withdraw: bool = False) -> dict[str, Any]:
    """The plan for turning the listener on.  ``origins`` None keeps the allowed origins the service has now.  ``withdraw`` (``--no-origins``, ECO-D-248) keeps the
    listener on its address and takes every ``--api-allow-origin`` off the start line; it needs the listener on.  Writes nothing."""
    if withdraw:
        for name, given in (("--origin", origins is not None), ("--address", address is not None)):
            if given:
                raise _no("NO_ORIGINS", f"--no-origins and {name} cannot be used together.",
                          "--no-origins takes every dashboard address off the start line and keeps the listener where it is.",
                          "use --no-origins on its own. To change the addresses or the listener address instead, leave --no-origins out.")
    roots = setup_reset.setup_roots(env)
    unit_path = roots["unit"]
    kind, unit_sha = setup_reset.look_path(unit_path)
    if kind != "regular" or unit_sha is None:
        raise _no("UNIT", f"The service unit {unit_path} is {'missing' if kind == 'missing' else 'not a regular file'}.",
                  "This command only changes the service unit that the setup wizard wrote.", "run `forgecommand setup wizard` to set up the service first.")
    last = swl.last_applied_plan(roots["state"], str(unit_path), unit_sha)
    if last is None:
        earlier = swl.adoptable_plan(roots["state"], str(unit_path))
        if earlier is None:
            raise _no("UNIT", f"The service unit {unit_path} does not match any setup this install has a record of.",
                      "ForgeCommand only rewrites a unit it can prove it wrote, so that no change it did not make is lost.",
                      "run `forgecommand setup wizard`. It sets up the service and keeps a copy of what it replaces.")
        written = next(item["content"] for item in earlier["payload"]["mutations"] if item["path"] == str(unit_path))
        lines = swl.changed_lines(written, Path(unit_path).read_text(encoding="utf-8", errors="replace"))
        why = "ForgeCommand only rewrites a unit it can prove it wrote, so that no change it did not make is lost."
        nxt = "run `forgecommand setup wizard`. It repairs the service and keeps a copy of the unit it replaces. Then run this command again."
        raise _no("UNIT_UNPROVEN", swl.fit_changed_lines(f"The service unit {unit_path} was changed outside setup. These lines differ from what setup wrote: ", lines, why, nxt), why, nxt)
    inputs = last["payload"]["inspection"]["payload"]["inputs"]
    if inputs["unit_path"] != str(unit_path) or inputs["launcher_path"] != str(roots["launcher"]) or inputs["state_root"] != str(roots["state"]):
        raise _no("UNIT", "The last setup used locations other than the default ones.", "This command only changes the wizard's own unit at its default path.",
                  "run `forgecommand setup wizard`, which sets up the service at the default locations.")
    controller_root = Path(inputs["config_root"]).parent
    withdrawn: list[str] = []
    if withdraw:
        if not inputs.get("api_listen"):
            raise _no("LISTENER_OFF", "The authenticated listener is off, so its start line has no dashboard addresses to withdraw.",
                      "--no-origins changes only the dashboard addresses. It does not turn the listener on.",
                      "to turn the listener on, run `forgecommand setup api-listener --plan`.")
        withdrawn = list(inputs.get("api_allow_origins") or [])
        if not withdrawn:
            raise _no("NOOP", f"The start line has no dashboard addresses, so there is nothing to withdraw. The listener on {inputs['api_listen']} stays as it is.",
                      "There is nothing to write.",
                      "to remove an address saved in the settings, run `forgecommand setup setting api_allow_origins --remove ADDRESS`.")
        address, origins = str(inputs["api_listen"]), []
    chosen = (address or "").strip() or DEFAULT_ADDRESS
    try:
        listen = ws.validate_api_listen(chosen, web_tls=ws.web_tls_mode(Path(inputs["config_root"])))
    except ConfigurationError:
        raise _no("ADDRESS", f"--address {chosen[:80]!r} is not a loopback address with a port.",
                  "The listener stays on this machine. A proxy on your network can sit in front of it.",
                  f"use 127.0.0.1:PORT or [::1]:PORT, for example --address {DEFAULT_ADDRESS}.") from None
    port = int(listen.rsplit(":", 1)[1])
    taken = {int(inputs.get("dashboard_port", ws.DEFAULT_DASHBOARD_PORT)): "the dashboard"}
    if inputs.get("worker_listen"):
        taken.setdefault(int(str(inputs["worker_listen"]).rsplit(":", 1)[1]), "the worker listener")
    if port in taken:
        # Issues row 151 (c): the example port passes the checks the asked-for port just failed: not taken by another listener, not the refused one, not in use now.
        example = next((item for item in range(8766, 8800) if item != port and item not in taken and not ws.port_is_busy(item)), None)
        raise _no("ADDRESS", f"Port {port} is already used by {taken[port]}.", "Two listeners cannot share one port.",
                  f"pick another port, for example --address 127.0.0.1:{example}." if example else "pick another port that nothing else uses.")
    if origins is None:
        allowed = list(inputs.get("api_allow_origins") or [])
    else:
        try:
            allowed = ws.validate_api_allow_origins([ws.typed_origin(origin)[0] for origin in origins])
        except ConfigurationError as exc:
            raise _no("ORIGIN", f"An --origin was refused: {str(exc)[:240].rstrip('.')}.", "The listener answers browsers only from the exact dashboard addresses you allow.",
                      "give each one as scheme://host[:port] with no path, for example --origin https://dash.example.test.") from None
    # Every recorded input that inspect takes is passed on unchanged (so the worker listener, the dashboard port and any later input stay as they are); only the two
    # listener inputs are new.
    kept = {name: inputs[name] for name in inspect.signature(ws.inspect).parameters if name in inputs and name not in {"api_listen", "api_allow_origins", "env"}}
    old_text = Path(unit_path).read_text(encoding="utf-8")
    left_off = setup_agent_path.left_off(env, inputs, old_text)        # R39 item 2: the configured agent program's folder would stay off the PATH
    if left_off is not None:
        raise _no("AGENT_PATH", *left_off)
    kept[ws.AGENT_PROGRAM_INPUT] = setup_agent_path.kept_program(inputs, old_text)     # issues row 151: the agent folder the unit has on PATH stays there
    try:
        fresh = ws.inspect(last["payload"]["inspection"]["payload"]["profile"], **kept, api_listen=listen, api_allow_origins=allowed or None,
                           env={"HOME": inputs["home"], "XDG_CONFIG_HOME": inputs["xdg_config_home"]})
        planned = ws.plan(fresh, mode="REPAIR", scope="SERVICE")
    except ConfigurationError as exc:
        raise _no("PLAN", f"The service could not be planned: {str(exc)[:300]}", "The choices from the last setup are kept as they are, so a problem in them has to be fixed first.",
                  "run `forgecommand setup wizard` to repair the setup, then try again.") from None
    mutations = planned["payload"]["mutations"]
    if not mutations:
        raise _no("NOOP", f"The service already runs the listener on {listen} with these origins.", "There is nothing to write.",
                  f"if the listener does not answer, run `forgecommand doctor` and look at `journalctl --user -u {ws.UNIT_NAME}`.")
    if [item["path"] for item in mutations] != [str(unit_path)]:
        others = [item["path"] for item in mutations if item["path"] != str(unit_path)]
        raise _no("PLAN", f"The change would also rewrite {', '.join(others)}.", "This command changes the service unit only.",
                  "run `forgecommand setup wizard` to bring the launcher up to date first, then try again.")
    found = (facts or (lambda: sign_in_facts(controller_root)))()
    ready, accounts = bool(found.get("ready")), bool(found.get("accounts"))
    binding = {"plan_facts": ws.plan_facts(planned["payload"]), "previous_unit_sha256": unit_sha, "sign_in_ready": ready}
    shown = {"digest": hashlib.sha256(canonical_json_bytes(binding)).hexdigest(), "plan": planned, "unit": str(unit_path), "state": str(roots["state"]),
             "controller_root": str(controller_root), "address": listen, "origins": allowed, "ready": ready, "accounts": accounts,
             "exec_before": swl.exec_line(old_text), "exec_after": swl.exec_line(mutations[0]["content"])}
    if withdraw:
        shown.update(withdrawn=withdrawn, saved_origins=saved_origins(controller_root))
    else:
        dropped = [item for item in inputs.get("api_allow_origins") or [] if item not in allowed]      # issues row 151: a start-line address this plan takes away
        if dropped:
            shown.update(dropped=dropped, saved_origins=saved_origins(controller_root))
    return shown


def describe(plan: dict[str, Any]) -> dict[str, Any]:
    """The plan as the person reads it.  Nothing in it names the moment it was made, so the same plan shows the same text and digest later."""
    unit, address = ws.UNIT_NAME, plan["address"]
    if plan["ready"]:
        sign_in = "A way to sign in already exists, so the listener starts as soon as the service restarts."
        health = f"after the restart, the service must report active and accept a connection on {address} within {HEALTH_SECONDS} seconds"
    else:
        sign_in = ("No way to sign in exists yet: no access token, no account with a password or setup code, and no sign-in provider. "
                   "The listener stays off until one exists. After the restart the service runs and waits, and the listener starts a few seconds after the first one is made.")
        health = f"after the restart, the service must report active and say that the listener on {address} is waiting for a way to sign in, within {HEALTH_SECONDS} seconds"
    shown = {"status": "PLAN", "unit": plan["unit"], "listen": address, "origins": plan["origins"], "exec_before": plan["exec_before"], "exec_after": plan["exec_after"],
             "sign_in": sign_in, "health_check": health,
             "restart": f"`systemctl --user daemon-reload` and `systemctl --user restart {unit}`. The controller stops and starts again, so it is unavailable for a moment.",
             "rollback": "if the reload, the restart or the health check fails, setup puts the old unit file back exactly, reloads, and restarts the service with the old settings",
             "digest": plan["digest"]}
    if "withdrawn" in plan or "dropped" in plan:
        saved = plan["saved_origins"]
        gone = plan["withdrawn"] if "withdrawn" in plan else plan["dropped"]
        shown.update(withdrawn=gone, saved_origins=saved or [],
                     withdraw=f"The start line stops allowing these dashboard addresses: {', '.join(gone)}. The listener stays on at {address}.",
                     saved=(f"These addresses are saved in the settings and stay allowed after the restart: {', '.join(saved)}. This command does not remove them. To remove one, run "
                            "`forgecommand setup setting api_allow_origins --remove ADDRESS`, which shows the change first." if saved else
                            "No dashboard address is saved in the settings, so none stays allowed after the restart." if saved is not None else
                            "Setup could not read the settings, so it cannot say which saved dashboard addresses stay allowed. Run `forgecommand setup setting list` to see them."))
    if not plan["accounts"]:
        shown["account"] = ("There is no account yet. After the change, on a terminal, this command offers to create the first administrator account and give it a one-time setup code. "
                            "The code is shown only on your terminal. Without a terminal it prints the commands to run instead.")
    return shown


# ------------------------------------------------------------------------------------------------ confirm
def _probe_host(address: str) -> tuple[str, int]:
    host, port = address.rsplit(":", 1)
    return str(ipaddress.ip_address(host.strip("[]"))), int(port)


def _same(record: Mapping[str, Any], address: str) -> bool:
    try:
        return _probe_host(str(record.get("address") or "")) == _probe_host(address)
    except ValueError:
        return False


def _healthy(env: Mapping[str, str], runner: ServiceRunner, check: Callable[[], str | None], clock: Callable[[], float], sleep: Callable[[float], None]) -> str | None:
    """None when the service is active and ``check`` finds nothing wrong within the wait; else what was still wrong."""
    deadline = clock() + HEALTH_SECONDS
    while True:
        code, text = swl.systemctl(env, runner, "is-active", ws.UNIT_NAME)
        if code != 0 or text.strip() != "active":
            problem: str | None = f"the service manager says {swl.said(text) if code else text.strip() or 'not active'}"
        else:
            problem = check()
            if problem is None:
                return None
        if clock() >= deadline:
            return problem
        sleep(1)


def apply_plan(env: Mapping[str, str], plan: dict[str, Any], *, runner: ServiceRunner, connector: Connector, listener_status: Status,
               clock: Callable[[], float], sleep: Callable[[float], None]) -> dict[str, Any]:
    """Write the unit, reload, restart and check.  On any failure the old unit and setup's record of it come back and the service restarts with them."""
    view = setup_reset.systemd_view(env, setup_reset.setup_roots(env), runner)
    if view["state"] != "ok":
        raise _no("MANAGER", "The service manager cannot be reached" + (" (systemctl is not installed here)." if view["state"] == "no_systemctl" else "."),
                  "The service must restart for the listener to start, and a restart that cannot be checked could leave you without a controller.",
                  "log in through a normal session (a desktop login, or ssh), run `loginctl enable-linger $USER`, then try again.")
    if view["FragmentPath"] != plan["unit"] or view["ActiveState"] != "active":
        raise _no("MANAGER", f"The service is not running from {plan['unit']} (the manager says it is {view['ActiveState']}, unit file {view['FragmentPath'] or 'none'}).",
                  "The change restarts the service and checks that it came back. That check only means something for the wizard's unit while it runs.",
                  f"start the service with `systemctl --user start {ws.UNIT_NAME}` (or run `forgecommand setup wizard`), then try again.")
    planned, address = plan["plan"], plan["address"]
    host, port = _probe_host(address)
    before = listener_status()
    earlier = (before.get("pid"), before.get("started_at")) if before.get("enabled") else None

    def ready_check() -> str | None:
        return None if connector(host, port) else f"the service is active but nothing accepts a connection on {address} yet"

    def waiting_check() -> str | None:
        if connector(host, port):
            return None         # a way to sign in was made in the meantime and the listener already started
        record = listener_status()
        if not record.get("enabled") or not _same(record, address) or (record.get("pid"), record.get("started_at")) == earlier:
            return f"the restarted service has not said yet that a listener on {address} is waiting"
        return None if record.get("waiting_for_token") else f"the listener on {address} neither waits nor accepts a connection"
    try:
        done = ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
    except ConfigurationError as exc:
        raise _no("APPLY", f"The unit could not be written ({str(exc)[:300]}).", "Setup puts back anything it had already changed, so the service and its unit are as they were.",
                  "read the message, fix the cause, then run the command with --plan again.") from None
    failed: str | None = None
    for arguments in (("daemon-reload",), ("restart", ws.UNIT_NAME)):
        code, text = swl.systemctl(env, runner, *arguments)
        if code != 0:
            failed = f"`systemctl --user {' '.join(arguments)}` failed ({swl.said(text)})"
            break
    if failed is None:
        problem = _healthy(env, runner, ready_check if plan["ready"] else waiting_check, clock, sleep)
        if problem is not None:
            failed = f"the service did not become healthy within {HEALTH_SECONDS} seconds: {problem}"
    undo = swl.rollback_command(Path(plan["state"]), planned, done["record"]["payload_sha256"])
    if failed is None:
        undo_line = ([f"To undo this change and bring the old service settings back exactly, run: {undo}, then `systemctl --user daemon-reload` and `systemctl --user restart {ws.UNIT_NAME}`."]
                     if undo else [])
        if plan["ready"] or connector(host, port):
            return {"status": "LISTENING", "unit": plan["unit"], "listen": address, "origins": plan["origins"], "record_digest": done["record"]["payload_sha256"],
                    "rollback_command": undo, "next": [*undo_line, f"The authenticated listener is up on {address}. Run `forgecommand doctor` to see it."]}
        steps = ([f"No account exists yet. Create the first administrator account: {oc.account_create_command()}, "
                  f"then give it a one-time setup code: {oc.account_setup_code_command()}."]
                 if not plan["accounts"] else [f"Give an account a one-time setup code: {oc.account_setup_code_command()}, or issue an access token with `forgecommand token issue`."])
        return {"status": "WAITING_FOR_SIGN_IN", "unit": plan["unit"], "listen": address, "origins": plan["origins"], "record_digest": done["record"]["payload_sha256"],
                "rollback_command": undo,
                "next": [*undo_line, f"The service runs with the listener turned on, but the listener on {address} does not answer yet: no way to sign in exists.",
                         *steps, "The listener starts a few seconds after that."]}
    restored: list[str] = []
    problems: list[str] = []
    try:
        ws.rollback(planned, done["record"], confirmation=done["record"]["payload_sha256"])
        restored.append(f"the old unit file {plan['unit']} was put back exactly")
    except (ConductorError, OSError, ValueError) as exc:
        problems.append(f"the old unit could not be put back automatically ({str(exc)[:200]}). The copy is at {Path(planned['payload']['mutations'][0]['backup'])}; "
                        f"put it back with {undo or 'forgecommand setup rollback (the saved plan and apply record are in the setup folder of the state directory)'}")
    if not problems:
        for arguments in (("daemon-reload",), ("restart", ws.UNIT_NAME)):
            code, text = swl.systemctl(env, runner, *arguments)
            if code != 0:
                problems.append(f"`systemctl --user {' '.join(arguments)}` failed after the restore ({swl.said(text)})")
                break
        else:
            back = _healthy(env, runner, lambda: None, clock, sleep)
            if back is None:
                restored.append("the service restarted with the old settings and is active")
            else:
                problems.append(f"the service did not come back active after the restore ({back})")
    not_done = "The dashboard addresses were not withdrawn" if "withdrawn" in plan else "The listener was not turned on"
    if not problems:
        nxt = [f"{not_done}: {failed}. Your old settings are back. Look at `journalctl --user -u {ws.UNIT_NAME}`, fix the cause, then run --plan again."]
    elif undo:
        nxt = [f"{not_done} ({failed}), and the old settings are not fully back. Check `systemctl --user status {ws.UNIT_NAME}` and "
               f"`journalctl --user -u {ws.UNIT_NAME}`, then run {undo} to put the old unit back, and restart the service."]
    else:
        nxt = [f"{not_done} ({failed}), and the old settings are not fully back. Check `systemctl --user status {ws.UNIT_NAME}` and "
               f"`journalctl --user -u {ws.UNIT_NAME}`, then run `forgecommand setup wizard` to repair the service."]
    return {"status": "ROLLED_BACK" if not problems else "RESTORE_INCOMPLETE", "failed": failed, "restored": restored, "problems": problems, "unit": plan["unit"], "next": nxt}


# ------------------------------------------------------------------------------------------------ the first administrator account
def _account_command(namespace: argparse.Namespace) -> int:
    from . import cli
    return cli.run_accounts(namespace)


def _said_no(records: list[dict[str, Any]]) -> bool:
    """True when an account command that ran in this process answered DECLINED: the person said no to its question."""
    return any(isinstance(item.get("result"), dict) and item["result"].get("status") == "DECLINED" for item in records)


def _fact(facts: Facts, key: str) -> bool:
    try:
        return bool(facts().get(key))
    except (ConductorError, OSError, ValueError):
        return False        # a database that cannot be read does not prove the step worked


def _account_stopped(plan: dict[str, Any], name: str, verb: str, said_no: bool) -> dict[str, Any]:
    """What to say when the person said no to an account step, or the step did not finish.  It never claims that a code exists."""
    quoted, address = shlex.quote(name), plan["address"]
    waits = f"The listener on {address} stays off until a way to sign in exists."
    if verb == "create":
        first = ("You answered no, so no account was made." if said_no
                 else "No account was made: `forgecommand account create` ended without making it. Its message is above.")
        return {"status": "NO_ACCOUNT_MADE", "listen": address,
                "next": [first, waits, f"To make the account later, run: forgecommand account create {quoted} --role admin, then forgecommand account setup-code {quoted}."]}
    first = (f"The account {name} was made, but you answered no to the setup code. No code was made, so {name} cannot sign in yet." if said_no
             else f"The account {name} was made, but `forgecommand account setup-code` ended without making a code, so {name} cannot sign in yet. Its message is above.")
    return {"status": "ACCOUNT_WITHOUT_CODE", "listen": address, "account": name,
            "next": [first, waits, f"To give {name} a setup code later, run: forgecommand account setup-code {quoted}"]}


def offer_first_account(plan: dict[str, Any], *, ask: Callable[[str], str], account_runner: Callable[[argparse.Namespace], int], connector: Connector,
                        clock: Callable[[], float], sleep: Callable[[float], None], facts: Facts | None = None) -> dict[str, Any]:
    """On a terminal only: ask for a name, then run ``account create`` (admin role) and ``account setup-code`` for it.  Each shows what it does and asks y/N.

    Both commands exit 0 when the person answers no, so the exit code alone says nothing.  After each one this reads what happened: a DECLINED answer from a command
    that ran in this process, and the database in every case (``facts``: the account exists after create; a way to sign in exists after setup-code).
    The setup code is printed by the account command to the terminal.  Whatever that command records for the invocation log is dropped here, so the code reaches
    no log, and the result this returns never holds it."""
    from . import cli
    check = facts or (lambda: sign_in_facts(Path(plan["controller_root"])))
    later = [f"To make it later, run: {oc.account_create_command()}, then {oc.account_setup_code_command()}."]
    name = " ".join(ask("No account exists yet. Name of the first administrator (leave empty to skip): ").split())
    if not name:
        return {"status": "NO_ACCOUNT_MADE", "listen": plan["address"], "next": ["No account was made.", *later]}
    root = plan["controller_root"]
    state = cli.output_state()
    kept, command = list(state.records), state.command
    try:
        for verb, extra, proof in (("create", {"role": "admin"}, "accounts"), ("setup-code", {"origin": None, "no_qr": False}, "ready")):
            state.command = ("account", verb)
            start = len(state.records)
            code = account_runner(argparse.Namespace(root=root, command="account", account_command=verb, name=name, yes=False, **extra))
            said_no = _said_no(state.records[start:])
            del state.records[start:]
            if said_no or code != 0 or not _fact(check, proof):
                return _account_stopped(plan, name, verb, said_no)
    finally:
        state.records[:] = kept
        state.command = command
    host, port = _probe_host(plan["address"])
    deadline = clock() + HEALTH_SECONDS
    while not connector(host, port):
        if clock() >= deadline:
            return {"status": "ACCOUNT_MADE_LISTENER_WAITING", "listen": plan["address"], "account": name,
                    "next": [f"The account {name} and its setup code were made, but the listener on {plan['address']} did not answer within {HEALTH_SECONDS} seconds.",
                             "Run `forgecommand doctor` to see why."]}
        sleep(1)
    return {"status": "LISTENING", "listen": plan["address"], "account": name,
            "next": [f"The account {name} was made and the listener is up on {plan['address']}. {name} signs in with the setup code shown above and chooses a password."]}


# ------------------------------------------------------------------------------------------------ the command
def add_parser(setup_sub: Any) -> None:
    parser = setup_sub.add_parser("api-listener", help="turn on the authenticated listener in the service unit the wizard wrote, restart the service, and undo it if it fails",
                                  description="Adds --api-listen (and the dashboard addresses allowed to call it) to the wizard's own service unit and restarts the service. "
                                              "Run with --plan first and read it. Then run it again with --confirm and the digest it printed. A unit edited outside setup is refused.")
    parser.add_argument("--address", metavar="127.0.0.1:PORT", help=f"where the listener answers, on this machine only (default {DEFAULT_ADDRESS}); [::1]:PORT also works")
    parser.add_argument("--origin", action="append", dest="origins", metavar="ORIGIN",
                        help="a dashboard address allowed to call the listener from a browser, as scheme://host[:port], for example https://dash.example.test "
                             "(repeatable; leave it out to keep the addresses the service allows now)")
    parser.add_argument("--no-origins", action="store_true",
                        help="take every --api-allow-origin address off the start line and keep the listener on its address; addresses saved in the settings stay "
                             "allowed (not with --origin or --address)")
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--plan", action="store_true", help="show the change and the digest that confirms it; nothing changes")
    choice.add_argument("--confirm", metavar="DIGEST", help="make the change the plan showed; refused if anything is different now")


def run(args: argparse.Namespace, *rest: Any, **seams: Any) -> int:
    """The command: ``execute``, with every refusal given the one JSON refusal shape and a non-zero exit (never a traceback)."""
    from . import cli
    try:
        return execute(args, *rest, **seams)
    except mc.ModelChangeRefusal as exc:
        return cli.refuse(exc.code, exc)
    except (ConductorError, OSError, ValueError) as exc:
        return cli.refuse(cli.error_code(exc), str(exc))


def execute(args: argparse.Namespace, runner: ServiceRunner | None = None, env: Mapping[str, str] | None = None, *, connector: Connector | None = None,
            facts: Facts | None = None, listener_status: Status | None = None, terminal: Callable[[], bool] | None = None, ask: Callable[[str], str] | None = None,
            account_runner: Callable[[argparse.Namespace], int] | None = None, clock: Callable[[], float] = time.monotonic,
            sleep: Callable[[float], None] = time.sleep) -> int:
    from . import cli
    from .qualification_run import _default_ask, interactive_terminal
    env = dict(os.environ if env is None else env)
    origins = None if args.origins is None else list(args.origins)
    given = ""
    if args.confirm:
        given = args.confirm.strip().lower()
        if not DIGEST.fullmatch(given):
            raise _no("DIGEST", "--confirm needs the 64-character digest that --plan printed.", "It ties the change to the plan you read.", "run the same command with --plan and copy the digest.")
    withdraw = bool(getattr(args, "no_origins", False))
    plan = make_plan(env, address=args.address, origins=origins, facts=facts, withdraw=withdraw)
    if not args.confirm:
        cli.emit({**describe(plan), "next": [f"Nothing was changed. To make this change, run: {_command(plan['address'], plan['origins'], withdraw)} --confirm {plan['digest']}"]})
        return cli.EXIT_CONFIRMATION_REQUIRED
    if given != plan["digest"]:
        raise _no("PLAN_STALE", "That digest is not the digest of the current plan.", "The unit, the setup, the settings you gave or the ways to sign in differ from what the plan described.",
                  "run the command with --plan again and read it.")
    connector = connector or swl.tcp_accepts
    result = apply_plan(env, plan, runner=runner or run_systemctl, connector=connector,
                        listener_status=listener_status or (lambda: listener_record(Path(plan["controller_root"]))), clock=clock, sleep=sleep)
    offer = (result["status"] == "WAITING_FOR_SIGN_IN" and not plan["accounts"] and not cli.output_state().json and (terminal or interactive_terminal)())
    if offer:
        result["next"] = [line for line in result["next"] if "forgecommand account create" not in line]
    cli.emit(result)
    if offer:
        cli.emit(offer_first_account(plan, ask=ask or _default_ask, account_runner=account_runner or _account_command, connector=connector, clock=clock, sleep=sleep,
                                     facts=facts))
    return cli.EXIT_OK if result["status"] in {"LISTENING", "WAITING_FOR_SIGN_IN"} else cli.EXIT_REFUSED
