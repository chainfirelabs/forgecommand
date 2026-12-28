"""The agent program's folder on the service PATH when ``setup inspect`` is run without ``--omp-executable``.

The controller configuration names the program the workers are launched with, so the command line takes it from there when the file and the program pass the checks below.
As with the listener settings, only the command line carries it over: ``inspect`` itself, and the re-inspection ``apply`` makes, take exactly what they are given.
When nothing can be taken over, the functions here word what is missing and the commands that add it.  Everything here only reads.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from . import workstation_setup as ws
from .errors import ConfigurationError

PROGRAM_OPTION = "--" + ws.AGENT_PROGRAM_INPUT.replace("_", "-")
FOLDER_OPTION = "--" + ws.AGENT_FOLDER_INPUT.replace("_", "-")
PROGRAM_PLACEHOLDER = "/full/path/to/agent-program"
FOLDER_PLACEHOLDER = "/full/path/to/agent-configuration"
Note = tuple[str, list[str]]        # what is missing, and the commands that add it


def _shown(value: object) -> str:
    return "".join(char for char in str(value) if char.isprintable())[:200]


def _others_can_change(info: os.stat_result, owners: tuple[int, ...]) -> bool:
    return info.st_uid not in owners or bool(info.st_mode & 0o022)


def configured_program(config_root: Path) -> tuple[str | None, str]:
    """``(program, "")`` when the controller configuration names a program that can be taken over, else ``(None, why)``.  Anything that cannot be checked gives None."""
    path = config_root / "controller.json"
    shown = _shown(path)
    try:
        data, info = ws.read_explicit(path, "controller configuration", missing_ok=True)
        if data is None or info is None:
            return None, f"there is no controller configuration at {shown} to take the program from"
        body = json.loads(data.decode("utf-8"))
    except (ConfigurationError, OSError, ValueError, RecursionError):
        return None, f"the controller configuration {shown} cannot be read"
    if _others_can_change(info, (os.getuid(),)):
        return None, f"the controller configuration {shown} belongs to another user or can be written by others, so the program it names is not used"
    value = body.get(ws.AGENT_PROGRAM_INPUT) if isinstance(body, dict) else None
    if not isinstance(value, str) or not value.strip():
        return None, f"the controller configuration {shown} names no agent program"
    value = value.strip()
    if not value.startswith("/") or any(ord(char) < 32 or char == "\x7f" for char in value):
        return None, f"the agent program in {shown} is not a full path"
    program = os.path.normpath(value)
    named = f"the agent program {_shown(program)}, named in {shown},"
    folder = os.path.dirname(program)
    if ":" in folder:
        return None, f"the folder of {named} cannot go on a service PATH, because its name contains ':'"
    try:
        if not (os.path.isfile(program) and os.access(program, os.X_OK)):
            return None, f"{named} is not there or cannot be run"
        real = os.path.realpath(program)
        for item in (folder, real, os.path.dirname(real)):
            if _others_can_change(os.stat(item), (0, os.getuid())):
                return None, f"{named} is not used, because {_shown(item)} belongs to another user or can be written by others"
    except (OSError, ValueError):
        return None, f"{named} cannot be checked"
    return program, ""


def program_for_inspect(env: Mapping[str, str], *, config_root: str | None, omp_executable: str | None, omp_configuration_root: str | None) -> str | None:
    """The program ``forgecommand setup inspect`` passes to ``workstation_setup.inspect``: the one given, else the configured one.

    Nothing is taken over when ``--omp-configuration-root`` is given.  With both values an inspection can write ``controller.json``, and a value the person did not
    give must never reach that file.
    """
    if omp_executable is not None or omp_configuration_root:
        return omp_executable
    root = ws.absolute_path(config_root, "config_root") if config_root else ws.xdg_paths(env)[0]
    return configured_program(root)[0]


def _unit_path(unit_text: str) -> list[str] | None:
    """The folders of the PATH a service unit sets (its last ``Environment=`` assignment of PATH), or None when it sets none."""
    folders: list[str] | None = None
    for line in unit_text.splitlines():
        line = line.strip()
        if not line.startswith("Environment="):
            continue
        try:
            words = shlex.split(line[len("Environment="):])
        except ValueError:
            continue
        for word in words:
            if word.startswith("PATH="):
                folders = word[len("PATH="):].replace("%%", "%").replace("$$", "$").split(":")
    return folders


def unit_path_folders(unit_text: str) -> list[str]:
    """The folders of the PATH a service unit sets (its last ``Environment=`` assignment of PATH), or [] when it sets none."""
    return _unit_path(unit_text) or []


def kept_program(inputs: Mapping[str, Any], unit_text: str) -> str | None:
    """The agent program a listener step rebuilds the service unit with (issues row 151): the recorded one; else the one the controller configuration names.
    The configured program is kept only when its folder is already on the PATH of the unit being replaced.  A unit with no PATH assignment keeps the configured
    program, and its folder goes on the rebuilt unit's PATH.  As in ``program_for_inspect``, nothing is taken over when the inputs name the agent program's configuration folder."""
    recorded = inputs.get(ws.AGENT_PROGRAM_INPUT)
    if recorded or inputs.get(ws.AGENT_FOLDER_INPUT):
        return recorded
    program, _why = configured_program(Path(inputs["config_root"]))
    if program is None:
        return None
    # A unit older than the service PATH has no PATH line, so its programs came from the service manager's own PATH, which the rebuilt unit's explicit PATH replaces.
    # The configured program has passed the same ownership and write checks ``setup inspect`` makes, so its folder goes on the PATH instead of being lost.
    unit_path = _unit_path(unit_text)
    if unit_path is not None and os.path.dirname(program) not in unit_path:
        return None
    return program


def left_off(env: Mapping[str, str], inputs: Mapping[str, Any], unit_text: str) -> tuple[str, str, str] | None:
    """The refusal's what, why and next when a listener rebuild would keep the last setup's "no agent program" while the controller configuration names one
    whose folder the unit's PATH does not have (R39 item 2).  A fresh ``setup inspect`` takes that program, so the rebuild would leave the folder off the PATH
    without a word.  The listener commands only re-use the last setup's choices and show only the start line, so they do not add the folder themselves: the
    person sets the service up again with the program, then runs the listener command again.  None when the rebuild keeps the program, or there is none to take."""
    if inputs.get(ws.AGENT_PROGRAM_INPUT) or inputs.get(ws.AGENT_FOLDER_INPUT) or kept_program(inputs, unit_text) is not None:
        return None
    program, _why = configured_program(Path(inputs["config_root"]))
    if program is None:
        return None
    return (f"The last setup named no agent program, so the service PATH leaves out the folder of {_shown(program)}, which the controller configuration names "
            "as the agent program.",
            "This command keeps the last setup's choices and never adds a folder to the service PATH.",
            "set the service up again with the agent program, then run this command again. Run "
            f"`{inspect_command(env, inputs, program=program)}`, then "
            "`forgecommand setup plan --inspection setup-inspection.json --mode REPAIR --only service --json > setup-service-plan.json`, then "
            "`forgecommand setup apply --plan setup-service-plan.json --confirm PAYLOAD_SHA256` with the payload_sha256 value from setup-service-plan.json "
            "in place of PAYLOAD_SHA256.")


def _why_missing(inputs: Mapping[str, Any]) -> str:
    if inputs.get(ws.AGENT_FOLDER_INPUT):
        return f"setup does not take the program from the controller configuration when {FOLDER_OPTION} is given"
    program, why = configured_program(Path(inputs["config_root"]))
    return why if program is None else "this inspection was made without it"


def inspect_command(env: Mapping[str, str], inputs: Mapping[str, Any], *, program: str = PROGRAM_PLACEHOLDER) -> str:
    """The ``setup inspect`` command that makes the inspection ``inputs`` came from again, with the agent program ``program`` (a placeholder by default) added."""
    from . import setup_worker_listener as swl
    default_config, default_state = ws.xdg_paths(env)
    default_launcher, default_unit = ws.service_artifact_paths(env)
    words = ["forgecommand", "setup", "inspect"]

    def option(name: str, value: object) -> None:
        words.extend((name, shlex.quote(str(value))))

    for name, key, default in (("--config-root", "config_root", default_config), ("--state-root", "state_root", default_state),
                               ("--launcher-path", "launcher_path", default_launcher), ("--unit-path", "unit_path", default_unit)):
        if inputs[key] != str(default):
            option(name, inputs[key])
    for root in inputs.get("repository_roots") or []:
        option("--repository-root", root)
    if inputs.get("endpoint_file"):
        option("--endpoint-file", inputs["endpoint_file"])
    git = inputs.get("git_executable")
    if git and git != shutil.which("git", path=env.get("PATH", os.defpath)):
        option("--git-executable", git)
    option(PROGRAM_OPTION, program)
    folder = inputs.get(ws.AGENT_FOLDER_INPUT)
    # A first install writes the configuration, which needs both values.  With a configuration in place only the launcher and unit are written again.
    if folder or not os.path.lexists(Path(inputs["config_root"]) / "controller.json"):
        option(FOLDER_OPTION, folder or FOLDER_PLACEHOLDER)
    recorded = swl.recorded_listener_inputs(env, inputs["unit_path"], inputs["state_root"])
    if inputs.get("api_listen"):
        option("--api-listen", inputs["api_listen"])
        for origin in inputs.get("api_allow_origins") or []:
            option("--api-allow-origin", origin)
    elif "api_listen" in recorded:
        words.append("--no-api-listen")                  # the inspection turned it off; leaving this out would bring it back
    if "dashboard_port" in inputs or "dashboard_port" in recorded:
        option("--dashboard-port", inputs.get("dashboard_port", ws.DEFAULT_DASHBOARD_PORT))
    if "worker_listen" in recorded and "worker_listen" not in inputs:
        words.append("--no-worker-listen")
    elif "worker_listen" in inputs and "worker_listen" not in recorded:
        words.append("--carry-recorded-listeners")       # the worker listener came from the record of a missing unit; inspect has no option that sets it
    return " ".join(words) + " --json > setup-inspection.json"


def inspect_note(env: Mapping[str, str], inputs: Mapping[str, Any]) -> Note | None:
    """What ``setup inspect`` says beside an inspection that names no agent program; None when it names one."""
    if inputs.get(ws.AGENT_PROGRAM_INPUT):
        return None
    folder =f" and, where it appears, the agent program's configuration folder in place of {FOLDER_PLACEHOLDER}"
    command = inspect_command(env, inputs)
    return (f"Note: no {PROGRAM_OPTION} was given, and {_why_missing(inputs)}. A service unit planned from this inspection will not have the agent program's folder on "
            f"its PATH. To include it, run this with the full path of your agent program in place of {PROGRAM_PLACEHOLDER}"
            f"{folder if FOLDER_PLACEHOLDER in command else ''}, then make the plan from the new inspection:", [command])


def plan_note(env: Mapping[str, str], plan_body: Mapping[str, Any]) -> Note | None:
    """What is said beside a plan that writes the service unit from an inspection naming no agent program, with the commands that write it again with the folder."""
    inspection = plan_body.get("inspection")
    payload = inspection.get("payload") if isinstance(inspection, dict) else None
    inputs = payload.get("inputs") if isinstance(payload, dict) else None
    if not isinstance(inputs, dict) or ws.AGENT_PROGRAM_INPUT not in inputs or inputs[ws.AGENT_PROGRAM_INPUT]:
        return None
    if not any(item.get("path") == inputs.get("unit_path") for item in plan_body.get("mutations", [])):
        return None
    only = " --only service" if plan_body.get("scope") == "SERVICE" else ""
    ids = "".join(f" --confirm-id {shlex.quote(str(item))}" for item in plan_body.get("confirmations", []))
    commands = [inspect_command(env, inputs),
                f"forgecommand setup plan --inspection setup-inspection.json --mode {plan_body.get('mode')}{only} --json > setup-service-plan.json",
                "forgecommand setup apply --plan setup-service-plan.json --confirm PAYLOAD_SHA256" + ids,
                "systemctl --user daemon-reload",
                f"systemctl --user restart {ws.UNIT_NAME}"]
    return (f"The service unit this writes will not have the agent program's folder on its PATH, because {_why_missing(inputs)}. These commands write the unit "
            f"again with the folder. Put the full path of your agent program in place of {PROGRAM_PLACEHOLDER}, and the payload_sha256 value in "
            "setup-service-plan.json in place of PAYLOAD_SHA256:", commands)
