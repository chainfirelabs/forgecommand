"""The model services a person may ask to have restarted on this machine (Stage 18c, D-037, D-046): the worker's own allow-list and the one thing it does with it.

Restarting a model service is off by default.  It happens only when **all four** hold: the controller's switch is on (``remote.service_restarts``), an administrator declared the service for this
machine, this machine's own file lists it too, and a person asked for the restart.  This module is the third gate and the doing of it.

* **The file** ``/etc/forgecommand-worker/services.json`` belongs to root and nobody else can write it, *and neither can they write any folder above it* (a folder someone else can write
  would let them swap the file).  The worker refuses a file that fails either test, and says why.  It lists each service by name: ``{"name": "model-a", "unit": "model-a.service",
  "scope": "system", "endpoint": "local-model"}``, plus, when the unit runs a Docker container, ``"container": "NAME"``.  Nothing in it is a default of any machine; with no file there is nothing to restart.
* **The one action** is ``systemctl [--user] --no-ask-password restart -- UNIT``: no shell, a cleared environment, a 120 second limit, one restart at a time, at most one per service every ten
  minutes.  Never start, stop, enable, edit or reload; models are never installed or replaced.  (The unit's state is read with ``systemctl show``, which changes nothing.)
* **Authorization** for a system unit is a polkit rule for exactly those units and the worker's account, printed by ``forgecommand-worker service-rules --print``.  There is no sudo.
* After the restart the worker waits until the unit is active with a new main process and the model endpoint answers, and reports that; the controller then checks the endpoint's identity
  and runs a test job before it is given work again.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import stat
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from ..errors import ConductorError

LOG = logging.getLogger("forgecommand.worker")
SERVICES_PATH = "/etc/forgecommand-worker/services.json"
MACHINE_SERVICES_ROOT = "/etc/forgecommand-worker/machines"       # a machine of its own (for example a model host beside a system worker) keeps its list under here, never in SERVICES_PATH
MACHINE_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
RESTART_TIMEOUT_SECONDS = 120
SETTLE_SECONDS = 120.0
MIN_SECONDS_BETWEEN_RESTARTS = 600
SCOPES = ("system", "user")
MAX_SERVICES = 16
_NAME = re.compile(r"^[a-z][a-z0-9-]{0,47}$")
_UNIT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:_.@-]{0,126}\.service$")
_ENDPOINT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
_CONTAINER = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
DOCKER_PATHS = ("/usr/bin/docker", "/usr/local/bin/docker")
SYSTEMCTL_DIRECTORIES = ("/usr/bin", "/bin")
POLKIT_RULES_FILE = "/etc/polkit-1/rules.d/50-forgecommand-worker.rules"


class ServicesError(ConductorError):
    """The worker's services file cannot be used.  Nothing is restartable until it is put right."""


@dataclass(frozen=True)
class ServiceEntry:
    name: str
    unit: str
    scope: str
    endpoint: str
    container: str | None = None      # FC-44h2b: the Docker container this unit runs, when it runs one

    def public(self) -> dict[str, str]:
        out = {"name": self.name, "unit": self.unit, "scope": self.scope, "endpoint": self.endpoint}
        if self.container is not None:
            out["container"] = self.container
        return out


# ================================================================================================= the file
def file_problem(path: str | Path, *, owner_uid: int = 0, anchor: str | Path = "/") -> str | None:
    """Plain words for why the file may not be used, or ``None``.  The file and every folder from ``anchor`` down to it must be owned by ``owner_uid`` (root) and not writable by group or others
    (the sticky bit does not excuse a folder anyone can write to), and the file itself must be a regular file reached without a link."""
    target = Path(path)
    try:
        info = os.lstat(target)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"{target} cannot be examined ({type(exc).__name__})"
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return f"{target} is a link or not an ordinary file"
    if info.st_uid != owner_uid:
        return f"{target} is not owned by {'root' if owner_uid == 0 else 'the trusted account'}"
    if info.st_mode & 0o022:
        return f"{target} can be written by someone other than its owner"
    root = Path(os.path.realpath(anchor))
    folder = Path(os.path.realpath(target)).parent
    folders = [folder]
    while folder != root and folder.parent != folder:
        folder = folder.parent
        folders.append(folder)
    for folder in folders:
        try:
            folder_info = os.stat(folder)
        except OSError as exc:
            return f"the folder {folder} cannot be examined ({type(exc).__name__})"
        if folder_info.st_uid != owner_uid:
            return f"the folder {folder} above it is not owned by {'root' if owner_uid == 0 else 'the trusted account'}"
        if folder_info.st_mode & 0o022:
            return f"the folder {folder} above it can be written by someone other than its owner"
    return None


MAX_FILE_BYTES = 65536


def _read_checked(target: Path, owner_uid: int) -> str:
    """The file's text, read through one descriptor that was opened without following a link and judged again with ``fstat`` - what is read is what was checked, even if the name is swapped
    between the check by name and the open."""
    descriptor = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != owner_uid or info.st_mode & 0o022:
            raise ServicesError(f"{target} changed while it was being read (it is not an ordinary file owned by {'root' if owner_uid == 0 else 'the trusted account'} that only its owner can write), "
                                "so nothing from it was used.")
        data = handle.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ServicesError(f"{target} is larger than {MAX_FILE_BYTES} bytes, so nothing from it was used.")
    return data.decode("utf-8")


def load_services(path: str | Path = SERVICES_PATH, *, owner_uid: int = 0, anchor: str | Path = "/") -> tuple[ServiceEntry, ...]:
    """The services this machine allows to be restarted.  No file is none.  A file that is unsafe or malformed raises ``ServicesError`` in plain words (and nothing from it is used)."""
    target = Path(path)
    problem = file_problem(target, owner_uid=owner_uid, anchor=anchor)
    if problem is not None:
        raise ServicesError(f"This worker's list of restartable model services ({target}) was not used: {problem}. A list that someone else could change would let them restart things, so it must be "
                            f"owned by root and writable by root only, in folders only root can write to. Fix that (for example: sudo chown root:root {target} && sudo chmod 644 {target}), then run this again.")
    if not target.exists():
        return ()
    try:
        document = json.loads(_read_checked(target, owner_uid))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ServicesError(f"{target} cannot be read as JSON ({type(exc).__name__}), so nothing is restartable. Fix it, then run this again.") from None
    if not isinstance(document, dict) or document.get("schema_version") != "1.0" or set(document) - {"schema_version", "services"} or not isinstance(document.get("services"), list):
        raise ServicesError(f'{target} must be {{"schema_version": "1.0", "services": [ {{"name": ..., "unit": ..., "scope": ..., "endpoint": ...}} ]}}. Nothing is restartable until it is.')
    entries: list[ServiceEntry] = []
    for item in document["services"][: MAX_SERVICES + 1]:
        if not isinstance(item, dict) or set(item) not in ({"name", "unit", "scope", "endpoint"}, {"name", "unit", "scope", "endpoint", "container"}):
            raise ServicesError(f"Every service in {target} needs exactly a name, a unit, a scope and an endpoint (and may name the Docker container its unit runs). Nothing is restartable until that is so.")
        name, unit, scope, endpoint = item["name"], item["unit"], item["scope"], item["endpoint"]
        container = item.get("container")
        if not isinstance(name, str) or not _NAME.fullmatch(name) or not isinstance(unit, str) or not _UNIT.fullmatch(unit) or scope not in SCOPES \
                or not isinstance(endpoint, str) or not _ENDPOINT.fullmatch(endpoint) \
                or ("container" in item and (not isinstance(container, str) or not _CONTAINER.fullmatch(container))):
            raise ServicesError(f"A service in {target} is not allowed: its name is lower-case letters, digits and - (starting with a letter), its unit ends in .service, its scope is system or user, "
                                "its endpoint is the name of one of this worker's model endpoints, and its container (optional) is a Docker container name. Nothing is restartable until that is so.")
        entries.append(ServiceEntry(name, unit, scope, endpoint, container))
    if len(entries) > MAX_SERVICES or len({item.name for item in entries}) != len(entries) or len({item.unit for item in entries}) != len(entries):
        raise ServicesError(f"{target} lists too many services, or one twice. Nothing is restartable until that is put right.")
    return tuple(entries)


def machine_services_path(name: str) -> str:
    """The services list of the machine called ``name``: ``MACHINE_SERVICES_ROOT/<name>/services.json``.  A name that is not a plain machine name is refused."""
    if not isinstance(name, str) or MACHINE_ID_PATTERN.fullmatch(name) is None:
        raise ServicesError("A machine name for a services list is lower-case letters, digits and - (starting with a letter or digit, at most 63 characters).")
    return f"{MACHINE_SERVICES_ROOT}/{name}/services.json"


def validate_services_file_setting(value: Any) -> str:
    """The ``services_file`` setting of worker.json: exactly ``machine_services_path(<name>)`` and nothing else (absolute, normalised, no links to climb out by).  Anything else is refused."""
    expected = None
    if isinstance(value, str) and value.startswith(MACHINE_SERVICES_ROOT + "/") and value.endswith("/services.json"):
        name = value[len(MACHINE_SERVICES_ROOT) + 1: -len("/services.json")]
        if MACHINE_ID_PATTERN.fullmatch(name) is not None:
            expected = machine_services_path(name)
    if expected is None or value != expected:
        raise ServicesError(f"services_file in worker.json must be {MACHINE_SERVICES_ROOT}/<machine name>/services.json (an absolute path, written plainly, with a machine name of lower-case "
                            "letters, digits and -). Fix it, or remove the setting to use the default list, then run this again.")
    return value


# ================================================================================================= polkit
def polkit_rule(entries: tuple[ServiceEntry, ...], user: str) -> str:
    """The polkit rule that lets ``user`` restart exactly the system units listed (user units need none: they are the account's own).  Printed, never installed."""
    units = sorted({item.unit for item in entries if item.scope == "system"})
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user):
        raise ServicesError("The worker's account name is not a plain account name, so no rule was printed.")
    if not units:
        return ("// ForgeCommand worker: no system service is listed in this machine's services file, so no rule is needed.\n"
                "// (A service with scope user is the worker account's own and needs no rule.)\n")
    listed = ", ".join(json.dumps(unit) for unit in units)
    return (f"// ForgeCommand worker: lets the account {user} restart exactly these model services, and nothing else.\n"
            f"// Install it as {POLKIT_RULES_FILE} (root owns it), then `systemctl restart polkit` if your system needs that.\n"
            "polkit.addRule(function (action, subject) {\n"
            '    if (action.id == "org.freedesktop.systemd1.manage-units" &&\n'
            f'        subject.user == "{user}" &&\n'
            '        action.lookup("verb") == "restart" &&\n'
            f"        [{listed}].indexOf(action.lookup(\"unit\")) >= 0) {{\n"
            "        return polkit.Result.YES;\n"
            "    }\n"
            "});\n")


# ================================================================================================= unit state and the restart
def _systemctl(explicit: str | None) -> str:
    if explicit:
        return explicit
    for directory in SYSTEMCTL_DIRECTORIES:
        candidate = Path(directory) / "systemctl"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    raise ServicesError("systemctl is not installed on this machine, so no service can be restarted.")


def environment_for(scope: str) -> dict[str, str]:
    """A cleared environment: a search path, and for a user unit the folder of that user's own service manager."""
    environment = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}
    if scope == "user":
        environment["XDG_RUNTIME_DIR"] = f"/run/user/{os.getuid()}"
    return environment


def restart_argv(systemctl: str, entry: ServiceEntry) -> list[str]:
    """The only command that restarts anything."""
    return [systemctl, *(["--user"] if entry.scope == "user" else []), "--no-ask-password", "restart", "--", entry.unit]


class DockerError(ServicesError):
    """A ``docker`` call that failed.  ``kind`` is ``missing`` (no program), ``failed`` (could not run or time out), ``not_found`` (the engine said there is no such container or object) or
    ``refused`` (any other non-zero exit); it only picks the fixed problem code and never reaches the wire."""

    def __init__(self, message: str, kind: str) -> None:
        super().__init__(message)
        self.kind = kind


_NOT_FOUND_WORDS = ("no such container", "no such object", "no container with name or id")


def _find_docker(explicit: str | None) -> str | None:
    if explicit:
        return explicit
    for candidate in DOCKER_PATHS:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def _docker_env() -> dict[str, str]:
    env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}
    for key in ("HOME", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG"):   # the person's own Docker access, only if they set it
        if os.environ.get(key):
            env[key] = os.environ[key]
    return env


def docker_output(docker: str | None, run: Callable[..., Any], args: list[str]) -> str:
    """What ``docker ARGS`` printed.  Raises ``ServicesError`` when the program is missing, cannot be run or exits non-zero; the callers choose the words."""
    program = _find_docker(docker)
    if program is None:
        raise DockerError("the `docker` program was not found", "missing")
    try:
        done = run([program, *args], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL, env=_docker_env(), check=False)
    except (OSError, subprocess.SubprocessError):
        raise DockerError("running `docker` failed", "failed") from None
    if done.returncode != 0:
        said = done.stderr.lower() if isinstance(getattr(done, "stderr", None), str) else ""
        raise DockerError("Docker refused or did not answer; this account may not be allowed to use it", "not_found" if any(words in said for words in _NOT_FOUND_WORDS) else "refused")
    return done.stdout


def _container_state(name: str, docker: str | None, run: Callable[..., Any]) -> dict[str, Any]:
    """The container's restart count and OOM flag; a value that cannot be read is left out (never 0 or False)."""
    out: dict[str, Any] = {"name": name}
    try:
        items = json.loads(docker_output(docker, run, ["inspect", "--type", "container", "--", name]))
        state = items[0]["State"] if isinstance(items, list) and len(items) == 1 and isinstance(items[0], dict) else None
        count = items[0].get("RestartCount") if state is not None else None
        oom = state.get("OOMKilled") if isinstance(state, dict) else None
    except (ServicesError, ValueError, KeyError, TypeError):
        return out
    if isinstance(count, int) and not isinstance(count, bool) and 0 <= count <= 2**31 - 1:
        out["restart_count"] = count
    if isinstance(oom, bool):
        out["oom_killed"] = oom
    return out


CGROUP_ROOT = Path("/sys/fs/cgroup")
_MAX_CONTROL_GROUP = 512
_MAX_COUNTER = 2**63 - 1


def _counter(text: str) -> int | None:
    """A non-negative decimal integer within 0..2**63-1, else None (``max``, signs, blanks, other scripts' digits and overlong text are all None)."""
    text = text.strip()
    return int(text) if 0 < len(text) <= 19 and text.isascii() and text.isdigit() and int(text) <= _MAX_COUNTER else None


def _cgroup_folder(control_group: Any, root: str | Path) -> tuple[Path, Path] | None:
    """The resolved ``(root, folder)`` of a systemd ``ControlGroup`` value, or None when the value is unsafe (not an absolute path of plain parts, overlong, a NUL), the folder is missing, or it
    resolves (through a symbolic link, say) to the root itself or to anywhere outside it."""
    if (not isinstance(control_group, str) or not control_group.startswith("/") or len(control_group) > _MAX_CONTROL_GROUP or "\x00" in control_group
            or any(part in ("", ".", "..") for part in control_group[1:].split("/"))):
        return None
    try:
        base = Path(root).resolve(strict=True)
        folder = (base / control_group[1:]).resolve(strict=True)
        if folder == base or not folder.is_relative_to(base):
            return None
    except (OSError, RuntimeError, ValueError):
        return None
    return base, folder


def _cgroup_file(folder: Path, name: str) -> str | None:
    """Up to 4096 bytes of one file in a cgroup folder (never through a symbolic link at the file), or None when it cannot be read as ASCII."""
    try:
        descriptor = os.open(folder / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(descriptor, "rb") as handle:
            return handle.read(4096).decode("ascii")
    except (OSError, UnicodeDecodeError):
        return None


def _single_counter(text: str | None) -> int | None:
    """The one number in a single-value cgroup file, else None."""
    if text is None or "\n" in text.strip():
        return None
    return _counter(text)


def _line_counter(text: str, key: str) -> tuple[int, int | None]:
    """How many lines of a ``key N`` listing start with ``key``, and the number when there is exactly one well-formed such line (``key`` and one bounded counter), else None."""
    rows = [line.split() for line in text.splitlines() if line.split()[:1] == [key]]
    number = _counter(rows[0][1]) if len(rows) == 1 and len(rows[0]) == 2 else None
    return len(rows), number


def read_unit_cgroup(control_group: Any, root: str | Path = CGROUP_ROOT) -> dict[str, int]:
    """FC-47d (kept for the controller's local path): the unit's ``unit_swap_bytes`` (``memory.swap.current``, a gauge) and ``unit_oom_kills`` (the ``oom_kill`` line of ``memory.events``).

    A number that cannot be read (an unsafe path, cgroup v1, a missing or unreadable file, junk) is left out, never 0.  The verdict on swap no longer rests on the gauge: use :func:`read_cgroup_memory`."""
    located = _cgroup_folder(control_group, root)
    if located is None:
        return {}
    folder = located[1]
    found: dict[str, int] = {}
    if (number := _single_counter(_cgroup_file(folder, "memory.swap.current"))) is not None:
        found["unit_swap_bytes"] = number
    events = _cgroup_file(folder, "memory.events")
    if events is not None and (number := _line_counter(events, "oom_kill")[1]) is not None:
        found["unit_oom_kills"] = number
    return found


def _page_size(page_size: int | None) -> int | None:
    try:
        size = os.sysconf("SC_PAGE_SIZE") if page_size is None else page_size
    except (OSError, ValueError):
        return None
    return size if isinstance(size, int) and not isinstance(size, bool) and 0 < size <= 2**30 else None


def read_cgroup_memory(control_group: Any, root: str | Path = CGROUP_ROOT, *, page_size: int | None = None) -> dict[str, Any]:
    """FC-49r4c R1: one cgroup's own memory numbers (cgroup v2), read and never changed.

    Returns either the numbers or exactly ``{"memory_problem": code}`` with no number at all (a half-read cgroup is never offered as evidence; unknown is absent, never 0):

    * ``unit_swap_out_bytes``: the ``pswpout`` line of ``memory.stat`` (pages swapped out since the cgroup began, a cumulative counter) times the page size; exactly one well-formed line;
    * ``unit_oom_kills``: the ``oom_kill`` line of ``memory.events``; exactly one well-formed line;
    * context only: ``memory_full_stall_us`` (the ``full`` ``total=`` of ``memory.pressure``) and ``unit_swap_bytes`` (``memory.swap.current``, a gauge that swap-in lowers again), each left out when unreadable.

    Problem codes (a fixed set, never free text, paths or ids): ``cgroup_unreadable`` (an unsafe path, a missing folder or file, junk, a repeated or malformed counter line, an unknown page size),
    ``cgroup_v1`` (the machine's cgroup root has no ``cgroup.controllers``: the unified v2 hierarchy is not mounted there), ``no_swap_counter`` (``memory.stat`` reads but has no ``pswpout`` line).
    """
    located = _cgroup_folder(control_group, root)
    if located is None:
        return {"memory_problem": "cgroup_unreadable"}
    base, folder = located
    if not (base / "cgroup.controllers").is_file():
        return {"memory_problem": "cgroup_v1"}
    stat_text, events = _cgroup_file(folder, "memory.stat"), _cgroup_file(folder, "memory.events")
    size = _page_size(page_size)
    if stat_text is None or events is None or size is None:
        return {"memory_problem": "cgroup_unreadable"}
    swapped, pages = _line_counter(stat_text, "pswpout")
    if swapped == 0:
        return {"memory_problem": "no_swap_counter"}
    kills = _line_counter(events, "oom_kill")[1]
    if pages is None or kills is None or pages * size > _MAX_COUNTER:
        return {"memory_problem": "cgroup_unreadable"}
    found: dict[str, Any] = {"unit_swap_out_bytes": pages * size, "unit_oom_kills": kills}
    pressure = _cgroup_file(folder, "memory.pressure")
    if pressure is not None:
        rows = [line.split() for line in pressure.splitlines() if line.split()[:1] == ["full"]]
        totals = [field[len("total="):] for field in rows[0][1:] if field.startswith("total=")] if len(rows) == 1 else []
        if len(totals) == 1 and (number := _counter(totals[0])) is not None:
            found["memory_full_stall_us"] = number
    if (number := _single_counter(_cgroup_file(folder, "memory.swap.current"))) is not None:
        found["unit_swap_bytes"] = number
    return found


def read_machine_swap_out(vmstat_path: str | Path = "/proc/vmstat", *, page_size: int | None = None) -> int | None:
    """FC-49r4c: the whole machine's swapped-out bytes (``pswpout`` of ``/proc/vmstat`` times the page size, as the worker's self-test reports it), or None when it cannot be read.  Context only."""
    size = _page_size(page_size)
    try:
        text = Path(vmstat_path).read_text(encoding="ascii")
    except (OSError, UnicodeError):
        return None
    count, pages = _line_counter(text, "pswpout")
    if size is None or count != 1 or pages is None or pages * size > _MAX_COUNTER:
        return None
    return pages * size


def unit_memory_generation(control_group: Any, main_pid: int | None) -> str | None:
    """FC-49r4c R2: 16 hex characters that change when the unit's process or cgroup is replaced (sha256 of ``unit:<ControlGroup>:<MainPID>``); never the path itself.  None when either part is unknown."""
    if not isinstance(control_group, str) or not control_group or not isinstance(main_pid, int) or isinstance(main_pid, bool) or main_pid <= 0:
        return None
    return hashlib.sha256(f"unit:{control_group}:{main_pid}".encode("utf-8", "surrogatepass")).hexdigest()[:16]


# ---------------------------------------------------------------------------------------------- FC-49r4c r4c1b: a named container's own cgroup
PROC_ROOT = Path("/proc")
_CONTAINER_ID = re.compile(r"[0-9a-f]{64}")
_MAX_PID = 2**22                    # the largest value of the kernel's pid_max
_MAX_PROC_CGROUP = 4096
_V1_LINE = re.compile(r"[0-9]+:[^:\n]*:")
_LOCAL_ENGINE = "unix://"


def _unix_endpoint(value: Any) -> bool:
    return isinstance(value, str) and value.startswith(_LOCAL_ENGINE) and len(value) > len(_LOCAL_ENGINE) and value.isprintable()


def _engine_problem(environ: Mapping[str, str], docker: str | None, run: Callable[..., Any]) -> str | None:
    """R5: ``engine_not_local`` unless ``DOCKER_HOST`` is unset or ``unix://...`` *and* ``DOCKER_CONTEXT`` is unset or its endpoint (``docker context inspect``) is ``unix://...``.  An endpoint that cannot be
    read is never assumed local.  A remote engine's processes are not this machine's, so nothing here asks that engine anything."""
    host = environ.get("DOCKER_HOST") or ""
    if host and not _unix_endpoint(host):
        return "engine_not_local"
    context = environ.get("DOCKER_CONTEXT") or ""
    if not context:
        return None
    try:
        items = json.loads(docker_output(docker, run, ["context", "inspect", "--", context]))
    except DockerError as error:
        return "docker_missing" if error.kind == "missing" else "docker_refused"
    except (ServicesError, ValueError):
        return "engine_not_local"
    endpoint = None
    if isinstance(items, list) and len(items) == 1 and isinstance(items[0], dict) and isinstance(items[0].get("Endpoints"), dict) and isinstance(items[0]["Endpoints"].get("docker"), dict):
        endpoint = items[0]["Endpoints"]["docker"].get("Host")
    return None if _unix_endpoint(endpoint) else "engine_not_local"


def _inspect_identity(name: str, docker: str | None, run: Callable[..., Any]) -> tuple[tuple[str, int] | None, str | None]:
    """D2: ``(Id, Pid)`` from one ``docker inspect --type container -- NAME``, or ``(None, problem)``.  The Id is 64 lowercase hex characters, the Pid a positive integer, and the container is running."""
    try:
        items = json.loads(docker_output(docker, run, ["inspect", "--type", "container", "--", name]))
    except DockerError as error:
        return None, {"missing": "docker_missing", "not_found": "container_not_found"}.get(error.kind, "docker_refused")
    except (ServicesError, ValueError, RecursionError):
        return None, "docker_refused"
    if not isinstance(items, list):
        return None, "docker_refused"
    if not items:
        return None, "container_not_found"
    if len(items) != 1 or not isinstance(items[0], dict) or not isinstance(items[0].get("State"), dict):
        return None, "docker_refused"
    state = items[0]["State"]
    if state.get("Running") is not True:
        return None, "container_not_running"
    identity, pid = items[0].get("Id"), state.get("Pid")
    if not isinstance(identity, str) or _CONTAINER_ID.fullmatch(identity) is None or not isinstance(pid, int) or isinstance(pid, bool) or not 0 < pid <= _MAX_PID:
        return None, "cgroup_not_bound"
    return (identity, pid), None


def _process_cgroup(pid: int, proc_root: str | Path) -> tuple[str | None, str | None]:
    """The cgroup path from ``<proc_root>/<pid>/cgroup``, which must be exactly one cgroup v2 line ``0::/PATH``: ``(path, None)`` or ``(None, problem)``."""
    try:
        descriptor = os.open(Path(proc_root) / str(pid) / "cgroup", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(descriptor, "rb") as handle:
            raw = handle.read(_MAX_PROC_CGROUP + 1)
        text = raw.decode("ascii")
    except (OSError, UnicodeDecodeError, ValueError):
        return None, "cgroup_unreadable"
    if len(raw) > _MAX_PROC_CGROUP:
        return None, "cgroup_unreadable"
    lines = (text[:-1] if text.endswith("\n") else text).split("\n")
    if any(_V1_LINE.match(line) and not line.startswith("0::") for line in lines):
        return None, "cgroup_v1"
    if len(lines) != 1:
        return None, "cgroup_not_bound"
    if not lines[0].startswith("0::"):
        return None, "cgroup_unreadable"
    path = lines[0][3:]
    return (path, None) if path.startswith("/") else (None, "cgroup_not_bound")


def _bound_to(path: str, identity: str) -> bool:
    """R6: the last component of the path is exactly ``docker-<Id>.scope`` or ``libpod-<Id>.scope`` (systemd), or the path ends ``/docker/<Id>`` or ``/libpod-<Id>`` (cgroupfs).  Containing or extending the Id is not enough."""
    parts = path.split("/")
    last = parts[-1]
    if last in (f"docker-{identity}.scope", f"libpod-{identity}.scope", f"libpod-{identity}"):
        return True
    return last == identity and len(parts) >= 3 and parts[-2] == "docker"


def container_memory_generation(identity: str) -> str:
    """FC-49r4c R2: 16 hex characters of sha256 of ``container:<Id>``; the Id itself is never sent."""
    return hashlib.sha256(f"container:{identity}".encode("ascii")).hexdigest()[:16]


def read_container_memory(name: str, docker: str | None = None, run: Callable[..., Any] = subprocess.run, *, cgroup_root: str | Path = CGROUP_ROOT, proc_root: str | Path = PROC_ROOT,
                          environ: Mapping[str, str] | None = None, page_size: int | None = None) -> dict[str, Any]:
    """FC-49r4c D2, R2, R5, R6: the memory numbers of the container's own cgroup (via :func:`read_cgroup_memory`), or exactly one ``memory_problem`` and no number at all.  Read only.

    The steps, each with its own problem code: a local engine (``engine_not_local``); one inspect for Id, Pid and running (``docker_missing``, ``docker_refused``, ``container_not_found``, ``container_not_running``,
    ``cgroup_not_bound`` for an unusable Id or Pid); the Pid's ``/proc`` cgroup line (``cgroup_unreadable``, ``cgroup_v1``); the path bound to the Id (``cgroup_not_bound``); the counters; and a second inspect that must
    give the same Id and Pid, still running (``container_changed``).  ``memory_generation`` is present once the Id is known, and is never the Id."""
    environ = os.environ if environ is None else environ
    if (problem := _engine_problem(environ, docker, run)) is not None:
        return {"memory_problem": problem}
    found, problem = _inspect_identity(name, docker, run)
    if found is None:
        return {"memory_problem": problem or "docker_refused"}
    identity, pid = found
    generation = container_memory_generation(identity)

    def failed(code: str) -> dict[str, Any]:
        return {"memory_generation": generation, "memory_problem": code}
    path, problem = _process_cgroup(pid, proc_root)
    if path is None:
        return failed(problem or "cgroup_unreadable")
    if not _bound_to(path, identity):
        return failed("cgroup_not_bound")
    memory = read_cgroup_memory(path, cgroup_root, page_size=page_size)
    if "memory_problem" in memory:
        return failed(str(memory["memory_problem"]))
    again, problem = _inspect_identity(name, docker, run)
    if again is None:
        return failed("container_changed" if problem in ("container_not_found", "container_not_running", "cgroup_not_bound") else problem or "docker_refused")
    if again != found:
        return failed("container_changed")
    return {"memory_generation": generation, **memory}


def read_unit_state(entry: ServiceEntry, *, systemctl: str | None = None, run: Callable[..., Any] = subprocess.run, docker: str | None = None, cgroup_root: str | Path = CGROUP_ROOT,
                    proc_root: str | Path = PROC_ROOT, environ: Mapping[str, str] | None = None, page_size: int | None = None) -> dict[str, Any]:
    """The unit's state, read (never changed): active state, main process and when it became active.  An unreadable unit is ``unknown``."""
    command = [_systemctl(systemctl), *(["--user"] if entry.scope == "user" else []), "show", "-p", "ActiveState", "-p", "MainPID", "-p", "ActiveEnterTimestamp", "-p", "NRestarts", "-p", "ControlGroup", "--", entry.unit]
    try:
        done = run(command, capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL, env=environment_for(entry.scope), check=False)
        values = dict(line.split("=", 1) for line in done.stdout.splitlines() if "=" in line)
    except (OSError, subprocess.SubprocessError, ServicesError):
        values = {}
    state = values.get("ActiveState", "unknown")
    try:
        pid: int | None = int(values.get("MainPID", ""))
    except ValueError:
        pid = None
    since = values.get("ActiveEnterTimestamp") or None
    result: dict[str, Any] = {"active": state if state in ("active", "inactive", "activating", "deactivating", "failed", "reloading") else "unknown", "main_pid": pid, "since": (since or "")[:64] or None}
    restarts = values.get("NRestarts", "")
    if restarts.isascii() and restarts.isdigit() and int(restarts) <= 2**31 - 1:      # FC-46a: how often systemd restarted the unit by itself; a value that is missing or not a number is left out, never 0
        result["restarts"] = int(restarts)
    if entry.container is None:     # a container's processes live in the container runtime's cgroup, not the unit's, so a container entry is read from the container's own cgroup below (FC-49r4c r4c1b)
        group = values.get("ControlGroup")
        result["memory_source"] = "unit"
        if (generation := unit_memory_generation(group, pid)) is not None:      # FC-49r4c R2: a different generation before and after means the unit's process was replaced during the window
            result["memory_generation"] = generation
            result.update(read_cgroup_memory(group, cgroup_root))
        else:
            result["memory_problem"] = "cgroup_unreadable"
    if entry.container is not None:             # FC-44h2b: the container's own restart evidence
        result["container"] = _container_state(entry.container, docker, run)
        result["memory_source"] = "container"
        result.update(read_container_memory(entry.container, docker, run, cgroup_root=cgroup_root, proc_root=proc_root, environ=environ, page_size=page_size))
    return result


class ServiceRunner:
    """The services of one worker: what it reports about them, and the restart of one."""

    def __init__(self, entries: tuple[ServiceEntry, ...], state_path: str | Path, *, systemctl: str | None = None, reader: Callable[[ServiceEntry], dict[str, Any]] | None = None,
                 probe: Callable[[str], bool] | None = None, run: Callable[..., Any] = subprocess.run, clock: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep,
                 settle_seconds: float = SETTLE_SECONDS, loader: Callable[[], tuple[ServiceEntry, ...]] | None = None) -> None:
        self.entries = {item.name: item for item in entries}
        self._loader = loader           # reads the machine's own file again, with every safety check (None: the entries given are fixed)
        self.state_path = Path(state_path)
        self._systemctl, self._run, self._clock, self._sleep, self.settle_seconds = systemctl, run, clock, sleep, settle_seconds
        self._reader = reader or (lambda entry: read_unit_state(entry, systemctl=systemctl, run=run))
        self._probe = probe or (lambda endpoint: True)
        self._lock = threading.Lock()

    def reload(self) -> bool:
        """Read the machine's own file again.  A file that is gone, unsafe or malformed leaves nothing restartable (and says so in the log); returns whether the file was usable."""
        if self._loader is None:
            return True
        try:
            entries = self._loader()
        except ConductorError as exc:
            LOG.error("%s", exc)
            self.entries = {}
            return False
        self.entries = {item.name: item for item in entries}
        return True

    # ---- what is reported
    def states(self) -> list[dict[str, Any]]:
        self.reload()
        out = []
        for entry in self.entries.values():
            try:
                state = self._reader(entry)
            except Exception:  # noqa: BLE001 - a unit that cannot be read is reported as unknown
                state = {"active": "unknown", "main_pid": None, "since": None}
                if entry.container is not None:     # FC-44h2b: the report's container is always an object (the entry's string would fail the schema)
                    state["container"] = {"name": entry.container}
            out.append({**entry.public(), **state})
        return out

    # ---- the rate limit (kept on disk, so a restarted worker still knows) and which command each restart was
    def _records(self) -> dict[str, dict[str, Any]]:
        try:
            value = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        out: dict[str, dict[str, Any]] = {}
        for key, item in (value.items() if isinstance(value, dict) else ()):
            if isinstance(item, dict) and isinstance(item.get("at"), (int, float)):
                out[str(key)] = {"at": float(item["at"]), "command_id": item.get("command_id") if isinstance(item.get("command_id"), int) else None}
            elif isinstance(item, (int, float)) and not isinstance(item, bool):
                out[str(key)] = {"at": float(item), "command_id": None}
        return out

    def _last_restarts(self) -> dict[str, float]:
        return {name: record["at"] for name, record in self._records().items()}

    def _remember(self, name: str, command_id: int) -> None:
        state = self._records()
        state[name] = {"at": self._clock(), "command_id": command_id}
        temporary = self.state_path.with_name(self.state_path.name + ".tmp")
        temporary.write_text(json.dumps(state, sort_keys=True), encoding="utf-8")
        os.chmod(temporary, 0o600)
        os.replace(temporary, self.state_path)

    # ---- the restart
    def restart(self, command: Mapping[str, Any], *, busy_endpoints: set[str]) -> dict[str, Any]:
        """Do one restart command.  Returns the result the controller is told: ``refused`` (nothing was run), ``failed`` (it was run and did not work) or ``restarted``."""
        command_id = int(command["command_id"])

        def result(outcome: str, detail: str, entry: ServiceEntry | None = None) -> dict[str, Any]:
            out: dict[str, Any] = {"command_id": command_id, "outcome": outcome, "detail": " ".join(detail.split())[:190]}
            if entry is not None:
                try:
                    out["unit_state"] = {**entry.public(), **self._reader(entry)}
                except Exception:  # noqa: BLE001
                    pass
            return out

        if command.get("command") != "restart-service":
            return result("refused", "this worker only restarts model services")
        known = self.entries.get(str(command.get("service") or ""))          # (what the controller was last told about it)
        self.reload()                                                         # the file is read again, with every safety check, right before anything is run
        entry = self.entries.get(str(command.get("service") or ""))
        if entry is None:
            return result("refused", "this machine's own list does not name that service (any more), so nothing was run")
        if known is not None and (known.unit != entry.unit or known.scope != entry.scope):
            return result("refused", "this machine's own list changed the unit of that service since the controller was told, so nothing was run; the next report tells the controller")
        if not command.get("force_now") and entry.endpoint in busy_endpoints:
            return result("refused", "a step is still using that model service, so nothing was run", entry)
        if not self._lock.acquire(blocking=False):
            return result("refused", "another restart is in progress on this machine", entry)
        try:
            record = self._records().get(entry.name)
            if record is not None and record["command_id"] == command_id:
                # This very command was started before - by an earlier process of this worker, whose result was lost with it.  It may have restarted the service or not: the controller is told
                # it is unknown (never that nothing ran), so the endpoint stays held.
                return result("failed", "this restart was started by an earlier worker process on this machine and its outcome is unknown; the endpoint stays held. Check the service, then ask for a restart again", entry)
            last = None if record is None else record["at"]
            if last is not None and self._clock() - last < MIN_SECONDS_BETWEEN_RESTARTS:
                wait = int(MIN_SECONDS_BETWEEN_RESTARTS - (self._clock() - last))
                return result("failed", f"that service was restarted {int(self._clock() - last)} seconds ago and it is restarted at most once every ten minutes, so this one was not run (try again in {wait} seconds)", entry)
            try:
                argv = restart_argv(_systemctl(self._systemctl), entry)
            except ServicesError as exc:
                return result("failed", str(exc), entry)
            before = None
            try:
                before = self._reader(entry)
            except Exception:  # noqa: BLE001
                before = None
            self._remember(entry.name, command_id)
            try:
                done = self._run(argv, capture_output=True, text=True, timeout=RESTART_TIMEOUT_SECONDS, stdin=subprocess.DEVNULL, env=environment_for(entry.scope), check=False)
            except subprocess.TimeoutExpired:
                return result("failed", f"systemctl did not finish within {RESTART_TIMEOUT_SECONDS} seconds", entry)
            except (OSError, subprocess.SubprocessError) as exc:
                return result("failed", f"systemctl could not be run ({type(exc).__name__})", entry)
            if done.returncode != 0:
                return result("failed", f"systemctl said no ({(done.stderr or done.stdout or '').strip()[:140] or 'exit ' + str(done.returncode)}). Is the polkit rule installed for this unit?", entry)
            deadline = self._clock() + self.settle_seconds
            while True:
                try:
                    state = self._reader(entry)
                except Exception:  # noqa: BLE001
                    state = {"active": "unknown", "main_pid": None, "since": None}
                new_process = state.get("main_pid") not in (None, 0) and (before is None or state.get("main_pid") != before.get("main_pid") or state.get("since") != before.get("since"))
                if state.get("active") == "active" and new_process and self._probe(entry.endpoint):
                    return result("restarted", "the unit is active with a new main process and its model endpoint answers", entry)
                if self._clock() >= deadline:
                    return result("failed", f"the unit is {state.get('active')} and its model endpoint did not answer in {int(self.settle_seconds)} seconds", entry)
                self._sleep(1.0)
        finally:
            self._lock.release()
