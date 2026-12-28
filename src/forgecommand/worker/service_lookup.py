"""Which systemd service runs the model server (FC-44h1, contract D5/S4): found from the address that answered setup's model check and the granted port, never from the port alone.

Everything read here (``ss`` output, ``/proc``) is evidence about this machine, not authority: the person still confirms the unit, and anything unclear is refused in plain words (qualification
reads restarts and memory kills from the service manager, so the server must be one systemd service this account can see).  Nothing here changes anything: ``ss`` and ``systemctl show`` only read.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .services import _UNIT, SCOPES, ServicesError, _systemctl, docker_output, environment_for

SS_DIRECTORIES = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")
FORWARDERS = frozenset({"socat", "haproxy", "nginx", "ssh", "sshd", "systemd-socket-proxyd"})
_PIDS = re.compile(r"pid=(\d+)")
_WILDCARDS = frozenset({"*", "0.0.0.0", "::"})
_EXE_DELETED = " (deleted)"
_CONTAINER_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}")
_RUN_VALUE_LONG = frozenset({"--publish", "--volume", "--env", "--name", "--network", "--net", "--restart", "--workdir", "--user", "--entrypoint", "--gpus", "--memory", "--cpus", "--env-file", "--label",
                             "--mount", "--device", "--add-host", "--hostname", "--shm-size", "--ulimit", "--cap-add", "--cap-drop", "--security-opt", "--runtime", "--ipc", "--pid", "--dns",
                             "--group-add", "--log-driver", "--log-opt", "--tmpfs", "--platform", "--pull", "--cidfile", "--expose", "--link", "--cpuset-cpus", "--stop-signal", "--stop-timeout"})
_RUN_VALUE_SHORT = frozenset("pvewumlhaN")   # short flags that take a value (a cluster ends where one starts)
_GLOBAL_VALUE = frozenset({"-H", "--host", "-c", "--context", "--config", "-l", "--log-level", "--tlscacert", "--tlscert", "--tlskey"})
SERVICE_COMMAND = "systemd-run --user --unit model-server -- <command>"     # USE-06: the one-line way to run a server as a user service (<command> is the line that starts it)
START_AS_SERVICE = (f"Stop the server and start it again as a systemd service, for example `{SERVICE_COMMAND}`, where <command> is the line you start it with "
                    "(or let `forgecommand setup` write a user service unit for it at the model server step).")


class LookupRefused(Exception):
    """The service could not be named safely; ``reason`` says why in plain words."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class ServiceFound:
    unit: str
    scope: str
    pid: int
    executable: str
    container: str | None = None   # the Docker container's name when the server runs in a container that a unit runs in the foreground


Runner = Callable[..., "subprocess.CompletedProcess[str]"]
Resolver = Callable[[str], "set[str]"]


def _normal(text: str) -> str:
    """An address in one spelling: no brackets, no interface suffix, IPv4-mapped IPv6 as IPv4, IPv6 compressed."""
    text = text.strip().strip("[]").split("%", 1)[0]
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        return text
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        return str(parsed.ipv4_mapped)
    return str(parsed)


def _resolve(host: str) -> set[str]:
    try:
        return {_normal(item[4][0]) for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
    except OSError:
        return set()


def _answered_addresses(address: str, resolve: Resolver) -> set[str]:
    literal = _normal(address)
    try:
        ipaddress.ip_address(literal)
        return {literal}
    except ValueError:
        pass
    found = resolve(address)
    if not found:
        raise LookupRefused(f"The name {address} does not resolve to an address on this machine, so the listener cannot be matched. Use the model server's IP address when setup asks for it.")
    return found


def _listeners(output: str) -> list[tuple[str, int, list[int], bool]]:
    """(local address, port, owning pids, has a users field) for each listening line ``ss -ltnpH`` printed; lines that do not fit are skipped."""
    rows = []
    for line in output.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5 or parts[0] != "LISTEN":
            continue
        host, _, port = parts[3].rpartition(":")
        if not port.isdigit() or not host:
            continue
        users = parts[5] if len(parts) > 5 else ""
        rows.append((_normal(host), int(port), sorted({int(pid) for pid in _PIDS.findall(users)}), "users:(" in users))
    return rows


def _family(address: str) -> int | None:
    try:
        return ipaddress.ip_address(address).version
    except ValueError:
        return None


def _matching(rows: list[tuple[str, int, list[int], bool]], addresses: set[str], port: int) -> list[tuple[str, int, list[int], bool]]:
    on_port = [row for row in rows if row[1] == port]
    exact = [row for row in on_port if row[0] in addresses]
    if exact:
        return exact
    families = {_family(item) for item in addresses}
    return [row for row in on_port if row[0] in _WILDCARDS and (row[0] == "*" or (row[0] == "0.0.0.0" and 4 in families) or (row[0] == "::" and 6 in families))]


def _find_ss(explicit: str | None) -> str:
    if explicit:
        return explicit
    for directory in SS_DIRECTORIES:
        candidate = Path(directory) / "ss"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    raise LookupRefused("The `ss` program is not installed on this machine, so setup cannot see which program listens on the model server's port. Name the service by hand (the line below).")


def _read(path: Path, what: str, pid: int) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, ValueError):
        raise LookupRefused(f"Setup could not read the {what} of process {pid} (it may have stopped, or belong to another account), so it cannot name the service.") from None


def _link(path: Path, what: str, pid: int) -> str:
    try:
        return os.readlink(path)
    except OSError:
        raise LookupRefused(f"Setup could not read the {what} of process {pid} (it may have stopped, or belong to another account), so it cannot name the service.") from None


def _cgroup_path(pid: int, proc_root: Path) -> str:
    lines = _read(proc_root / str(pid) / "cgroup", "control group", pid).splitlines()
    for line in lines:
        if line.startswith("0::"):
            return line[3:]
    for line in lines:
        fields = line.split(":", 2)
        if len(fields) == 3 and fields[1] == "name=systemd":
            return fields[2]
    raise LookupRefused(f"Process {pid} has no systemd control group, so it is not a systemd service and cannot be named. {START_AS_SERVICE}")


def _in_docker(path: str) -> bool:
    return any(item in ("docker", "containerd", "docker.service", "containerd.service") or (item.endswith(".scope") and item.startswith(("docker-", "containerd-"))) for item in path.split("/") if item)


def _unit_from_cgroup(path: str, pid: int, uid: int) -> tuple[str, str]:
    """(unit, scope) from the control group path, or a refusal."""
    parts = [item for item in path.split("/") if item]
    if _in_docker(path):
        raise LookupRefused(_DOCKER)
    scope = None
    rest: list[str] = []
    if parts[:1] == ["system.slice"]:
        scope, rest = "system", parts[1:]
    elif len(parts) >= 3 and parts[0] == "user.slice" and re.fullmatch(r"user-(\d+)\.slice", parts[1]) and re.fullmatch(r"user@(\d+)\.service", parts[2]):
        owner = parts[2][len("user@"):-len(".service")]
        if owner != parts[1][len("user-"):-len(".slice")] or owner != str(uid):
            raise LookupRefused(f"The model server runs in another account's user service manager (user {owner}), not the account running setup (user {uid}), so this worker could not restart it. "
                                "Run setup as the account that owns the model server's service, or name a system service by hand.")
        scope, rest = "user", parts[3:]
    if scope is None:
        raise LookupRefused(f"Process {pid} is not in a system service or in this account's user service manager (its control group is {path or '/'}), so setup cannot name a service for it. "
                            f"A server started in a terminal, over ssh or at a console is not a service. {START_AS_SERVICE}")
    if not rest or not rest[-1].endswith(".service") or any(item.endswith(".service") for item in rest[:-1]):
        raise LookupRefused(f"Process {pid} is not run as one systemd service (its control group is {path}; a scope, a service's sub-group or several services nest here), and a restart needs exactly one service. "
                            f"Qualification reads restarts and memory kills from the service manager, so the model server must run as a service. {START_AS_SERVICE} "
                            "An example unit is in the setup guide.")
    unit = rest[-1]
    if _UNIT.fullmatch(unit) is None:
        raise LookupRefused(f"The service name {unit!r} is not one this worker can use (letters, digits and : _ . @ - only), so setup did not offer it.")
    return unit, scope


_DOCKER = ("The process is part of Docker itself (a container's process or Docker's own service), not a service that runs the model server. Name the service that runs the container by hand (the line below). "
           "Running the container in the foreground under its own systemd service (`docker run --name NAME ...` without -d) lets setup find it.")
_BY_HAND = "Name the service by hand (the line below)."


class NoDockerAccess(LookupRefused):
    """Docker could not be asked."""


def _no_docker(why: str) -> LookupRefused:
    return NoDockerAccess(f"The listener is published by Docker, but setup cannot ask Docker about it ({why}), so it cannot name the container or its service. Run setup as an account that may use Docker, or name the service by hand (the line below).")


def _docker_json(docker: str | None, run: Runner, args: list[str]) -> str:
    try:
        return docker_output(docker, run, args)
    except ServicesError as exc:
        raise _no_docker(str(exc)) from None


def _published(addresses: set[str], port: int, run: Runner, docker: str | None) -> dict[str, Any] | None:
    """The one container that publishes ``port`` on the answering address (exact beats wildcard), ``None`` when none does, or a refusal when it is not exactly one."""
    ids = _docker_json(docker, run, ["ps", "-q", "--no-trunc"]).split()
    if not ids:
        return None
    try:
        items = json.loads(_docker_json(docker, run, ["inspect", *ids]))
    except ValueError:
        raise _no_docker("its answer could not be read") from None
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise _no_docker("its answer could not be read")
    rows: list[tuple[str, int, list[int], bool]] = []
    for index, item in enumerate(items):
        ports = ((item.get("NetworkSettings") or {}).get("Ports") or {}).get(f"{port}/tcp") or []
        for entry in ports if isinstance(ports, list) else []:
            if isinstance(entry, dict) and str(entry.get("HostPort")) == str(port):
                host = str(entry.get("HostIp") or "")
                rows.append((_normal(host) if host else "*", port, [index], True))
    chosen = sorted({row[2][0] for row in _matching(rows, addresses, port)})
    if len(chosen) > 1:
        raise LookupRefused(f"More than one Docker container publishes port {port} on that address, so setup cannot say which one is the model server. {_BY_HAND}")
    return items[chosen[0]] if chosen else None


def _cli_arguments(pid_folder: Path) -> list[str] | None:
    try:
        raw = (pid_folder / "cmdline").read_bytes()
    except OSError:
        return None
    argv = raw.decode("utf-8", "replace").split("\0")
    if argv and argv[-1] == "":
        argv.pop()
    if not argv or Path(argv[0]).name != "docker":
        return None
    rest, index = argv[1:], 0
    while index < len(rest) and rest[index].startswith("-"):   # global options before the subcommand
        index += 2 if rest[index] in _GLOBAL_VALUE else 1
    return rest[index:] if index < len(rest) else None


def _foreground_target(args: list[str], name: str, container_id: str) -> bool:
    """``docker run`` without -d that names the container ``name``, or ``docker start`` with -a that names it or its full id."""
    if args[0] == "run":
        given: str | None = None
        index = 1
        while index < len(args):
            item = args[index]
            if item.startswith("--"):
                flag, equals, value = item.partition("=")
                if flag == "--detach":
                    return False
                if flag == "--name":
                    given = value if equals else (args[index + 1] if index + 1 < len(args) else None)
                if flag in _RUN_VALUE_LONG and not equals:
                    index += 1
            elif item.startswith("-") and len(item) > 1:
                for position, char in enumerate(item[1:], 1):
                    if char == "d":
                        return False
                    if char in _RUN_VALUE_SHORT:
                        index += 1 if position == len(item) - 1 else 0
                        break
            else:
                break   # the image: what follows belongs to the container's command
            index += 1
        return given == name
    if args[0] == "start":
        attach, names = False, []
        for item in args[1:]:
            if item in ("-a", "--attach") or (item.startswith("-") and not item.startswith("--") and "a" in item[1:]):
                attach = True
            elif not item.startswith("-"):
                names.append(item)
        return attach and (name in names or container_id in names)
    return False


def _container_service(addresses: set[str], port: int, run: Runner, docker: str | None, proc_root: Path, uid: int, systemctl: str | None, executable: str, *, invisible: bool = False) -> ServiceFound | None:
    """The unit that runs the container publishing the port in the foreground.  ``None`` only when ``invisible`` and no container publishes it (the caller then says the listener is hidden)."""
    item = _published(addresses, port, run, docker)
    if item is None:
        if invisible:
            return None
        raise LookupRefused(f"The listener looks like Docker's, but Docker shows no running container publishing port {port} on that address, so setup cannot name a service. {_BY_HAND}")
    name = str(item.get("Name") or "").lstrip("/")
    container_id = str(item.get("Id") or "")
    if _CONTAINER_NAME.fullmatch(name) is None:
        raise LookupRefused(f"The container's name {name!r} is not one this worker can use (letters, digits and _ . - only). {_BY_HAND}")
    policy = str(((item.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name") or "")
    labels = (item.get("Config") or {}).get("Labels") or {}
    if policy not in ("", "no"):
        raise LookupRefused(f"The container {name} has a restart policy ({policy}), so Docker, not the service manager, would restart it, and a restart through a service would not be what qualification measures. "
                            f"Remove the restart policy and run it in the foreground under a systemd service. {_BY_HAND}")
    if isinstance(labels, dict) and any(str(key).startswith("com.docker.compose.") for key in labels):
        raise LookupRefused(f"The container {name} belongs to a Compose project, so Compose, not the service manager, starts and restarts it. Run it in the foreground under its own systemd service with `docker run --name {name}`. {_BY_HAND}")
    units: dict[tuple[str, str], int] = {}
    try:
        folders = sorted((entry for entry in proc_root.iterdir() if entry.name.isdigit()), key=lambda entry: int(entry.name))
    except OSError:
        raise LookupRefused(f"Setup could not look through the running processes to find what runs the container {name}. {_BY_HAND}") from None
    for folder in folders:
        args = _cli_arguments(folder)
        if args and _foreground_target(args, name, container_id):
            pid = int(folder.name)
            units.setdefault(_unit_from_cgroup(_cgroup_path(pid, proc_root), pid, uid), pid)
    if not units:
        raise LookupRefused(f"No systemd service runs the container {name} in the foreground that setup can see. Run it as one service with `docker run --name {name} ...` (without -d) or `docker start -a {name}`, so the service manager can restart it. {_BY_HAND}")
    if len(units) > 1:
        raise LookupRefused(f"More than one service ({', '.join(sorted(unit for unit, _ in units))}) runs the container {name}, so setup cannot say which one to restart. {_BY_HAND}")
    (unit, scope), pid = next(iter(units.items()))
    _check_socket_activation(unit, scope, run, systemctl)
    return ServiceFound(unit=unit, scope=scope, pid=pid, executable=executable, container=name)


def _check_socket_activation(unit: str, scope: str, run: Runner, systemctl: str | None) -> None:
    try:
        argv = [_systemctl(systemctl), *(["--user"] if scope == "user" else []), "--no-ask-password", "show", "-p", "TriggeredBy", "--value", "--", unit]
    except ServicesError as exc:
        raise LookupRefused(str(exc)) from None
    try:
        done = run(argv, capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL, env=environment_for(scope), check=False)
    except (OSError, subprocess.SubprocessError):
        raise LookupRefused(f"Setup could not ask the service manager about {unit}, so it cannot tell whether a socket unit starts it.") from None
    if done.returncode != 0:
        raise LookupRefused(f"The service manager did not answer about {unit} (it may not be running, or {scope} services may not be visible from here), so setup cannot tell whether a socket unit starts it.")
    if done.stdout.strip():
        raise LookupRefused(f"{unit} is started by a socket unit ({' '.join(done.stdout.split())[:100]}), so the listener may belong to the service manager rather than to the model server, and a restart would not do what "
                            "it should. Setup asks you to type the service's name instead, and checks it.")


def check_unit(unit: str, scope: str, *, run: Runner = subprocess.run, systemctl: str | None = None) -> str | None:
    """Check a service the person typed: ``None`` when the service manager shows it loaded, active and not started by a socket unit, else the plain reason it cannot be used.  Only reads."""
    if not _UNIT.fullmatch(unit) or scope not in SCOPES:
        return f"{unit!r} is not a service name setup can use (it must look like model-server.service, with scope system or user)."
    try:
        argv = [_systemctl(systemctl), *(["--user"] if scope == "user" else []), "--no-ask-password", "show", "-p", "LoadState", "-p", "ActiveState", "-p", "TriggeredBy", "--", unit]
    except ServicesError as exc:
        return str(exc)
    try:
        done = run(argv, capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL, env=environment_for(scope), check=False)
    except (OSError, subprocess.SubprocessError):
        return f"Setup could not ask the service manager about {unit}, so it cannot tell whether it runs."
    if done.returncode != 0:
        return f"The service manager did not answer about {unit} (it may not be running, or {scope} services may not be visible from here)."
    values = dict(line.split("=", 1) for line in done.stdout.splitlines() if "=" in line)
    if values.get("LoadState") != "loaded":
        return f"The {scope} service manager has no service named {unit} (it reports {values.get('LoadState') or 'nothing'}). Check the name and whether it is a system or a user service."
    if values.get("ActiveState") != "active":
        return f"{unit} is not running (it reports {values.get('ActiveState') or 'nothing'}). Start the model server's service first, then try again."
    if values.get("TriggeredBy", "").strip():
        return (f"{unit} is started by a socket unit ({' '.join(values['TriggeredBy'].split())[:100]}), so a restart would not do what it should. "
                "Name the service that runs the model server itself.")
    return None


def find_service(address: str, port: int, *, run: Runner = subprocess.run, proc_root: Path = Path("/proc"), uid: int | None = None, ss: str | None = None, systemctl: str | None = None,
                 resolve: Resolver = _resolve, docker: str | None = None) -> ServiceFound:
    """The one systemd service that owns the listener on ``address``:``port`` or a ``LookupRefused`` saying why not.  An exact local address beats a wildcard of its family."""
    uid = os.getuid() if uid is None else uid
    addresses = _answered_addresses(address, resolve)
    try:
        done = run([_find_ss(ss), "-ltnpH"], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}, check=False)
    except (OSError, subprocess.SubprocessError):
        raise LookupRefused("Setup could not run `ss` to see the listening sockets, so it cannot name the service.") from None
    if done.returncode != 0:
        raise LookupRefused("`ss` failed, so setup cannot see the listening sockets and cannot name the service.")
    rows = _matching(_listeners(done.stdout), addresses, port)
    if not rows:
        raise LookupRefused(f"Nothing is listening on {address}:{port} (or on that port's wildcard address) that setup can see, so it cannot name a service.")
    if any(not row[3] or not row[2] for row in rows):
        try:
            mapped = _container_service(addresses, port, run, docker, proc_root, uid, systemctl, "docker", invisible=True)
        except NoDockerAccess:
            mapped = None   # not necessarily Docker's listener: say it is hidden
        if mapped is not None:
            return mapped
        raise LookupRefused(f"Something listens on {address}:{port}, but setup cannot see which process (a process of another account is hidden unless root looks). Run setup as the account that runs the model server, "
                            "or have root look with `ss -ltnp`, then name the service by hand (the line below). Setup does not guess and does not use sudo.")
    pids = sorted({pid for row in rows for pid in row[2]})
    if len(pids) > 1:
        raise LookupRefused(f"More than one process ({', '.join(map(str, pids))}) listens on {address}:{port}, so setup cannot say which one is the model server. Name the service by hand (the line below).")
    pid = pids[0]
    if pid == 1:
        raise LookupRefused("The listener is held by the service manager itself (process 1), which is how socket activation looks, so setup cannot name the service behind it. Name it by hand (the line below).")
    mine = _link(proc_root / "self" / "ns" / "net", "network namespace", os.getpid())
    if _link(proc_root / str(pid) / "ns" / "net", "network namespace", pid) != mine:
        raise LookupRefused(f"Process {pid} listens in another network namespace (a container or a sandbox), so its address is not this machine's address. Name the service by hand (the line below).")
    executable = _link(proc_root / str(pid) / "exe", "program", pid).removesuffix(_EXE_DELETED)
    base = Path(executable).name
    if base == "docker-proxy" or base.startswith("containerd-shim"):
        return _container_service(addresses, port, run, docker, proc_root, uid, systemctl, executable)
    if base in FORWARDERS or base.rstrip("0123456789") in FORWARDERS:   # some systems install socat as socat1
        raise LookupRefused(f"The listener on {address}:{port} is {base}, which passes connections on to another program, so it is not the model server. Restarting its service would not restart the model. "
                            "Name the model server's own service by hand (the line below).")
    cgroup = _cgroup_path(pid, proc_root)
    if _in_docker(cgroup):
        return _container_service(addresses, port, run, docker, proc_root, uid, systemctl, executable)
    unit, scope = _unit_from_cgroup(cgroup, pid, uid)
    if scope not in SCOPES:
        raise LookupRefused("Setup found a service scope it does not know, so it did not offer it.")
    _check_socket_activation(unit, scope, run, systemctl)
    return ServiceFound(unit=unit, scope=scope, pid=pid, executable=executable)
