"""Entry point inside a check Job pod (Stage 15b part S2): verify the staged input, run the check, report one record.

Run as ``python -I -m forgecommand.check_job_runner``.  The controller does not trust this process for the verdict:
the pass/fail is the exit status Kubernetes records for the container, and every field below is cross-checked
against what the controller sent.  The check's own output goes to a pipe, never straight to the container log, so
the only line that carries the result marker is the one printed here.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import resource
import shlex
import signal
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from collections import deque
from pathlib import Path

from . import check_program_rules
from .check_jobs import (
    CheckJobError, DIGEST_ENV, KIND_ENV, OUTPUT_LIMIT, PROBE_ENV, PROGRAM_ENV, RESULT_MARKER, RESULT_SCHEMA, SOURCE_ENV, TIMEOUT_ENV, WORKSPACE, tree_digest,
)

# Same ceilings as the in-process sandbox (verification.CHECK_RESOURCE_LIMITS): heap, file size, core dumps, descriptors.
_LIMITS = ((resource.RLIMIT_DATA, 8 * 1024 ** 3), (resource.RLIMIT_FSIZE, 1024 ** 3), (resource.RLIMIT_CORE, 0), (resource.RLIMIT_NOFILE, 4096))
_ENVIRONMENT = {
    "HOME": "/tmp", "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PYTHONPYCACHEPREFIX": "/tmp/pycache",
    "GIT_OPTIONAL_LOCKS": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0", "GIT_NO_LAZY_FETCH": "1",
}


def _limit_resources() -> None:
    for kind, value in _LIMITS:
        try:
            resource.setrlimit(kind, (value, value))
        except (ValueError, OSError):
            pass  # a container may already hold a lower hard limit; never raise one


def _drain(descriptor: int, chunks: "deque[bytes]") -> None:
    """Keep roughly the last 80 KB of the check's output (enough for the last OUTPUT_LIMIT characters)."""
    kept = 0
    while True:
        try:
            data = os.read(descriptor, 65536)
        except OSError:
            return
        if not data:
            return
        chunks.append(data)
        kept += len(data)
        while kept - len(chunks[0]) >= OUTPUT_LIMIT * 4 and len(chunks) > 1:
            kept -= len(chunks.popleft())


def _tail(text: str) -> str:
    return text[-OUTPUT_LIMIT:]


def _emit(record: dict) -> None:
    sys.stdout.write(RESULT_MARKER + json.dumps(record, ensure_ascii=False) + "\n")
    sys.stdout.flush()


ISOLATION_WAIT_SECONDS = 30.0


#: The errors that mean "the pod could not get there": the connection was refused, the route is missing or blocked, the policy denied it.  Anything else (too many open files, no buffer
#: space, no memory, no free local port, ...) says nothing about the network, and is NOT taken as "cut off": under pressure a tripwire that counted every error as unreachable would pass on a
#: cluster whose network plugin ignores the policy.
NOT_REACHED_ERRNOS = frozenset({errno.ECONNREFUSED, errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EACCES, errno.EPERM, errno.ENETDOWN, errno.EHOSTDOWN})


def _reachable(host: str, port: int, timeout: float) -> "bool | None":
    """True when a connection opened, False when the pod could not get there, ``None`` when the attempt failed for a reason that says nothing about the network (unknown)."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (socket.timeout, TimeoutError):
        return False  # dropped: nothing answered
    except OSError as exc:
        return False if exc.errno in NOT_REACHED_ERRNOS else None


def _probe_targets() -> "list[tuple[str, int]]":
    """Addresses a pod with no network access must not reach: what the controller sent, and the cluster DNS servers."""
    targets: list[tuple[str, int]] = []
    try:
        sent = json.loads(os.environ.get(PROBE_ENV, "[]"))
        targets += [(str(host), int(port)) for host, port in sent]
    except (ValueError, TypeError):
        pass
    try:
        for line in Path("/etc/resolv.conf").read_text().splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[0] == "nameserver" and (fields[1], 53) not in targets:
                targets.append((fields[1], 53))
    except OSError:
        pass
    return targets[:6]


def network_isolation(targets: "list[tuple[str, int]] | None" = None, *, reachable=_reachable, wait: float = ISOLATION_WAIT_SECONDS) -> "tuple[bool, str]":
    """Confirm the pod cannot reach the network before any candidate code runs.

    NetworkPolicy is programmed shortly after a pod starts, and a cluster whose network plugin does not enforce it never programs
    it.  So the runner tries addresses that are reachable by default and runs the check only once every one of them is cut off.
    This is a tripwire for a missing or late policy, not a proof of isolation.
    """
    probes = _probe_targets() if targets is None else targets
    if not probes:
        return False, "no address is known to test the pod's isolation against, so isolation cannot be confirmed"
    deadline = time.monotonic() + wait
    while True:
        with ThreadPoolExecutor(max_workers=len(probes)) as pool:
            answers = list(pool.map(lambda target: reachable(target[0], target[1], 1.5), probes))
        open_targets = [f"{host}:{port}" for (host, port), answer in zip(probes, answers) if answer is True or (answer is not False and answer is not None and bool(answer))]
        unknown = [f"{host}:{port}" for (host, port), answer in zip(probes, answers) if answer is None]
        if not open_targets and not unknown:
            return True, ""
        if time.monotonic() >= deadline:
            if open_targets:
                return False, "the pod can still reach " + ", ".join(open_targets)
            return False, "the pod could not tell whether it can reach " + ", ".join(unknown) + " (the attempt failed for a reason that says nothing about the network), so it is not taken as cut off"
        time.sleep(1)


def _record(command: str, expected: str, observed: str, exit_code: int, timed_out: bool, output: str, isolated: bool = False, program: "dict | None" = None) -> dict:
    output = _tail(output)
    return {
        "schema": RESULT_SCHEMA, "input_digest": expected, "observed_digest": observed,
        "command_sha256": hashlib.sha256(command.encode("utf-8")).hexdigest(), "exit_code": exit_code, "timed_out": timed_out,
        "output": output, "output_sha256": hashlib.sha256(output.encode("utf-8")).hexdigest(), "network_isolated": isolated,
        "program": program,
    }


def _refused_program(path: str) -> dict:
    return {"path": path, "real": None, "interpreter": None, "inspection": "refused"}


def _plan_spawn(command: str, program: "str | None", fs=None, kind: "str | None" = None) -> "tuple[dict | None, tuple[str, list[str]] | None, str]":
    """Decide what to spawn.  Returns ``(program record, (executable, argument list) or None for ``bash -c``, refusal words)``; a non-empty refusal means nothing runs.

    A catalog check arrives as a JSON argv in ``FORGECOMMAND_CHECK_PROGRAM``: it must be a list of non-empty strings whose ``shlex.join`` is the command the controller
    compared; argv[0] is then inspected here, in the pod, on the real filesystem, and the resolved paths are executed directly (no shell, no ``PATH`` lookup)."""
    if kind not in ("catalog", "task"):
        return None, None, "the check Job did not say whether this is a catalog check or a task string, so nothing was run"
    if kind == "catalog" and program is None:
        return None, None, "the check Job is a catalog check but carries no program to inspect, so nothing was run"
    if kind == "task" and program is not None:
        return None, None, "the check Job is a task string but carries a catalog program, so nothing was run"
    if program is None:
        return None, None, ""
    try:
        argv = json.loads(program)
    except ValueError:
        argv = None
    if not isinstance(argv, list) or not argv or not all(isinstance(item, str) and item for item in argv):
        return _refused_program(""), None, "the check program was not a list of non-empty arguments, so nothing was run"
    if shlex.join(argv) != command:
        return _refused_program(argv[0]), None, "the check program does not match the command the controller sent, so nothing was run"
    inspected = check_program_rules.resolve_and_inspect(argv[0], fs=fs)
    if isinstance(inspected, check_program_rules.Refused):
        return _refused_program(argv[0]), None, inspected.words
    record = {"path": argv[0], "real": inspected.path_real, "interpreter": inspected.interpreter_real, "inspection": "passed"}
    return record, check_program_rules.exec_argv(inspected, argv), ""


def run(command: str, expected: str, seconds: int, *, isolation=None, program: "str | None" = None, fs=None, kind: "str | None" = None) -> int:
    try:
        observed = tree_digest(Path(WORKSPACE))
    except (OSError, CheckJobError) as exc:
        _emit(_record(command, expected, "unreadable", 125, False, f"the staged candidate could not be read: {type(exc).__name__}"))
        return 125
    if observed != expected:
        _emit(_record(command, expected, observed, 125, False, "the staged candidate does not match the digest the controller computed; nothing was run"))
        return 125
    isolated, why = (isolation or network_isolation)()
    if not isolated:
        _emit(_record(command, expected, observed, 125, False, "network isolation could not be confirmed, so nothing was run: " + why, isolated=False))
        return 125
    attested, spawn, refusal = _plan_spawn(command, program, fs, kind)
    if refusal:
        _emit(_record(command, expected, observed, 125, False, refusal, isolated=True, program=attested))
        return 125
    argument_list, executable = (["/usr/bin/bash", "--noprofile", "--norc", "-c", command], None) if spawn is None else (spawn[1], spawn[0])
    try:
        process = subprocess.Popen(
            argument_list, executable=executable, cwd=WORKSPACE, env=dict(_ENVIRONMENT), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True, preexec_fn=_limit_resources,
        )
    except OSError as exc:
        _emit(_record(command, expected, observed, 126, False, f"the check program could not be started: {exc.strerror or type(exc).__name__}", isolated=True, program=attested))
        return 126
    chunks: deque[bytes] = deque()
    assert process.stdout is not None
    reader = threading.Thread(target=_drain, args=(process.stdout.fileno(), chunks), daemon=True)
    reader.start()
    timed_out = False
    try:
        process.wait(timeout=seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
    try:
        os.killpg(process.pid, signal.SIGKILL)  # nothing the check started may outlive it or write after the record
    except (ProcessLookupError, PermissionError):
        pass
    process.wait()
    reader.join(timeout=5)
    if not reader.is_alive():
        process.stdout.close()
    output = b"".join(list(chunks)).decode("utf-8", "replace")
    if timed_out:
        code = 124
        output = _tail(output) + f"\ncheck exceeded its {seconds} second limit and was stopped"
    else:
        code = process.returncode if process.returncode >= 0 else 128 - process.returncode
    code = min(code, 255)
    _emit(_record(command, expected, observed, code, timed_out, output, isolated=True, program=attested))
    return code


def main() -> int:
    command = os.environ.get(SOURCE_ENV, "")
    expected = os.environ.get(DIGEST_ENV, "")
    try:
        seconds = int(os.environ.get(TIMEOUT_ENV, "0"))
    except ValueError:
        seconds = 0
    if not command.strip() or len(expected) != 64 or seconds < 1:
        sys.stderr.write("forgecommand check runner: the command, input digest and timeout are required\n")
        return 125
    return run(command, expected, seconds, program=os.environ.get(PROGRAM_ENV), kind=os.environ.get(KIND_ENV))


if __name__ == "__main__":
    raise SystemExit(main())
