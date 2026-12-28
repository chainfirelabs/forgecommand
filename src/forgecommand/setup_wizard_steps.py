"""The setup wizard's real steps (FC-41.1c onward).  Standard library only, importing nothing from the controller.

Prerequisite steps are read-only: each one's fact is its own check in ``forgecommand doctor --prerequisites --json`` (never the resume
record), and an act changes nothing.  The person installs what is missing, then retries.

The local model steps (phase "models") reach a model server on this machine or on the local network using only the installed commands:
``setup endpoint add`` (plan, then confirm with the plan's digest), ``models add`` and ``jobs assign`` (each asks its own y/N at the person's
terminal).  Each step's fact is read from ``setup endpoint list``, ``models list`` and ``models test``, and ``jobs show``, never from the record.
"""
from __future__ import annotations

import contextlib
import getpass
import hmac
import ipaddress
import itertools
import json
import os
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid
import weakref
from datetime import UTC, datetime, timedelta
from pathlib import Path
from collections.abc import Callable, Sequence
from typing import Any, NamedTuple
from urllib.parse import urlsplit

from . import time_words
from .adapter_builtins import HOSTED_APIS as _BUILTIN_HOSTED_APIS
from .adapter_builtins import TOOL_KINDS as _TOOL_KINDS
from .capabilities import is_known_tier
from .qualification_run import switch_words
from .qualification_suite import KNOWN_ROLES as _WORKER_ROLES
from .setup_endpoint import CAUTIOUS, RISK_NAMES, TIER_NAMES
from .setup_endpoint_add_roles import command_start, repair_wait_words, tier_command, tier_shortfalls
from .connections import JOB_ROLES as _JOB_ROLES
from .connections import MAX_LIST, ConnectionInvalid, canonical_connection
from .enrollment import NOT_NEEDED_ON_MODEL_HOST, ROLE_MODEL_HOST
from .inference_policy import PRIVATE_RANGES
from .setup_endpoint import ENDPOINT_ID, IMPLEMENTATION_MINIMUM_CONTEXT, normalise_server_url
from .setup_wizard import MAX_STEP_INPUTS, CommandOutcome, FactResult, AnswerRefused, NeedsInteractive, Step, StepContext, WizardError, wizard_words, clean, read_switches, shown_output
from .setup_wizard_parallel import RunJob

PHASE = "prerequisites"
_AGENT_PROMPT = "Name or full path of the agent command-line tool you will use"
_AGENT_EXPLAINED = ("An agent command-line tool is a program you run in a terminal that runs a coding agent against a model. ForgeCommand's workers launch it "
                    "to do the work. Examples are a coding-agent command-line tool such as an open-source agent harness, or one from a model provider. "
                    "Give the program's own name or full path (what you would type to start it), not its configuration.")


_UP_FRONT = {"prerequisites.python": "Python", "prerequisites.git": "Git", "prerequisites.sandbox": "the check sandbox and the system Python it needs"}


def _say_all_blocked(context: StepContext, checks: list[Any]) -> None:
    """Said once, by the first prerequisite step: every program the machine is missing, together, so they can all be installed at once rather than found one step at a time."""
    blocked = [name for check_id, name in _UP_FRONT.items()
               if any(isinstance(item, dict) and item.get("check_id") == check_id and item.get("status") != "HEALTHY" for item in checks)]
    if len(blocked) > 1:
        context.say("This machine still needs: " + ", ".join(blocked) + ". Each of the next steps says how to install its part; you can install them all now, then choose R (retry) at each.")


def _read_check(context: StepContext, check_id: str, agent_program: str | None = None, seen: dict[str, Any] | None = None) -> FactResult:
    args = ["doctor", "--prerequisites"]
    if agent_program is not None:
        args += ["--agent-program", agent_program]
    outcome = context.read_json(args)
    data = outcome.data
    checks = data.get("checks") if isinstance(data, dict) else None
    if not isinstance(checks, list):
        return FactResult(False, "The prerequisite check did not give a readable answer, so nothing is confirmed. "
                                 "Run `forgecommand doctor --prerequisites` to see why.")
    if check_id == "prerequisites.python":
        _say_all_blocked(context, checks)
    for item in checks:
        if isinstance(item, dict) and item.get("check_id") == check_id:
            reason = str(item.get("reason") or "No reason was given.")
            fix = wizard_words(str(item["remediation"])) if item.get("remediation") else None
            if seen is not None and isinstance(item.get("evidence"), dict):
                seen.update(item["evidence"])
            if item.get("status") == "HEALTHY":
                return FactResult(True, reason)
            return FactResult(False, reason + (f" What to do: {fix}" if fix else ""))
    return FactResult(False, "The prerequisite check did not report this item, so it is not confirmed.")


def _step(name: str, title: str, check_id: str) -> Step:
    def check(context: StepContext) -> FactResult:
        return _read_check(context, check_id)

    def act(context: StepContext) -> None:
        fact = check(context)
        if name == "sandbox" and not fact.done and _in_kubernetes(context):
            # FC-41.4 (D7, r1-S1): the pod only verifies how checks were set up to run (the pod's sandbox profile or the Job fallback).  A mismatch is changed from the person's machine.
            raise _hand_off(context, "", action="reconfigure",
                            pod_why="Checks cannot run in this pod: its own sandbox does not start and the Job fallback is not usable, so required checks would be refused rather than run "
                                    "without isolation. How checks run is chosen when the install is set up on your machine, not from inside the pod.")
        raise WizardError(fact.reason if not fact.done else "Nothing needed doing.")

    return Step(name=name, title=title, phase=PHASE, check=check, act=act, asks_questions=False)


def _controller_root(context: StepContext) -> str | None:
    """The controller root setup works on (the one ``--root`` would name), for the commands setup prints; None when it cannot be worked out."""
    from .errors import ConfigurationError
    from .workstation_setup import xdg_paths
    try:
        return str(xdg_paths(context.environment)[0].parent)
    except ConfigurationError:      # a bad FORGECOMMAND_ROOT only leaves --root out of a printed command
        return None


def _pod_agent_program(context: StepContext) -> str:
    """FC-41.4b3a (D10): the one fixed place on the pod's state volume where the program from the person's machine is kept."""
    from .agent_program_receive import program_path
    from .workstation_setup import xdg_paths
    try:
        return str(program_path(xdg_paths(context.environment)[0].parent))
    except Exception:  # noqa: BLE001 - a bad FORGECOMMAND_ROOT is a plain refusal, never a guess
        raise WizardError("The controller's folder could not be worked out. If FORGECOMMAND_ROOT is set it must be an absolute path.") from None


_POD_AGENT_WHY = ("This pod has no agent command-line tool: the ForgeCommand image ships none, and the pod cannot fetch one itself. The program is one you already have on your own "
                  "machine: one self-contained program built for Linux on the architecture of the cluster's machines (a script needs its interpreter inside the image). The pod runs it "
                  "for its version before anything uses it. From your machine it is copied into this pod's storage, where the controller will run it as the agent tool. Nothing is copied until you have seen the file's "
                  "size and SHA-256 and said yes.")


def _agent_program_step() -> Step:
    seen: dict[str, Any] = {}

    def check(context: StepContext) -> FactResult:
        seen.clear()
        context.say_once(_AGENT_EXPLAINED)
        from .workstation_setup import container_mode
        from .runtime.omp import CONTAINER_IMAGE_AGENT_PROGRAM
        if _in_kubernetes(context):
            suggested: str | None = _pod_agent_program(context)       # FC-41.4b3a: the pod's own fixed place
        else:
            suggested = CONTAINER_IMAGE_AGENT_PROGRAM if container_mode(context.environment) else None     # FC-41.3a2b: the seed's path in the image
        problem = _agent_answer_problem(context.environment.get("PATH"), suggested)
        program = str(context.checked_value("agent_program", _AGENT_PROMPT, problem, default=suggested))
        context.offer("agent_program", program)         # a suggestion for the configure step (it never becomes an answer by itself)
        return _read_check(context, "prerequisites.agent_program", program, seen)

    def act(context: StepContext) -> None:
        fact = check(context)
        if not fact.done and seen.get("agent_sandbox") is False:
            raise WizardError(fact.reason)          # FC-41.4-UN1a: another copy of the program cannot help; the pod cannot start any agent
        if not fact.done and _in_kubernetes(context) and str(context.offered("agent_program")) == _pod_agent_program(context):
            raise _hand_off(context, "", action="agent-program", pod_why=_POD_AGENT_WHY)
        raise WizardError(fact.reason if not fact.done else "Nothing needed doing.")

    return Step(name="agent-program", title="An agent command-line tool is installed", phase=PHASE, check=check, act=act, needs_agent_program=True)


def prerequisite_steps() -> tuple[Step, ...]:
    builders: tuple[Callable[[], Step], ...] = (
        lambda: _step("python", "Python is new enough", "prerequisites.python"),
        lambda: _step("git", "Git is installed", "prerequisites.git"),
        lambda: _step("sandbox", "The check sandbox works", "prerequisites.sandbox"),
        _agent_program_step,
    )
    return tuple(build() for build in builders)


# ----------------------------------------------------------------------------- the local model steps

MODELS_PHASE = "models"
PLAN_EXIT_CODE = 4                       # ``setup endpoint add --plan`` exits with "confirmation required" and the digest in its JSON
DEFAULT_ENDPOINT_ID = "model-server-1"
DEFAULT_PORT = 8000
DEFAULT_PATH = "/v1"
DEFAULT_STATEMENT = "I accept unencrypted traffic to this server on my own network"
JOB_NAMES = ("planner", "reviewer", "approval_recommender", "answerer")
THIS_MACHINE = frozenset({"127.0.0.1", "::1"})      # the only two spellings the endpoint command treats as this machine
_PRIVATE = PRIVATE_RANGES
_SERVER_HINT = ("To find the server's address, look in the server's own settings or the output it prints when it starts. Its context size and token settings "
                "(often called context length and max tokens) are in your model server's settings or its /v1/models answer. To check that it is reachable from another machine, run "
                "`ss -ltn` on the machine that runs it: the line for its port should begin with 0.0.0.0: or the machine's network address, not 127.0.0.1:, "
                "which means this machine only.")
_CONTAINER_SERVER_HINT = ("In this container, 127.0.0.1 is the container itself, not the machine that runs it. A model server on the machine that runs Docker is reached as "
                          "host.docker.internal, and it must listen on an address the container can reach, not only 127.0.0.1.")
_KUBERNETES_SERVER_HINT = ("In this pod, 127.0.0.1 is the pod itself, not your machine. Give the address of the machine that runs the model server, as the cluster's pods reach it, "
                           "and the server must listen on an address other than 127.0.0.1.")
_SERVER_PROMPT = ("Address of the model server: a web address such as http://192.168.1.20:8000/v1, or a machine name or address "
                  f"(port {DEFAULT_PORT} and path {DEFAULT_PATH} are used when you leave them out)")
Resolver = Callable[[str], Sequence[str]]


def system_resolver(host: str) -> list[str]:
    """Every address the system's resolver gives for a name (``socket.getaddrinfo``), each once, in the order given."""
    try:
        found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise WizardError(f"The name {host!r} could not be looked up, so no address is known for it. Check the spelling and that this machine "
                          "can reach its name service, or type the server's IP address instead.") from None
    return list(dict.fromkeys(str(item[4][0]) for item in found))


def _normalised(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        address = ipaddress.ip_address(text.strip().split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def classify_address(text: str) -> str:
    """One word for an address: unspecified, loopback, link-local, multicast, private, global, reserved, or invalid."""
    address = _normalised(text)
    if address is None:
        return "invalid"
    if address.is_unspecified:
        return "unspecified"
    if address.is_loopback:
        return "loopback"
    if address.is_link_local:
        return "link-local"
    if address.is_multicast:
        return "multicast"
    if any(address.version == network.version and address in network for network in _PRIVATE):
        return "private"
    return "global" if address.is_global else "reserved"


def is_offerable(text: str) -> bool:
    """Only this machine (127.0.0.1 or ::1) or a private network address may be accepted; nothing else is ever offered or declared."""
    address = _normalised(text)
    if address is None:
        return False
    kind = classify_address(text)
    return kind == "private" or (kind == "loopback" and str(address) in THIS_MACHINE)


def _parse_server(text: str) -> tuple[str, str, int, str]:
    raw = text.strip()
    try:
        parts = urlsplit(raw if "://" in raw else "http://" + raw)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise WizardError(f"{raw[:80]!r} is not an address I can read. Write it like http://192.168.1.20:8000/v1 or 192.168.1.20:8000.") from None
    if parts.scheme not in ("http", "https") or not host:
        raise WizardError(f"{raw[:80]!r} is not a web address. Write it like http://192.168.1.20:8000/v1 or 192.168.1.20:8000.")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise WizardError("The address has a user name, password, query or fragment. Give only the host, the port and the path, like http://192.168.1.20:8000/v1.")
    return parts.scheme, host, port or DEFAULT_PORT, parts.path if parts.path not in ("", "/") else DEFAULT_PATH


def _stored_url(scheme: str, literal: str, port: int, path: str) -> str:
    host = f"[{literal}]" if ":" in literal else literal
    return f"{scheme}://{host}:{port}{path}"


def _command_failed(context: StepContext, outcome: CommandOutcome, what: str, then: str) -> WizardError | NeedsInteractive:
    """The error for a command that exited non-zero.  When its output was captured (an answers file ran it) the refusal text is shown here, because the person never
    saw it; when it ran on the person's own terminal the text is already above.  A refusal because the command needs a terminal becomes ``NeedsInteractive``."""
    raw = f"{outcome.stdout}\n{outcome.stderr}"
    if "ACCOUNT_NEEDS_TERMINAL" in raw:
        return NeedsInteractive(f"the command refused to {what} without a person at a terminal. Do that step at a terminal: run `{context.resume_command}`.")
    captured = bool(outcome.stdout or outcome.stderr or outcome.withheld)
    seen = f" Its message: {shown_output(outcome)}" if captured else " Its own message is above."
    return WizardError(f"The command did not {what} (it exited with {outcome.code}).{seen} Read it, then {then}.")


def _refusal_words(outcome: object, fallback: str) -> str:
    data = getattr(outcome, "data", None)
    error = data.get("error") if isinstance(data, dict) else None
    message = error.get("message") if isinstance(error, dict) else None
    if isinstance(message, str) and message.strip():
        return " ".join(message.split())[:1200]
    return fallback


def _rows(context: StepContext, args: Sequence[str], key: str) -> tuple[list[dict[str, object]] | None, str]:
    """The list under ``key`` in a read-only command's JSON, or ``(None, why)`` when the command did not give a readable answer."""
    outcome = context.read_json(args)
    data = outcome.data
    rows = data.get(key) if isinstance(data, dict) else None
    if outcome.code != 0 or not isinstance(rows, list):
        return None, _refusal_words(outcome, f"`forgecommand {' '.join(args)}` did not give a readable answer, so nothing is confirmed.")
    return [row for row in rows if isinstance(row, dict)], ""


def _single(rows: list[dict[str, object]], key: str) -> str | None:
    names = [str(row[key]) for row in rows if isinstance(row.get(key), str)]
    return names[0] if len(names) == 1 else None


def _where(url: str) -> str:
    host = urlsplit(url).hostname or ""
    return "on this machine" if host in THIS_MACHINE else f"at {host} on your network"


_DIGEST_TEXT = re.compile(r"[0-9a-fA-F]{64}")
_ADDING = re.compile(r"^(\d+) endpoint\(s\), adding (\{.*\})$", re.S)
_COUNT = re.compile(r"^(\d+) endpoint\(s\)$")
_BOUND_DEPTH, _BOUND_ITEMS, _BOUND_TEXT = 3, 12, 160


_WHOLE_NAMES = frozenset({"address", "url", "path"})
_WHOLE_SUFFIXES = ("_path", "_root", "_file", "_folder", "_url", "_address", "_listen")


def _is_whole_field(name: object) -> bool:
    """True for a field that holds an address or a path: its value is printed whole, never cut."""
    lowered = clean(name).lower()
    return lowered in _WHOLE_NAMES or lowered.endswith(_WHOLE_SUFFIXES)


# What `clean()` keeps (a newline, a tab) plus the Unicode line and paragraph separators: each becomes one space, so a value never starts a line of its own.
_LINE_BREAKS = re.compile(r"[\n\t\u2028\u2029]")


def _text(value: object, whole: bool = False) -> str:
    """One value as one short line of words; never JSON; a 64-hex digest is not shown (the certificate screen shows the fingerprint the person checks). ``whole`` skips only the length cut."""
    if value is None:
        return "none"
    if isinstance(value, bool):
        return "yes" if value else "no"
    shown = _LINE_BREAKS.sub(" ", clean(value))
    if _DIGEST_TEXT.search(shown):
        return "(a digest, not shown here)"
    return shown if whole or len(shown) <= _BOUND_TEXT else shown[:_BOUND_TEXT] + "..."


def _field_lines(name: str, value: object, width: int = 0, depth: int = 0, whole: bool = False) -> list[str]:
    """``name  value`` lines: a mapping or list becomes indented ``name  value`` lines of its own (bounded), never JSON."""
    head = name
    whole = whole or _is_whole_field(name)
    if isinstance(value, dict) and value and depth < _BOUND_DEPTH:
        inner = max(len(clean(key)) for key in list(value)[:_BOUND_ITEMS])
        lines = [head]
        for key in list(value)[:_BOUND_ITEMS]:
            lines += ["    " + row for row in _field_lines(clean(key), value[key], inner + 2, depth + 1)]
        return lines + (["    and more, not shown"] if len(value) > _BOUND_ITEMS else [])
    if isinstance(value, list) and value and depth < _BOUND_DEPTH:
        if all(not isinstance(item, (dict, list)) for item in value):
            more = ", and more" if len(value) > _BOUND_ITEMS else ""
            return [f"{head:<{width}}  " + ", ".join(_text(item, whole) for item in value[:_BOUND_ITEMS]) + more]
        lines = [head]
        for number, item in enumerate(value[:_BOUND_ITEMS], 1):
            lines += ["    " + row for row in _field_lines(str(number), item, 0, depth + 1)]
        return lines + (["    and more, not shown"] if len(value) > _BOUND_ITEMS else [])
    if isinstance(value, (dict, list)):
        return [f"{head:<{width}}  {'(empty)' if not value else '(more, not shown)'}"]
    return [f"{head:<{width}}  {_text(value, whole)}"]


def _endpoint_rows(item: dict[str, object]) -> list[tuple[str, object]]:
    return [("address", item.get("url")), ("model", item.get("served_model_id")), ("roles", item.get("model_roles")),
            ("context", f"{item.get('context_capacity')} tokens"), ("output limit", f"{item.get('max_output_tokens')} tokens"),
            ("developer role", "accepted" if item.get("supports_developer_role") else "not accepted")]


def _endpoint_block(mark: str, item: dict[str, object]) -> list[str]:
    rows = [f"{mark} endpoint  {_text(item.get('endpoint_id'))}"]
    rows += ["    " + line for name, value in _endpoint_rows(item) for line in _field_lines(name, value, 14)]
    if mark == "+":
        rows.append("    slots, risk    the most cautious settings")
    return rows


def _endpoint_changes(before: object, after: object) -> list[str]:
    old = {str(item.get("endpoint_id")): item for item in (before or {}).get("endpoints", []) if isinstance(item, dict)} if isinstance(before, dict) else {}
    new = {str(item.get("endpoint_id")): item for item in (after or {}).get("endpoints", []) if isinstance(item, dict)} if isinstance(after, dict) else {}
    rows: list[str] = []
    for ident, item in new.items():
        if ident not in old:
            rows += _endpoint_block("+", item)
    for ident in old:
        if ident not in new:
            rows.append(f"- endpoint  {_text(ident)}")
    for ident, item in new.items():
        if ident in old and old[ident] != item:
            rows.append(f"~ endpoint  {_text(ident)}")
            for name in sorted({*old[ident], *item}):
                if old[ident].get(name) != item.get(name):
                    rows.append(f"    {clean(name).replace('_', ' ')}")
                    rows += ["        " + line for line in _field_lines("was", old[ident].get(name), 4, whole=_is_whole_field(name))
                                                   + _field_lines("now", item.get(name), 4, whole=_is_whole_field(name))]
    unchanged = sum(1 for ident in new if ident in old and old[ident] == new[ident])
    if unchanged:
        rows.append(f"unchanged: {unchanged} other endpoint{'s' if unchanged != 1 else ''}")
    return rows


def _change_rows(key: str, before: object, after: object) -> list[str]:
    if key == "inference_endpoints":
        return _endpoint_changes(before, after)
    if key == "inference_endpoints.endpoints" and isinstance(before, str) and isinstance(after, str):
        found, count = _ADDING.fullmatch(after), _COUNT.fullmatch(before)
        try:
            entry = json.loads(found.group(2)) if found else None
        except ValueError:
            entry = None
        if isinstance(entry, dict):
            rows = _endpoint_block("+", entry)
            return rows + ([f"unchanged: {count.group(1)} other endpoint{'s' if count.group(1) != '1' else ''}"] if count and count.group(1) != "0" else [])
    if before is None:
        scalar = _field_lines(key, after)
        return [f"+ {scalar[0]}", *["    " + line for line in scalar[1:]]]
    if after is None:
        return [f"- {key}"]
    return [f"~ {key}", *["    " + line for line in _field_lines("was", before, 4, whole=_is_whole_field(key)) + _field_lines("now", after, 4, whole=_is_whole_field(key))]]


def _show_plan(context: StepContext, plan: dict[str, object]) -> None:
    context.say("Nothing has been changed yet. This is exactly what would change:")
    context.say("Changes to config/controller.json")
    changes = plan.get("changes")
    for key, change in sorted(changes.items()) if isinstance(changes, dict) else []:
        before = change.get("before") if isinstance(change, dict) else None
        after = change.get("after") if isinstance(change, dict) else None
        for row in _change_rows(str(key), before, after):
            context.say("  " + row)
    unobserved = plan.get("recorded_as_unobserved")
    if isinstance(unobserved, list) and unobserved:
        context.say("Recorded later, when first seen: " + ", ".join(clean(item).replace("_", " ") for item in unobserved))


_FINGERPRINT_HINT = ("To read the fingerprint, run this on the server itself: openssl x509 -in CERTIFICATE_FILE -noout -fingerprint -sha256 "
                     "(or use the server's own console or settings page, which shows it).")
_TRUST_MENU = ("This address uses https://, so the server's certificate must be pinned: it becomes the only thing ForgeCommand trusts for this server. How do you "
               "want to identify it?\n"
               "  1) fingerprint: the SHA-256 fingerprint you read on the server's own console (recommended)\n"
               "  2) pem: a file with the server's certificate, copied from the server\n"
               "  3) ca-pem: a file with the certificate authority that issued the server's certificate\n"
               "  4) discover: trust whatever certificate the server shows first (unverified)")
_FIRST_USE_WARNING = ("Warning: the first connection is not verified. Whatever answers at this address first is trusted, so anyone on the network could answer "
                      "instead of your server. Only go on if you will compare the certificate's fingerprint shown next with the one on the server's own console before you confirm.")
_TRUST_WORDS = {"1": "fingerprint", "fingerprint": "fingerprint", "2": "pem", "pem": "pem", "3": "ca-pem", "ca-pem": "ca-pem", "4": "discover", "discover": "discover"}


def _trust_flags(context: StepContext) -> list[str]:
    """The one certificate anchor for an https:// server off this machine; nothing is planned until it is given."""
    context.say(_TRUST_MENU)
    reply = context.typed_word("tls_trust", "How to trust the server (1-4 or the word)", _TRUST_WORDS.__contains__,
                               "1, 2, 3, 4, fingerprint, pem, ca-pem or discover", default="fingerprint").strip().lower()
    kind = _TRUST_WORDS.get(reply)
    if kind is None:
        raise WizardError(f"{reply[:40]!r} is not one of the ways to trust the server (fingerprint, pem, ca-pem, discover). Nothing was changed.")
    if kind == "fingerprint":
        if "tls_fingerprint" not in context.given:
            context.say(_FINGERPRINT_HINT)
        return ["--fingerprint", str(context.value("tls_fingerprint", "The server's SHA-256 fingerprint (64 hex characters; colons are fine)")).strip()]
    if kind == "pem":
        return ["--pem", str(context.value("tls_pem_file", "Path of the file with the server's certificate (PEM)")).strip()]
    if kind == "ca-pem":
        return ["--ca-pem", str(context.value("tls_ca_pem_file", "Path of the file with the issuing authority's certificate (PEM)")).strip()]
    context.say(_FIRST_USE_WARNING)
    if not context.choice("tls_first_use", "Do you accept that the first connection is unverified and trust it anyway? Type yes to accept", default=False):
        raise WizardError("You did not accept the unverified first connection, so nothing was planned or changed. Use the server's fingerprint instead.")
    return ["--discover", "--accept-first-use"]


def _show_certificate(context: StepContext, plan: dict[str, object]) -> None:
    certificate = plan.get("certificate")
    if isinstance(certificate, dict):
        names = certificate.get("subject_alt_names")
        context.say("The server's certificate, as it was read (check it before you confirm):")
        context.say(f"  subject: {certificate.get('subject')}")
        context.say(f"  alternative names: {', '.join(map(str, names)) if isinstance(names, list) else 'none'}")
        context.say(f"  valid until: {certificate.get('not_after')}")
        context.say(f"  sha256: {certificate.get('sha256')}")
        context.say(f"  trust mode: {certificate.get('mode')}")
    notice = plan.get("network_notice")
    if isinstance(notice, str) and notice.strip():
        context.say(f"Notice: {notice}")


def _accepted_literal(context: StepContext, host: str, resolver: Resolver, suffix: str = "") -> str:
    """The one literal address this step will declare: the host itself when it is an address, else the one the person accepts from the list."""
    own = _normalised(host)
    if own is not None:
        literal = str(own)
        if not is_offerable(literal):
            raise WizardError(f"{literal} is a {classify_address(literal)} address, and a model server may only be this machine (127.0.0.1 or ::1) or an address "
                              "on a private network (for example 192.168.x.x, 10.x.x.x or 172.16-31.x.x). Prompts and code would otherwise leave your network "
                              "or reach more than one machine. Change the answer to the server's private address.")
        return literal
    answers = [str(item) for item in resolver(host)]
    context.say(f"The name {host} points to:")
    shown = list(dict.fromkeys(answers))
    for item in shown:
        kind = classify_address(item)
        note = "can be used" if is_offerable(item) else ("not used: only 127.0.0.1 and ::1 count as this machine" if kind == "loopback" else "not used")
        context.say(f"  {item}  ({kind}; {note})")
    offered = [str(_normalised(item)) for item in shown if is_offerable(item)]
    offered = list(dict.fromkeys(offered))
    if not offered:
        raise WizardError(f"None of the addresses for {host} can be used. A model server must be on this machine or on a private network address, "
                          "because a name can change what it points at and a public address would send your prompts and code across the internet. "
                          "Change the answer to the server's private IP address.")
    context.say("ForgeCommand stores one exact address, never the name, so a later change to the name cannot redirect it.")
    reply = str(context.value(f"accepted_address{suffix}", "Type the one address you accept, exactly as listed", default=offered[0] if len(offered) == 1 else None,
                              remembered=lambda before: before if str(_normalised(before)) in offered else None)).strip()
    accepted = _normalised(reply)
    if accepted is None or str(accepted) not in offered:
        raise WizardError(f"{reply[:80]!r} is not one of the addresses that can be used ({', '.join(offered)}). Nothing was declared.")
    return str(accepted)


_NAME_PROMPT = "A short name for this model server; it may run on this machine or another"


def _number_of(names: Sequence[str], name: str | None) -> str | None:
    """The number ``name`` has in a numbered list as it is shown now, or None when it is not in the list."""
    return str(list(names).index(name) + 1) if name in names else None


def _one_of(words: Sequence[str]) -> Callable[[str], str | None]:
    """For ``StepContext.value``: an earlier answer is offered only while it is one of the words the question takes now."""
    return lambda before: before if before in words else None


def _pick(context: StepContext, key: str, question: str, names: list[str], labels: dict[str, str] | None = None, default: str | None = None) -> str:
    """A numbered pick list, never a free prompt: a name that is not in the list is refused.  ``labels`` adds a short note after a name; ``default`` is the
    name Enter picks."""
    if context.at_terminal and key not in context.given:
        context.say(question)
        for number, name in enumerate(names, 1):
            context.say(f"  {number}) {name}" + (f" ({labels[name]})" if labels and name in labels else ""))
    reply = str(context.value(key, "Type its number", default=_number_of(names, default), remembered=lambda before: _number_of(names, before))).strip()
    chosen = names[int(reply) - 1] if reply.isdigit() and 1 <= int(reply) <= len(names) else reply
    if chosen not in names:
        raise WizardError(f"{reply[:80]!r} is not one of the choices ({', '.join(names)}). Pick one by its number. Nothing was changed.")
    context.given[key] = chosen
    return chosen


def _fleet_words(fleets: list[str], active: str | None) -> str:
    """Every Fleet a server is in, the active one first and marked, or "not in any Fleet"."""
    ordered = sorted(fleets, key=lambda name: name != active)
    if not ordered:
        return "not in any Fleet"
    named = ", ".join(clean(name) + (" (active)" if name == active else "") for name in ordered)
    return f"in Fleet{'s' if len(ordered) > 1 else ''} {named}"


def _server_labels(context: StepContext, names: list[str]) -> dict[str, str]:
    """One label rule for every server pick list: added just now (when it was), whether it is the primary, and every Fleet it is in, the active one first and
    marked (or "not in any Fleet").  A Fleet list that cannot be read leaves out the Fleet part."""
    rows, _why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
    primary = {str(row.get("endpoint_id")) for row in rows or [] if row.get("primary") is True}
    try:
        active, why = _fleet_is_active(context)
        member = {} if why else _fleet_memberships(context)
    except WizardError:
        active, why, member = None, "unread", {}
    labels: dict[str, str] = {}
    for name in names:
        parts = ["added just now"] if context.offered(_ENTERED_PREFIX + name) else []
        parts.append("the primary" if name in primary else "not the primary")
        if not why:
            parts.append(_fleet_words(member.get(name, []), active))
        labels[name] = "; ".join(parts)
    return labels


def _duplicates(context: StepContext, names: list[str]) -> dict[str, tuple[str, str]]:
    """``{duplicate: (the server it duplicates, address)}`` for a declaration whose address key equals an earlier one's (the primary is never the duplicate)."""
    rows = [row for row in _declared_rows(context) if str(row.get("endpoint_id")) in names]
    rows.sort(key=lambda row: row.get("primary") is not True)
    seen: dict[tuple[str, str, int | None, str], str] = {}
    found: dict[str, tuple[str, str]] = {}
    for row in rows:
        key = _address_key(str(row.get("url")))
        name = str(row.get("endpoint_id"))
        if key in seen:
            found[name] = (seen[key], str(row.get("url")))
        else:
            seen[key] = name
    return found


def _server_choices(context: StepContext, names: list[str]) -> tuple[list[str], dict[str, str], str | None]:
    """The servers a pick list offers, their labels and the default (the primary).  A duplicate declaration is named, not offered, and its retirement is offered
    through the retire route (its own plan and yes; the default is no change)."""
    duplicates = _duplicates(context, names) if context.at_terminal else {}
    for name, (original, address) in duplicates.items():
        context.say(f"{clean(name)!r} is a duplicate of {clean(original)!r}: the same address ({clean(address)}), so it is not offered as a choice.")
        if context.choice(f"retire_{name}", f"Retire the duplicate model server {clean(name)!r}? It is kept unless you say yes.", default=False):
            _retire(context, name)
    offered = [name for name in names if name not in duplicates]
    rows, _why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
    primary = next((str(row.get("endpoint_id")) for row in rows or [] if row.get("primary") is True and str(row.get("endpoint_id")) in offered), None)
    return offered, (_server_labels(context, offered) if context.at_terminal else {}), primary


def _endpoint_id(context: StepContext, default: str | None, *, entered: bool = False) -> str:
    """The model server's name.  Asked once, at the server step; later steps reuse it.  With several declared, the one added in this run is used without a
    question (the others are named with a label); else a numbered list with a label each.  A server retired (in this run or before) is never listed."""
    if not entered:
        return str(context.value("endpoint_id", f"{_NAME_PROMPT} (letters, digits, dots, dashes)", default=default))
    rows, _why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
    names = [str(item.get("endpoint_id")) for item in rows or [] if not item.get("retired") and not context.offered(_RETIRED_PREFIX + str(item.get("endpoint_id")))]
    added = [name for name in names if context.offered(_ENTERED_PREFIX + name)]
    if len(names) > 1 and "endpoint_id" not in context.given and context.explicit("endpoint_id") is None and len(added) == 1:
        context.given["endpoint_id"] = added[0]
        if context.at_terminal:
            labels = _server_labels(context, names)
            others = ", ".join(f"{clean(name)} ({labels.get(name, 'declared earlier')})" for name in names if name != added[0])
            context.say(f"This step is about the model server {clean(added[0])!r}, added just now. The others are left as they are: {others}.")
        return added[0]
    if len(names) > 1 and "endpoint_id" not in context.given:
        ordered, labels, primary = _server_choices(context, [*added, *(name for name in names if name not in added)])
        return _pick(context, "endpoint_id", "Which model server is this step about?", ordered, labels or None, default=primary)
    if len(names) == 1 and (context.at_terminal or context.upgrading) and "endpoint_id" not in context.given:      # an Upgrade has one declared server: it is that one, with no name asked or given
        context.given["endpoint_id"] = names[0]
    return str(context.value("endpoint_id", f"{_NAME_PROMPT} (letters, digits, dots, dashes)", default=default))


_NAME_LINES = (("connection_id", "connection", "how agents reach the server"),
               ("fleet_id", "Fleet", "the set of models qualified together"),
               ("deployment_profile_id", "deployment", "what the controller runs now"))


def _ask_once(context: StepContext, key: str, prompt: str, default: str | None) -> str:
    """A prompt that leaves no trace in the step's recorded answers (the digest) or its retry defaults."""
    answer = str(context.value(key, prompt, default=default)).strip()
    context.given.pop(key, None)
    context.previous.pop(key, None)
    return answer


def _show_names(context: StepContext, endpoint_id: str) -> None:
    """After the name is entered: one line each for the connection, Fleet and deployment, which reuse it; "change" edits exactly one."""
    if not context.at_terminal:
        return
    while True:
        for key, label, words in _NAME_LINES:
            context.say(f"  {label}: {clean(context.reused(key, endpoint_id))} ({words})")
        for key, _label, _words in _NAME_LINES:
            context.given.pop(key, None)
        if _ask_once(context, "change_name", "Type change to edit one of these names, or press Enter to keep them", "keep").lower() != "change":
            return
        label = _ask_once(context, "change_which", "Which one: connection, Fleet, deployment, or nothing", "nothing").lower()
        if label == "nothing":
            continue
        found = next((item for item in _NAME_LINES if item[1].lower() == label), None)
        if found is None:
            context.say("Type connection, Fleet or deployment.")
            continue
        new_name = _ask_once(context, "new_name", f"A short name for the {found[1]} (letters, digits, dots, dashes)", None)
        if not ENDPOINT_ID.fullmatch(new_name):
            context.say(f"{new_name[:80]!r} cannot be used as a name. Use lower-case letters, digits, dots and dashes, starting with a letter or digit, up to 63 characters.")
            continue
        context.set_name(found[0], new_name)
        for key, _label, _words in _NAME_LINES:
            context.given.pop(key, None)


def _existing_connection(context: StepContext, endpoint_id: str) -> str:
    """The connection name for this server.  An explicit answer or an earlier choice wins; else the live controller's own local-model connection
    on this server (a name chosen in an earlier run is never kept, so the controller is the authority); else the server's name."""
    if context.explicit("connection_id") is not None:
        return context.reused("connection_id", endpoint_id)
    listed = context.read_json(["models", "list"])
    error = listed.data.get("error") if isinstance(listed.data, dict) else None
    if isinstance(error, dict) and error.get("code") == "DATABASE_MISSING":      # no database holds no connections yet
        return context.reused("connection_id", endpoint_id)
    rows, why = _rows(context, ["models", "list"], "connections")
    if rows is None:
        raise WizardError(why)
    names = [str(row["id"]) for row in rows if isinstance(row.get("id"), str) and row.get("kind") == "local-model" and row.get("endpoint_id") == endpoint_id]
    if len(names) > 1:
        return _pick(context, "connection_id", f"Several model connections use the server {clean(endpoint_id)}. Which one is this step about?", names)
    return context.reused("connection_id", names[0] if names else endpoint_id)


def _fleet_candidates(context: StepContext, endpoint_id: str) -> list[tuple[str, str]]:
    """``(Fleet id, deployment profile id)`` for every imported Fleet whose newest version includes this server, from the live controller."""
    listed = context.read_json(["fleet", "list"])
    error = listed.data.get("error") if isinstance(listed.data, dict) else None
    if isinstance(error, dict) and error.get("code") == "DATABASE_MISSING":
        return []
    fleets = listed.data.get("fleets") if isinstance(listed.data, dict) else None
    if listed.code != 0 or not isinstance(fleets, list):
        raise WizardError(_refusal_words(listed, "`forgecommand fleet list` did not give a readable answer, so nothing is confirmed."))
    found: list[tuple[str, str]] = []
    for row in fleets:
        fleet_id, digest = (row.get("fleet_id"), row.get("manifest_digest")) if isinstance(row, dict) else (None, None)
        if not isinstance(fleet_id, str) or not isinstance(digest, str) or not _HEX64.fullmatch(digest):
            continue
        status = context.read_json(["fleet", "status", "--fleet-id", fleet_id, "--manifest-digest", digest])
        capabilities = status.data.get("capabilities") if isinstance(status.data, dict) else None
        if status.code != 0 or not isinstance(capabilities, dict):
            raise WizardError(_refusal_words(status, f"`forgecommand fleet status` for Fleet {clean(fleet_id)} did not give a readable answer, so nothing is confirmed."))
        if not any(isinstance(item, dict) and item.get("endpoint_id") == endpoint_id for item in capabilities.values()):
            continue
        profile = status.data.get("deployment_profile_id")
        if not isinstance(profile, str) or not profile:
            raise WizardError(_refusal_words(status, f"`forgecommand fleet status` for Fleet {clean(fleet_id)} did not name its deployment, so nothing is confirmed."))
        found.append((fleet_id, profile))
    return found


def _pick_fleet(context: StepContext, endpoint_id: str, fleets: list[str]) -> str:
    """Several Fleets include this server.  The one imported in this run, else the active one, is used without a question; with both, they are offered and the
    earlier versions are listed only when the person types more.  With neither, every Fleet is listed with a label."""
    active, _why = _fleet_is_active(context)
    now = _added_fleet(context)
    labels = {name: "imported now" if name == now else "active" if name == active else "earlier version" for name in fleets}
    first = [name for name in dict.fromkeys((now, active)) if name in fleets]
    older = [name for name in fleets if name not in first]
    question = f"Several Fleets include the server {clean(endpoint_id)}. Which one is this step about?"
    if len(first) == 1:
        if context.at_terminal:
            context.say(f"This step is about the Fleet {clean(first[0])!r} ({labels[first[0]]}), which includes the server {clean(endpoint_id)}."
                        + (f" {len(older)} earlier Fleet version{'s' if len(older) != 1 else ''} that include it {'are' if len(older) != 1 else 'is'} left as {'they are' if len(older) != 1 else 'it is'}." if older else ""))
        context.given["fleet_id"] = first[0]
        return first[0]
    if not first or not older or not context.at_terminal or "more" in fleets:
        return _pick(context, "fleet_id", question, fleets if not first else [*first, *older], labels)
    labels["more"] = f"see the {len(older)} earlier Fleet version{'s' if len(older) != 1 else ''}"
    chosen = _pick(context, "fleet_id", question, [*first, "more"], labels)
    if chosen != "more":
        return chosen
    context.given.pop("fleet_id", None)
    context.previous.pop("fleet_id", None)
    return _pick(context, "fleet_id", question, [*older, *first], labels)


def _existing_fleet(context: StepContext, endpoint_id: str, *, profile: bool = False) -> str:
    """The Fleet (or its deployment) name: an explicit answer or earlier choice wins; else the one existing Fleet that includes this server
    (a numbered pick when several do); else the server's name."""
    key = "deployment_profile_id" if profile else "fleet_id"
    if context.explicit(key) is not None:
        return context.reused(key, endpoint_id)
    explicit_fleet = context.explicit("fleet_id")
    candidates = _fleet_candidates(context, endpoint_id) if endpoint_id else []
    if explicit_fleet is None and len(candidates) > 1:
        explicit_fleet = _pick_fleet(context, endpoint_id, [item[0] for item in candidates])
    elif explicit_fleet is None and candidates:
        explicit_fleet = candidates[0][0]
    match = next((item for item in candidates if item[0] == explicit_fleet), None)
    if profile:
        return context.reused(key, match[1] if match else endpoint_id)
    return context.reused(key, explicit_fleet if explicit_fleet is not None else endpoint_id)


_LISTS_MODELS = re.compile(r"the server lists (\d+) models \(([^)]*)\) and the endpoint serves one of them")


def _offered_models(outcome: object) -> list[str]:
    """The model names a server offered, when the plan was refused only because it lists more than one and none was chosen (else an empty list)."""
    data = getattr(outcome, "data", None)
    error = data.get("error") if isinstance(data, dict) else None
    if not isinstance(error, dict):
        return []
    found = _LISTS_MODELS.search(" ".join(str(value) for value in error.values()))
    return [item.strip() for item in found.group(2).split(",") if item.strip()] if found else []


def _choose_model(context: StepContext, offered: list[str], suffix: str = "") -> str:
    context.say(f"The server lists {len(offered)} models (the first ones it lists), and ForgeCommand records exactly one:")
    for number, name in enumerate(offered, 1):
        context.say(f"  {number}) {name}")
    key = f"served_model_id{suffix}"
    reply = str(context.value(key, "Which model does this server serve for ForgeCommand? Type its name or number", remembered=_one_of(offered))).strip()
    if reply.isdigit() and 1 <= int(reply) <= len(offered):
        reply = context.given[key] = offered[int(reply) - 1]       # the name is kept: a number means nothing once the list changes
    return reply


_SERVER_JOBS_QUESTION = ("Also use this server for the jobs: planning, review, approval advice and answering questions? "
                         "Each job is qualified with the server, which takes longer, and setup is not complete until every job role passes its qualification.")
_BASE_ROLES = ["implementation"]
_JOB_ROLE_LIST = ["planner", "reviewer", "approval_recommender", "answer"]


def _wanted_jobs(context: StepContext) -> list[str]:
    return list(_JOB_ROLE_LIST) if context.choice("server_jobs", _SERVER_JOBS_QUESTION, default=False) else []


def _wanted_roles(context: StepContext, endpoint_id: str, jobs: list[str], row: dict[str, object] | None) -> list[str]:
    """The first server's roles: its worker roles, then the chosen jobs."""
    workers, vision = _worker_roles(context, endpoint_id, "worker_roles", row)
    return [*workers, *jobs, *vision]


_WORKER_ROLE_WORDS = {"implementation": "changes code (always included)", "test": "writes tests", "documentation": "writes documentation",
                      "refactor": "restructures code without changing what it does", "verification": "runs a check and reports the result",
                      "bounded_repair": "repairs a failed task within a limited scope"}


def _offered_workers(tier: str = CAUTIOUS["capability_tier"]) -> list[str]:
    """The worker roles a server added by setup can be qualified for: those its capability tier is high enough for (never vision, which needs a server that reads pictures)."""
    short = {role for role, _need in tier_shortfalls(tier, list(_WORKER_ROLES))}
    return [role for role in _WORKER_ROLES if role not in short]


def _tier_given(context: StepContext, key: str) -> str:
    """The capability tier chosen for the server whose worker roles ``key`` names (``worker_roles`` or ``worker_roles_<n>``); basic when none was asked."""
    given = context.explicit("capability_tier" + key[len("worker_roles"):])
    text = str(given).strip().lower() if given is not None else CAUTIOUS["capability_tier"]
    return text if text in TIER_NAMES else CAUTIOUS["capability_tier"]


def _worker_roles(context: StepContext, endpoint_id: str, key: str, row: dict[str, object] | None) -> tuple[list[str], list[str]]:
    """``(worker roles, [vision] or [])`` for one server.  A server already declared keeps the ones it has unless an answer names others (setup never changes them);
    a new one takes the answer, and by default every role it can be qualified for."""
    given = context.explicit(key)
    if given is None and row is not None:
        declared = row.get("model_roles")
        have = declared if isinstance(declared, list) else []
        return [role for role in _WORKER_ROLES if role == "implementation" or role in have], [role for role in have if role == "vision"]
    tier = _tier_given(context, key)
    if given is None:
        given = ", ".join(_offered_workers(tier)) if context.from_file else _ask_worker_roles(context, endpoint_id, key)
    chosen = [item.strip() for item in str(given).lower().split(",") if item.strip()]
    unknown = [item for item in chosen if item not in _WORKER_ROLES]
    if unknown:
        raise WizardError(f"The worker roles for {clean(endpoint_id)!r} name {', '.join(map(clean, unknown))}, which setup cannot give a server. Use any of "
                          f"{', '.join(_offered_workers(tier))} (implementation is always included), separated by commas. Nothing was changed.")
    short = tier_shortfalls(tier, chosen)
    if row is None and short:
        names = ", ".join(role for role, _need in short)
        need = short[0][1]
        root = _controller_root(context)
        raise WizardError(f"Setup adds {clean(endpoint_id)!r} with capability tier {tier}, so it cannot take {names}, which needs tier {need}. "
                          f"Leave it out. After setup, if the server can do that work, run `{tier_command(endpoint_id, need, root)}`, then "
                          f"`{command_start(root)}setup endpoint add-roles {clean(endpoint_id)} --role {short[0][0]} --plan`. Nothing was changed.")
    return [role for role in _WORKER_ROLES if role == "implementation" or role in chosen], []


def _listed(names: Sequence[str]) -> str:
    return f"{', '.join(names[:-1])} and {names[-1]}" if len(names) > 1 else "".join(names)


def _ask_worker_roles(context: StepContext, endpoint_id: str, key: str) -> str:
    """The numbered question: which worker roles a new server takes.  The answer is kept as the comma list an answers file would give."""
    name = clean(endpoint_id)
    tier = _tier_given(context, key)
    offered = _offered_workers(tier)
    others = [role for role in offered if role != "implementation"]
    context.say("")
    context.say(f"Worker roles for the model server {name}")
    context.say("-" * 40)
    context.say("A worker role is a kind of task. A model server is given only tasks of the roles it has, and each role is qualified with the server, which takes longer.")
    for role in offered:
        context.say(f"  {role}: {_WORKER_ROLE_WORDS.get(role, 'worker tasks of this kind')}")
    if "bounded_repair" not in offered:
        context.say(f"bounded_repair is not offered here. It needs capability tier advanced, and you chose tier {tier} for this server.")
    context.say("")
    context.say(f"Which worker roles should {name} take?")
    context.say(f"  1) Every worker role it can be qualified for at tier {tier}. It takes {_listed(offered)}. (default)")
    context.say(f"  2) Implementation only. It is given no tasks of the roles {_listed(others)}.")
    context.say("  3) Choose one role at a time. Implementation is always included, and you answer yes or no for each other role.")
    while True:
        reply = _ask_once(context, "worker_pick", "Type the number of your choice", "1")
        if reply in ("1", "2", "3"):
            break
        context.say("Please type a number from 1 to 3.")
    if reply == "1":
        chosen = offered
    elif reply == "2":
        chosen = ["implementation"]
    else:
        chosen = ["implementation"]
        for role in others:
            if context.choice(f"{key}_{role}", f"Also give {name} the {role} role?", default=False):
                chosen.append(role)
            context.given.pop(f"{key}_{role}", None)
    context.given[key] = ", ".join(chosen)
    return str(context.given[key])


def _uncovered_words(rows: list[dict[str, object]], root: str | None = None) -> str:
    """After the servers are declared: the worker roles no declared server has and what happens to their tasks, and the repair-task sentence when no
    server's tier is high enough.  Only what ``setup endpoint list`` reported (``rows``) is said; an empty string when there is nothing to say."""
    listed = [row for row in rows if isinstance(row.get("model_roles"), list)]
    if not listed:
        return ""
    first = next((row for row in listed if row.get("primary") is True), listed[0])
    endpoint_id = clean(first.get("endpoint_id"))
    words: list[str] = []
    uncovered = [role for role in _WORKER_ROLES if role != "bounded_repair" and not any(role in row["model_roles"] for row in listed)]
    if uncovered:
        flags = " ".join(f"--role {role}" for role in uncovered)
        words.append(f"No model server has the worker role{'s' if len(uncovered) > 1 else ''} {_listed(uncovered)}. A task of such a role waits, READY, and the other "
                     f"ready tasks start without it, until a server has the role. After setup, add it with `{command_start(root)}setup endpoint add-roles {endpoint_id} {flags} --plan`.")
    if all(is_known_tier(row.get("capability_tier")) for row in listed) and all(tier_shortfalls(row.get("capability_tier"), ["bounded_repair"]) for row in listed):
        words.append(repair_wait_words(endpoint_id, root))
    return " ".join(words)


def _roles_differ(row: dict[str, object], endpoint_id: str, wanted: list[str]) -> str:
    """Plain words, with the exact command, when an existing server's roles are not the chosen ones, else an empty string."""
    declared = row.get("model_roles")
    if declared == wanted:
        return ""
    have = ", ".join(map(clean, declared)) if isinstance(declared, list) else "unknown"
    command = f"forgecommand setup endpoint roles {endpoint_id} " + " ".join(f"--role {role}" for role in wanted) + " --plan"
    return (f"The model server {endpoint_id!r} already exists with the roles {have}, not the roles you chose ({', '.join(wanted)}). To change its roles, run: {command} "
            "(read the plan, then run it again with --confirm and its digest), then run this setup again; or change the answer to use another endpoint id.")


def _show_removal(context: StepContext, plan: dict[str, object]) -> None:
    context.say("Nothing has been changed yet. Retiring keeps the entry in config/controller.json, marked retired, and deletes nothing:")
    context.say("Changes to config/controller.json")
    entry = plan.get("removing")
    if isinstance(entry, dict):
        context.say(f"  - endpoint  {clean(entry.get('endpoint_id'))}")
        context.say(f"      address   {clean(entry.get('url'))}")
        context.say(f"      model     {clean(entry.get('served_model_id'))}")
    for line in plan.get("checked") if isinstance(plan.get("checked"), list) else []:
        context.say(f"  checked: {clean(line)}")
    for line in plan.get("kept_history") if isinstance(plan.get("kept_history"), list) else []:
        context.say(f"  {clean(line)}")
    if isinstance(plan.get("network_policy"), str):
        context.say(f"  {clean(plan['network_policy'])}")


def _retire(context: StepContext, endpoint_id: str) -> None:
    """Plan, show, confirm with the digest.  A refusal is shown in plain words and the wizard goes on; nothing is ever retired without the person's yes."""
    args = ["setup", "endpoint", "remove", endpoint_id]
    outcome = context.read_json([*args, "--plan"])
    data = outcome.data
    digest = data.get("digest") if isinstance(data, dict) else None
    if outcome.code != PLAN_EXIT_CODE or not isinstance(data, dict) or data.get("status") != "PLAN" or not isinstance(digest, str):
        context.say(_not_retired(endpoint_id, _refusal_words(outcome, "The command did not give a removal plan, so nothing was changed.")))
        return
    _show_removal(context, data)
    if not context.confirm_plan(f"Retire {endpoint_id!r}?"):
        context.say(_not_retired(endpoint_id, "You did not say yes."))
        return
    applied = context.apply_plan(args, digest)
    if applied.code == 0:
        context.offer(_RETIRED_PREFIX + endpoint_id, "yes")
        context.say(f"Retired {endpoint_id!r}.")
        return
    context.say(_not_retired(endpoint_id, _refusal_words(applied, "The command did not make the change, so nothing was changed.")))


_RETIRED_PREFIX = "retired_endpoint:"
_UPGRADE_CHANGE = "upgrade_server_change"


def _not_retired(endpoint_id: str, why: str) -> str:
    """One plain line: the server the person asked to retire was not retired, why, and how to do it in the wizard."""
    name = clean(endpoint_id)
    return (f"{name!r} was NOT retired and is still declared. {why} To retire it, fix what is named, then run setup again, choose change at the model server step "
            f"(or Repair) and say yes to \"Retire the model server {name!r}?\".")


def _declared_rows(context: StepContext) -> list[dict[str, object]]:
    rows, _why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
    return [row for row in rows or [] if isinstance(row.get("endpoint_id"), str) and not row.get("retired")]


def _offer_retirements(context: StepContext) -> None:
    """On a reinstall, or a change chosen during an Upgrade: list the model servers already declared and offer to retire each (its own plan and yes); the default is to keep it."""
    named = _declared_rows(context)
    if not named:
        return
    context.say("These model servers are already declared in the controller's configuration (an earlier attempt may have left them):")
    for row in named:
        context.say(f"  {clean(row.get('endpoint_id'))} at {clean(row.get('url'))}, serving {clean(row.get('served_model_id'))}")
    for row in named:
        endpoint_id = str(row["endpoint_id"])
        if context.choice(f"retire_{endpoint_id}", f"Retire the model server {endpoint_id!r}? It is kept unless you say yes.", default=False):
            _retire(context, endpoint_id)


def _new_server_name(context: StepContext, taken: set[str]) -> None:
    """Ask for the new server's name until it is usable and not one already declared or retired (a retired name can never be added again)."""
    while True:
        name = str(context.value("endpoint_id", f"{_NAME_PROMPT} (letters, digits, dots, dashes)",
                                 remembered=lambda before: before if ENDPOINT_ID.fullmatch(before) and before not in taken else None))
        if ENDPOINT_ID.fullmatch(name) and name not in taken:
            return
        context.say(f"{clean(name)[:80]!r} cannot be used. Use a name no other model server has ({', '.join(map(clean, sorted(taken)))}): lower-case letters, digits, dots and dashes, "
                    "starting with a letter or digit.")
        context.given.pop("endpoint_id", None)
        context.previous.pop("endpoint_id", None)


def _change_on_upgrade(context: StepContext) -> bool:
    """A change chosen during an Upgrade: retire what the person names (each with its own plan and yes), then add a new server only on a yes.  Returns True when a new
    server is to be declared in this step (the check runs again on the normal path)."""
    context.say(f"{'An Upgrade' if context.upgrading else 'This run'} changes a model server only here: each server you retire shows its own plan and asks for your yes, "
                "and a new server is added only after its plan and your yes.")
    _offer_retirements(context)
    if not context.choice("add_server", "Add a new model server in this step?", default=False):
        left = [clean(str(row["endpoint_id"])) for row in _declared_rows(context)]
        context.say(f"No new model server was added. Still declared: {', '.join(left) or 'none'}.")
        return False
    taken = {str(row.get("endpoint_id")) for row in (_rows(context, ["setup", "endpoint", "list"], "endpoints")[0] or [])}
    context.offer_for_attempt(_UPGRADE_CHANGE, "yes")
    context.given.pop("endpoint_id", None)
    context.previous.pop("endpoint_id", None)
    _new_server_name(context, taken)
    return True


def _change_server(context: StepContext) -> bool:
    """The person chose to change the declared model server: retire it (its own plan and yes), then ask for a new name, because a retired name can never be added again.
    Returns False when the old server was kept after all."""
    if context.upgrading or _resume_keeps(context):     # R19: a resumed run that kept the declared servers changes them the Upgrade way (no name to retire was given)
        return _change_on_upgrade(context)
    old = str(context.given.get("endpoint_id") or "")
    _retire(context, old)
    rows, _why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
    if rows is None or any(item.get("endpoint_id") == old for item in rows):
        context.say(f"{clean(old)!r} is still declared, so nothing is replaced. Choose keep to go on with it.")
        return False
    context.say(f"The name {clean(old)!r} is retired and cannot be used again, because stored records (qualification, reviews) still name it. Give the new server a new name.")
    context.clear_inputs()
    context.forget("endpoint_id")
    while True:
        name = str(context.value("endpoint_id", f"{_NAME_PROMPT} (letters, digits, dots, dashes)", default=None))
        if ENDPOINT_ID.fullmatch(name) and name != old:
            return True
        context.say(f"{clean(name)[:80]!r} cannot be used. Use a name other than {clean(old)!r}: lower-case letters, digits, dots and dashes, starting with a letter or digit.")
        context.given.pop("endpoint_id", None)
        context.previous.pop("endpoint_id", None)


_PLAIN_HTTP_WARNING = ("This server is on another machine, and this address uses http://, which is unencrypted: prompts and code sent to it cross your "
                       "network in clear text and anyone on that network could read them. ")
_HTTPS_ADVICE = ("An https:// address is available and recommended: type it instead (for example https://{literal}:8443/v1) and you will be asked how to trust "
                 "the server's certificate. To go on with http:// you must write a statement that you accept the risk.")
_PLAIN_ONLY_ADVICE = ("Servers added here are reached over plain http:// only in this release (the Fleet is written with one setting for all its servers), "
                      "so keep this one on a network you trust. To go on you must write a statement that you accept the risk.")


_BACK_HINT = "(type back to start this step again)"


def _server_problem(text: str) -> str | None:
    """The line to say when a server address cannot be read; None when it can."""
    try:
        _parse_server(text)
    except WizardError:
        return "Please type the address like http://192.168.1.20:8000/v1 or 192.168.1.20:8000."
    return None


def _server_target(context: StepContext, resolver: Resolver, suffix: str = "", *, plain_only: bool = False) -> tuple[str, str, str]:
    """The address of a model server as ``(scheme, accepted literal, stored URL)``: asked for (or read from the answers file), parsed, its literal accepted.
    ``plain_only`` refuses an ``https`` address before anything else (extra servers: the Fleet and its qualification use plain HTTP only, FC-41.1g R3)."""
    if f"server{suffix}" not in context.given:
        context.say(_SERVER_HINT)
        if _in_kubernetes(context):
            context.say(_KUBERNETES_SERVER_HINT)
        elif _in_container(context):
            context.say(_CONTAINER_SERVER_HINT)
        if not suffix:
            context.say(_BACK_HINT)
    reply = context.checked_value(f"server{suffix}", _SERVER_PROMPT, _server_problem)
    scheme, host, port, path = _parse_server(str(reply))
    if plain_only and scheme == "https":
        raise WizardError("An https:// address cannot be used for an extra model server yet. The Fleet is written with one encryption setting for all its servers and its "
                          "qualification connects over plain http://, so a server that needs https:// would fail it. Nothing was changed. Give the server's http:// "
                          "address on your own network, or add this one later when per-server encryption is supported.")
    literal = _accepted_literal(context, host, resolver, suffix)
    url, url_note = normalise_server_url(_stored_url(scheme, literal, port, path))
    if url_note:
        context.say(url_note)
    return scheme, literal, url


def _plan_args(context: StepContext, endpoint_id: str, url: str, scheme: str, literal: str, limits: list[str], roles: list[str], suffix: str = "", *,
               plain_only: bool = False) -> list[str]:
    """The ``setup endpoint add`` arguments for one server (without ``--plan``): its limits, its roles, and for a server on another machine its trust or its plain-HTTP statement."""
    defaults = {"--max-risk": CAUTIOUS["max_risk"], "--slots": str(CAUTIOUS["slots"]), "--tier": CAUTIOUS["capability_tier"]}
    given_limits = [word for index in range(0, len(limits) - 1, 2) if defaults.get(limits[index]) != limits[index + 1] for word in limits[index:index + 2]]
    args = ["setup", "endpoint", "add", endpoint_id, "--url", url, *given_limits]
    for role in roles[1:]:
        args += ["--role", role]
    if literal not in THIS_MACHINE and scheme == "https":
        args += _trust_flags(context)
    elif literal not in THIS_MACHINE:
        context.say(_PLAIN_HTTP_WARNING + (_PLAIN_ONLY_ADVICE if plain_only else _HTTPS_ADVICE.format(literal=literal)))
        statement = str(context.value(f"plain_http_statement{suffix}", "Your statement (Enter accepts the suggested one)", default=DEFAULT_STATEMENT))
        args += ["--private-target", literal, "--plain-http-statement", statement]
    return args


def _plan_server(context: StepContext, args: list[str], url: str, suffix: str = "") -> tuple[list[str], str]:
    """Plan the endpoint (``--plan``, which writes nothing), choose the served model when the server lists several, show exactly what would change, and return the
    arguments and the plan's digest.  Nothing is applied here: the caller asks for the yes."""
    outcome = context.read_json([*args, "--plan"])
    offered = _offered_models(outcome)
    if offered:
        args = [*args, "--served-model-id", _choose_model(context, offered, suffix)]
        outcome = context.read_json([*args, "--plan"])
    data = outcome.data
    digest = data.get("digest") if isinstance(data, dict) else None
    if outcome.code != PLAN_EXIT_CODE or not isinstance(data, dict) or data.get("status") != "PLAN" or not isinstance(digest, str):
        words = _refusal_words(outcome, "The command did not give a plan, so nothing was changed.")
        error = data.get("error") if isinstance(data, dict) else None
        if isinstance(error, dict) and error.get("code") == "SETUP_ENDPOINT_UNREACHABLE":
            raise WizardError(f"The model server at {url} did not answer, so nothing was changed. {words} Start the server and choose retry, or change the answer to give a new address.")
        raise WizardError(words)
    _show_plan(context, data)
    _show_certificate(context, data)
    context.given[f"accepted_url{suffix}"] = url
    return args, digest


def _given_url(context: StepContext, resolver: Resolver, declared: str) -> tuple[str | None, str | None]:
    """The address a resumed or answers-file run would declare, worked out without a prompt or a word: ``(url, None)``, ``(None, None)`` when no address was given,
    or ``(None, why)`` when it cannot be read or accepted.  A name counts only through ``accepted_address``, or the one usable answer the resolver gives."""
    given = context.explicit("server")
    if given is None:
        return None, None
    try:
        scheme, host, port, path = _parse_server(str(given))
    except WizardError as error:
        return None, str(error)
    own = _normalised(host)
    if own is not None:
        literal = str(own)
        if not is_offerable(literal):
            return None, f"{literal} is a {classify_address(literal)} address, and a model server may only be this machine or an address on a private network."
    else:
        accepted = context.explicit("accepted_address")
        offered = {str(_normalised(item)) for item in resolver(host) if is_offerable(item)}
        declared_host = urlsplit(declared).hostname
        accepted_literal = _normalised(str(accepted if accepted is not None else declared_host or ""))   # no accepted address: the declared host counts only if the name points to it
        if accepted_literal is None or str(accepted_literal) not in offered:
            return None, f"The name {clean(host)[:80]} has no accepted address among the ones it points to, so the address you gave cannot be checked."
        literal = str(accepted_literal)
    url, _note = normalise_server_url(_stored_url(scheme, literal, port, path))
    return url, None


def _upgrade_kept(context: StepContext) -> tuple[list[str] | None, str]:
    """On an Upgrade with model servers already declared: their names (kept as they are), else ``(None, why)`` when the list cannot be read or an answers file names one that is not declared.
    An empty list means nothing is declared, and the normal declare path runs."""
    rows, why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
    if rows is None:
        return None, why
    names = [str(row["endpoint_id"]) for row in rows if isinstance(row.get("endpoint_id"), str) and not row.get("retired")]
    wanted = context.explicit("endpoint_id")
    if names and wanted is not None and str(wanted) not in names:
        return None, (f"The answers file names the model server {clean(str(wanted))[:80]!r}, but this install declares {', '.join(map(clean, names))}. An Upgrade keeps the declared "
                      "model servers and adds none. Nothing was changed. Remove endpoint_id from the answers file or name a declared server.")
    return names, ""


def _kept_words(context: StepContext, kept: list[str]) -> str:
    """What an Upgrade keeps, said before anything is asked: how to change it at a terminal, and each retirement an answers file asked for, named as not done."""
    who = "Upgrade keeps" if context.upgrading else "This run keeps"     # R19: a resumed run keeps them too, read from the controller
    words = f"{who} the declared model server{'s' if len(kept) > 1 else ''} as {'they are' if len(kept) > 1 else 'it is'}: {', '.join(map(clean, kept))}."
    if context.at_terminal:
        return words + " Choose change to retire or replace one in this step: each change shows its plan and asks for your yes."
    asked = [name for name in kept if context.given_in_file(context.step.name, f"retire_{name}") is True]
    for name in asked:
        words += (f" The answers file says retire_{clean(name)}, but an Upgrade from an answers file retires nothing: {clean(name)!r} was NOT retired. To retire it, run "
                  f"setup at a terminal, choose change at this step and say yes to \"Retire the model server {clean(name)!r}?\", or run "
                  f"`forgecommand setup endpoint remove {clean(name)} --plan` and confirm its digest.")
    return words


def _resume_keeps(context: StepContext) -> bool:
    """R19: a resumed run whose earlier answers name no model server (an Upgrade keeps the declared ones without asking a name) keeps what the controller declares,
    as the Upgrade did; it never asks for a name, where Enter would declare another server."""
    return (context.resuming and context.given.get("endpoint_id") is None and context.previous.get("endpoint_id") is None
            and context.explicit("endpoint_id") is None)


def _upgrade_keeps(context: StepContext) -> bool:
    """True while this Upgrade (or a resumed run whose earlier answers name no server) keeps the declared servers: no change to them was chosen in this run."""
    return (context.upgrading or _resume_keeps(context)) and not context.offered(_UPGRADE_CHANGE)


def _address_key(url: str) -> tuple[str, str, int | None, str]:
    """Scheme, host, port and path of a server address, with a trailing ``/v1`` or ``/`` dropped: two addresses with the same key are the same server."""
    parts = urlsplit(url)
    path = parts.path.rstrip("/")
    path = path[:-3] if path.endswith("/v1") else path
    try:
        port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
    except ValueError:
        port = None
    return parts.scheme.lower(), (parts.hostname or "").lower(), port, path.rstrip("/")


def _refuse_same_address(context: StepContext, endpoint_id: str, url: str) -> None:
    """A new server at an address another declared server already has is the same server: name it, offer to retire it first (its own plan and yes), else refuse."""
    same = next((row for row in _declared_rows(context) if row.get("endpoint_id") != endpoint_id and _address_key(str(row.get("url"))) == _address_key(url)), None)
    if same is None:
        return
    old = clean(str(same["endpoint_id"]))
    context.say(f"The address {clean(url)} is already declared as the model server {old!r} (at {clean(same.get('url'))}). It is the same server: the same scheme, host and "
                "port, and a /v1 or / at the end does not make it another one.")
    if context.choice(f"retire_{old}", f"Retire the model server {old!r} first, so {clean(endpoint_id)!r} takes its address? It is kept unless you say yes.", default=False):
        _retire(context, old)
        if all(row.get("endpoint_id") != same["endpoint_id"] for row in _declared_rows(context)):
            return
    raise WizardError(f"Nothing was changed: {clean(endpoint_id)!r} was not added, because {old!r} already declares this address. To use it, choose keep at this step (or give "
                      f"{old!r} as the name). If the model on it changed, record that with `forgecommand model change --endpoint {old}` (for example --actor alice --reason reviewed). "
                      f"To replace it, retire {old!r} first (say yes to \"Retire the model server {old!r}?\"), then add the new server.")


_IDENTITY_WORDS = ("Added. A running controller reads the file again before it starts new work. The model's identity (the program that serves it, its build and "
                   "configuration) is recorded as unspecified: setup does not guess it, so nothing yet confirms which model answers at this address. "
                   "Record it with `forgecommand model change --endpoint {name}` (for example --actor alice --reason reviewed), which reads it from the server and shows a plan first.")


_SERVICE_RULE = ("A model server on this machine must be run by one systemd service (a system unit, or a unit of your own user): qualification reads its restarts and memory "
                 "from the service manager. A server started in a terminal, with `docker run -d` or by Compose is refused.")


def _service_refusal(context: StepContext, url: str) -> str | None:
    """USE-06: why no one systemd service can be named for the server at ``url`` on this machine, or None (it is one, it is not on this machine, or the check is not
    made here: in a container, or without the seam).  The same lookup the qualification step makes, so this step never passes a server qualification would refuse."""
    from .setup_endpoint import LOOPBACK_HOSTS
    from .worker.service_lookup import SERVICE_COMMAND, START_AS_SERVICE, LookupRefused
    seam = context.model_service
    parts = urlsplit(url)
    if seam is None or parts.hostname not in LOOPBACK_HOSTS or _in_container(context) or _in_kubernetes(context):
        return None
    try:
        seam.find(parts.hostname or "", parts.port or (443 if parts.scheme == "https" else 80))
    except LookupRefused as exc:
        words = clean(" ".join(str(exc.reason).split()))[:700]
        return words if SERVICE_COMMAND in words else f"{words} {START_AS_SERVICE}"
    except ValueError:
        return None
    return None


def _ensure_service(context: StepContext, endpoint_id: str, url: str) -> bool:
    """USE-06: refuse a server on this machine that no systemd service runs, before anything is declared, or write and start its user unit on the person's yes.
    False when there was nothing to do; True when the unit was started here and the service is now found."""
    from . import setup_endpoint as se
    from .worker.service_lookup import SERVICE_COMMAND
    refused = _service_refusal(context, url)
    if refused is None:
        return False
    context.say(f"No systemd service runs the model server at {url}: {refused}")
    context.say(_SERVICE_RULE)
    next_words = (f"Nothing was changed. Next: stop the server and start it again as a service, for example `{SERVICE_COMMAND}` (<command> is the line you start it with), "
                  "then choose R to retry; or retry and let setup write the unit.")
    if not context.choice("write_model_service", "Setup can write a user service unit that runs the model server, and start it. Write one?", default=False):
        raise WizardError(f"The model server at {url} is not run by a systemd service. {next_words}")
    seam = context.model_service
    command = _ask_once(context, "server_command", "The command that starts the model server, with the program's full path (the line you ran in the terminal)", None)
    try:
        plan = se.plan_model_unit(endpoint_id, command, seam.target)
    except se.ModelUnitRefused as exc:
        raise WizardError(str(exc)) from None
    replacing = " It replaces the unit setup wrote there before, which is unchanged." if plan["state"] == "ours" else ""
    context.say(f"Setup would write this unit to {plan['path']}.{replacing}")
    context.say(str(plan["text"]).rstrip("\n"))
    context.say(f"Then it runs `systemctl --user daemon-reload` and `systemctl --user enable --now {plan['name']}`. Stop the server you started yourself first: it holds the port.")
    try:
        if not context.confirm_each("Write this unit and start the service?", "confirm_model_service", verb="write and start it"):
            raise WizardError(f"You did not say yes, so no unit was written. {next_words}")
        se.start_model_unit(plan, seam.target)
    except se.ModelUnitRefused as exc:
        raise WizardError(str(exc)) from None
    finally:
        context.withdraw_confirmation()
    still = _service_refusal(context, url)
    if still is not None:
        raise WizardError(f"The service {plan['name']} was started, but setup cannot see it serving the model server at {url} yet: {still} "
                          "A server can take a while to load its model. When it answers, choose R to retry; the unit is kept and not written again.")
    context.say(f"The user service {plan['name']} runs the model server now.")
    return True


def _server_step(resolver: Resolver) -> Step:
    def check(context: StepContext) -> FactResult:
        if _upgrade_keeps(context):
            kept, why = _upgrade_kept(context)
            if kept is None:
                return FactResult(False, why)
            if kept:
                return FactResult(True, _kept_words(context, kept))
        endpoint_id = _endpoint_id(context, DEFAULT_ENDPOINT_ID)
        jobs = _wanted_jobs(context)
        rows, why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
        if rows is None:
            return FactResult(False, why)
        row = next((item for item in rows if item.get("endpoint_id") == endpoint_id), None)
        if row is None:
            return FactResult(False, f"No model server called {endpoint_id!r} is declared in the controller's configuration yet.")
        url = str(row.get("url"))
        accepted = context.given.get("accepted_url")
        if accepted is not None and accepted != url:
            return FactResult(False, f"The model server {endpoint_id!r} is declared at {url}, not at the address you accepted ({accepted}).")
        if accepted is None:
            expected, why = _given_url(context, resolver, url)
            if why is not None:
                return FactResult(False, why)
            if expected is not None and expected != url:
                return FactResult(False, f"The model server {endpoint_id!r} is declared at {url}, but the address you gave is {expected}.")
        wanted = _wanted_roles(context, endpoint_id, jobs, row)
        different = _roles_differ(row, endpoint_id, wanted)
        if different:
            return FactResult(False, different)
        refused = _service_refusal(context, url)
        if refused is not None:
            return FactResult(False, f"The model server {endpoint_id!r} is declared at {url}, but no systemd service runs it: {refused}")
        return FactResult(True, f"The model server {endpoint_id!r} is declared at {url} ({_where(url)}), with the roles {', '.join(wanted)}.")

    def act(context: StepContext) -> None:
        if _upgrade_keeps(context):
            kept, why = _upgrade_kept(context)
            if kept is None:
                raise WizardError(why)
            if kept:
                context.say(f"{_kept_words(context, kept)} Nothing was changed.")
                return
        endpoint_id = _endpoint_id(context, DEFAULT_ENDPOINT_ID)
        _show_names(context, endpoint_id)
        if not context.offered(_UPGRADE_CHANGE):          # a change chosen during an Upgrade has offered them already
            _offer_retirements(context)
        existing, _why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
        row = next((item for item in existing or [] if item.get("endpoint_id") == endpoint_id), None)
        if row is not None:
            different = _roles_differ(row, endpoint_id, _wanted_roles(context, endpoint_id, _wanted_jobs(context), row))
            if different:
                raise WizardError(different)
        scheme, literal, url = _server_target(context, resolver)
        if row is not None and str(row.get("url")) != url:
            raise WizardError(f"The model server {clean(endpoint_id)!r} is already declared at {clean(row.get('url'))}, but the address you gave is {url}. Nothing was changed. "
                              f"To replace it, run this wizard again and say yes to \"Retire the model server {clean(endpoint_id)!r}?\" (in an answers file, set retire_{clean(endpoint_id)} "
                              "to true), then give the new server a new name, because a retired name cannot be used again. To keep it, give its current address "
                              "or choose another name for the new server.")
        if _ensure_service(context, endpoint_id, url) and row is not None:
            return                                          # declared already; only its service was missing, and it runs now
        if row is None:
            _refuse_same_address(context, endpoint_id, url)
        limits = _server_limits(context, url)
        args = _plan_args(context, endpoint_id, url, scheme, literal, limits, _wanted_roles(context, endpoint_id, _wanted_jobs(context), row))
        args, digest = _plan_server(context, args, url)
        if not context.confirm_plan("Add this model server?"):
            raise WizardError("You did not say yes, so nothing was changed.")
        applied = context.apply_plan(args, digest)
        if applied.code != 0:
            raise WizardError(_refusal_words(applied, "The command did not make the change, so nothing was changed."))
        context.offer(f"{_ENTERED_PREFIX}{endpoint_id}", "yes")
        context.say(_IDENTITY_WORDS.format(name=clean(endpoint_id)))

    return Step(name="model-server", title="A model server is declared", phase=MODELS_PHASE, check=check, act=act, keep_or_change=("server",), change=_change_server)


_CONTEXT_PROMPT = "Context window in tokens (for example 65536): see your model server's settings or its /v1/models answer"
_OUTPUT_PROMPT = "Most tokens in one reply (for example 8192): see your model server's settings or its /v1/models answer"
_DEVELOPER_PROMPT = "Does the server accept the developer message role (yes or no)? See its model card; if unsure, answer no, which tells the agent tool not to use that role"


def _whole_number(value: object, what: str) -> int:
    if isinstance(value, bool):
        raise WizardError(f"The {what} must be a whole number of tokens, for example 65536. Nothing was changed.")
    try:
        number = int(str(value).strip().replace("_", ""))
    except ValueError:
        raise WizardError(f"The {what} must be a whole number of tokens, for example 65536. Read it from the model server's own settings. Nothing was changed.") from None
    if number < 1:
        raise WizardError(f"The {what} must be above zero. Read it from the model server's own settings. Nothing was changed.")
    return number


def _number_problem(text: str) -> str | None:
    """The line to say when a token count is not a whole number of at least 1; None when it is."""
    try:
        _whole_number(text, "number")
    except WizardError:
        return "Please type a whole number of tokens, for example 65536."
    return None


_ROLE_ACCEPTED_WORDS = "The server accepts the developer message role, so the agent tool may use it."
_ROLE_REFUSED_WORDS = "The server does not accept the developer message role, so the agent tool will not use it."
_ROLE_UNSURE_WORDS = ("The developer message role is a kind of instruction message some servers accept beside the system message. "
                      "The test could not decide; if unsure answer no, which is always safe.")


def _developer_role_reply(context: StepContext, url: str, suffix: str) -> str:
    """An explicit answer wins; otherwise test the server with one tiny request and say the result; ask only when the test cannot decide."""
    if context.explicit(f"developer_role{suffix}") is None:
        outcome = context.read_json(["setup", "endpoint", "probe-role", "--url", url])
        data = outcome.data
        result = data.get("result") if isinstance(data, dict) else None
        if result in ("yes", "no"):
            context.say(_ROLE_ACCEPTED_WORDS if result == "yes" else _ROLE_REFUSED_WORDS)
            return result
        context.say(_ROLE_UNSURE_WORDS)
    return context.typed_word(f"developer_role{suffix}", _DEVELOPER_PROMPT, ("yes", "no", "y", "n", "true", "false").__contains__, "yes or no").strip().lower()


def _server_limits(context: StepContext, url: str, suffix: str = "") -> list[str]:
    """Ask for the server's limits (never guessed) and refuse a context window the implementation job cannot use, before anything is written."""
    window = _whole_number(context.checked_value(f"context_capacity{suffix}", _CONTEXT_PROMPT, _number_problem), "context window")
    if window < IMPLEMENTATION_MINIMUM_CONTEXT:
        raise WizardError(f"A context window of {window} is smaller than the {IMPLEMENTATION_MINIMUM_CONTEXT} the implementation job needs, so setup could never finish with this server. "
                          f"Nothing was changed. Restart the server with a context window of at least {IMPLEMENTATION_MINIMUM_CONTEXT} and give the new size, or use a different server.")
    output = _whole_number(context.checked_value(f"output_limit{suffix}", _OUTPUT_PROMPT, _number_problem), "output limit")
    reply = _developer_role_reply(context, url, suffix)
    if reply not in ("yes", "no", "y", "n", "true", "false"):
        raise WizardError("Answer yes or no: whether the server accepts the developer message role. Look on the server's model card, and if you are unsure answer no, which tells the agent tool not to use that role; a wrong yes can make replies fail. Nothing was changed.")
    risk = _asked_or_default(context, f"max_risk{suffix}", _RISK_PROMPT, CAUTIOUS["max_risk"], lambda word: word.upper() in RISK_NAMES, "LOW, MEDIUM, HIGH or CRITICAL").upper()
    if risk not in RISK_NAMES:
        raise WizardError(f"{clean(risk)[:40]!r} is not a risk level. The max risk is the riskiest request this server may take. Use LOW, MEDIUM, HIGH or CRITICAL. Nothing was changed.")
    slots_text = _asked_or_default(context, f"slots{suffix}", _SLOTS_PROMPT, str(CAUTIOUS["slots"]), lambda word: _slots_problem(word) is None, "a whole number from 1 up")
    if _slots_problem(slots_text) is not None:
        raise WizardError(f"{clean(slots_text)[:40]!r} cannot be used as the slots. Give a whole number from 1 up: how many requests at once the controller sends this server, "
                          "which the model server itself must allow. Nothing was changed.")
    if context.at_terminal and context.explicit(f"capability_tier{suffix}") is None:
        for line in _TIER_WORDS:
            context.say(line)
    tier = _asked_or_default(context, f"capability_tier{suffix}", _TIER_PROMPT, CAUTIOUS["capability_tier"], lambda word: word.lower() in TIER_NAMES, "basic, standard or advanced").lower()
    if tier not in TIER_NAMES:
        raise WizardError(f"{clean(tier)[:40]!r} is not a capability tier. Use basic, standard or advanced. The tier is your own statement of what the model can do. Nothing was changed.")
    return ["--context-capacity", str(window), "--max-output-tokens", str(output), "--developer-role", "yes" if reply in ("yes", "y", "true") else "no",
            "--max-risk", risk, "--slots", str(int(slots_text.strip())), "--tier", tier]


_RISK_PROMPT = ("Max risk: the riskiest request this model server may take (LOW, MEDIUM, HIGH or CRITICAL). Requests default to MEDIUM, so a server left at LOW "
                "holds them until another server or a higher max risk exists")
_SLOTS_PROMPT = "Slots: how many requests at once the controller sends this server (a whole number from 1 up). The model server itself must allow that many requests at once"
_TIER_PROMPT = "Capability tier"
_TIER_WORDS = ("", "Capability tier of this model server. The tier is your own statement of what the model can do; qualification does not test it.",
               "  basic: routine implementation, tests and docs",
               "  standard: analysis, diagnosis, planning and review",
               "  advanced: bounded repair and complex implementation")


def _slots_problem(text: str) -> str | None:
    """The line to say when ``text`` is not a whole number of at least 1; None when it is."""
    try:
        number = int(text.strip())
    except ValueError:
        return "Please type a whole number from 1 up, for example 1."
    return None if number >= 1 else "Please type a whole number from 1 up, for example 1."


def _asked_or_default(context: StepContext, key: str, prompt: str, default: str, is_valid: Callable[[str], bool], allowed: str) -> str:
    """One limit question: the default when an answers file leaves it out (so older files keep working), else asked at a terminal or read from the file."""
    if context.from_file and context.explicit(key) is None:
        return default
    return context.typed_word(key, prompt, lambda word: is_valid(word.strip()), allowed, default=default).strip()


def _endpoint_default(context: StepContext) -> tuple[str | None, str]:
    rows, why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
    if rows is None:
        return None, why
    if not rows:
        return None, "No model server is declared yet; the step before this one declares it."
    return _single(rows, "endpoint_id") or "", ""


def _add_connection(context: StepContext, connection_id: str, command: list[str], *, answer_key: str = "confirm_connection") -> CommandOutcome:
    """Add a model connection.  At a terminal the command asks its own y/N.  From an answers file only ``"<answer_key>": "<the exact id>"`` confirms it
    (FC-HEADLESS-CONFIRM; ``confirm_connection@<server>`` for an extra model server, P4-10): the command then runs with ``--yes`` and the reason
    "confirmed by answers file"; anything else changes nothing."""
    if not context.from_file:
        return context.passthrough(command)
    context.confirm_named(answer_key, [connection_id], what=f"adding the model connection {connection_id!r}")
    try:
        return context.run_answers_confirmed(command, connection_id)
    finally:
        context.withdraw_confirmation()


_EDIT_FIELDS = {"label": "--label", "model": "--model", "effort": "--effort"}


def _change_connection(context: StepContext) -> bool:
    """Edit the model connection inside setup with `models edit`, which shows the change and asks y/N itself.  True when the step should check it again.
    A connection is never removed here: removal is refused while a job list uses it and its name stays in stored records."""
    endpoint_id = _endpoint_id(context, _endpoint_default(context)[0] or None, entered=True)
    return _edit_connection(context, _existing_connection(context, endpoint_id))


def _connection_row(context: StepContext, connection_id: str) -> dict[str, object] | None:
    rows, _why = _rows(context, ["models", "list"], "connections")
    return next((row for row in rows or [] if row.get("id") == connection_id), None)


def _effort_levels(row: dict[str, object]) -> tuple[str, ...]:
    """The effort levels the connection's own kind offers, from the tables the add path uses (empty: it has no such setting)."""
    spec = _BUILTIN_HOSTED_APIS.get(str(row.get("api"))) if row.get("kind") == "hosted-api" else _TOOL_KINDS.get(str(row.get("kind")))
    return tuple(spec.efforts) if spec is not None else ()


def _ask_new_value(context: StepContext, field: str, current: str, levels: tuple[str, ...]) -> str:
    """The new value of one field, with the current one as the default.  An effort is picked from the kind's own levels, by number or name."""
    key = f"connection_value_{field}"
    if field != "effort" or not levels:
        words = f"The new {field}" + (" (none removes it)" if field == "effort" else "")
        return str(context.value(key, words, default=current or None)).strip()
    names = ["none", *levels]
    while True:
        context.say("The effort levels of this kind of connection (none removes it):")
        for number, name in enumerate(names, 1):
            context.say(f"  {number}) {name}")
        numbers = [str(number) for number in range(1, len(names) + 1)]
        reply = str(context.value(key, "The new effort (its number or name)", default=current, remembered=_one_of([*names, *numbers]))).strip().lower()
        if reply.isdigit() and 1 <= int(reply) <= len(names):
            return names[int(reply) - 1]
        if reply in names:
            return reply
        context.say(f"{clean(reply)[:40]!r} is not one of them.")
        context.forget(key)


def _edit_connection(context: StepContext, connection_id: str, *, clear: bool = True) -> bool:
    """Change at any connection step: edit one field of the connection with `models edit` (its own y/N), or nothing.  True when the step should check it again."""
    row = _connection_row(context, connection_id)
    levels = _effort_levels(row) if row is not None else ()
    fields = [field for field in _EDIT_FIELDS if field != "effort" or row is None or levels]
    offered = {"label": "its label", "model": "its model name", "effort": "its effort"}
    context.say(f"The connection {clean(connection_id)!r} can be edited here: {', '.join(offered[field] for field in fields)}, or nothing, which keeps it as it is. "
                "It is not removed here, and its name stays in stored records.")
    if clear:
        context.clear_inputs()
    choices = f"{', '.join(fields)}, or nothing"
    while True:
        field = str(context.value("connection_field", f"What to edit: {choices}", default="nothing", remembered=_one_of([*fields, "nothing"]))).strip().lower()
        if field in fields or field == "nothing":
            break
        context.say(f"Please type {choices}.")
        context.forget("connection_field")
    if field == "nothing":
        context.given.pop("connection_field", None)
        context.say(f"Nothing was changed: {clean(connection_id)!r} is kept as it is.")
        return False
    current = str((row or {}).get(field) or ("none" if field == "effort" and row is not None else ""))
    value = _ask_new_value(context, field, current, levels)
    context.given.pop("connection_field", None)
    context.given.pop(f"connection_value_{field}", None)
    if current and value == current:
        context.say(f"Nothing was changed: the {field} is already {clean(current)!r}.")
        return False
    outcome = context.passthrough(["models", "edit", connection_id, _EDIT_FIELDS[field], value])
    if outcome.code != 0:
        context.say(_refusal_words(outcome, "The connection was not edited, so it is kept as it was."))
        return False
    return True


def _connection_step() -> Step:
    def check(context: StepContext) -> FactResult:
        default, why = _endpoint_default(context)
        if default is None:
            return FactResult(False, why)
        endpoint_id = _endpoint_id(context, default or None, entered=True)
        connection_id = _existing_connection(context, endpoint_id)
        rows, why = _rows(context, ["models", "list"], "connections")
        if rows is None:
            return FactResult(False, why)
        row = next((item for item in rows if item.get("id") == connection_id), None)
        if row is None:
            return FactResult(False, f"No model connection called {connection_id!r} exists yet.")
        if row.get("kind") != "local-model" or row.get("endpoint_id") != endpoint_id:
            return FactResult(False, f"A connection called {connection_id!r} exists, but it is not a local model on the server {endpoint_id!r}. Change the answer to use another name.")
        tested = context.read_json(["models", "test", connection_id])
        result = tested.data
        if tested.code != 0 or not isinstance(result, dict) or result.get("ok") is not True:
            return FactResult(False, f"The connection {connection_id!r} exists but its test did not pass: " + _refusal_words(tested, str(result.get("words")) if isinstance(result, dict) else "no readable answer."))
        return FactResult(True, f"The connection {connection_id!r} uses the model server {endpoint_id!r} and its test passed.")

    def act(context: StepContext) -> None:
        endpoint_id = _endpoint_id(context, _endpoint_default(context)[0] or None, entered=True)
        connection_id = _existing_connection(context, endpoint_id)
        outcome = _add_connection(context, connection_id, ["models", "add", connection_id, "--kind", "local-model", "--endpoint", endpoint_id])
        if outcome.code != 0:
            raise _command_failed(context, outcome, "add the connection", "choose retry or change the answer")

    return Step(name="model-connection", title="The server you just entered is a model connection that passes its test", phase=MODELS_PHASE, check=check, act=act, keep_or_change=("connection_id",),
                change=_change_connection)


_NO_JOBS = "This server does Fleet worker tasks only; the controller's own jobs fall back to a person."


def _jobs_of(context: StepContext, connection_id: str) -> tuple[list[str] | None, str]:
    """The jobs a connection can take: for a local model only those whose Fleet role its server declares (else every job)."""
    rows, why = _rows(context, ["models", "list"], "connections")
    if rows is None:
        return None, why
    row = next((item for item in rows if item.get("id") == connection_id), None)
    if row is None or row.get("kind") != "local-model" or not row.get("endpoint_id"):
        return list(JOB_NAMES), ""
    endpoints, why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
    if endpoints is None:
        return None, why
    found = next((item for item in endpoints if item.get("endpoint_id") == row.get("endpoint_id")), None)
    roles = found.get("model_roles") if isinstance(found, dict) else None
    if not isinstance(roles, list):
        return None, f"The roles of the model server {row.get('endpoint_id')!r} could not be read."
    return [job for job in JOB_NAMES if _JOB_ROLES[job] in roles], ""


def _jobs_missing(context: StepContext, connection_id: str) -> tuple[list[str] | None, dict[str, list[str]], str]:
    rows, why = _rows(context, ["jobs", "show"], "jobs")
    if rows is None:
        return None, {}, why
    wanted, why = _jobs_of(context, connection_id)
    if wanted is None:
        return None, {}, why
    lists: dict[str, list[str]] = {}
    for row in rows:
        entries = row.get("entries")
        lists[str(row.get("job"))] = [str(item.get("connection_id")) for item in entries if isinstance(item, dict)] if isinstance(entries, list) else []
    return [job for job in wanted if connection_id not in lists.get(job, [])], lists, ""


def _server_connections(context: StepContext) -> tuple[list[str], str]:
    """Several servers declared in this run: each server's own model connection, in server order (the first server first), read live; ``([], why)`` fails closed."""
    servers, why = _fleet_servers(context)
    if not servers:
        return [], why
    rows, why = _rows(context, ["models", "list"], "connections")
    if rows is None:
        return [], why
    found: list[str] = []
    for server in servers:
        own = [str(row.get("id")) for row in rows if row.get("kind") == "local-model" and row.get("endpoint_id") == server]
        if not own:
            return [], f"The model server {clean(server)!r} has no model connection yet, so its jobs cannot be assigned. Run the model connection step again, then choose retry."
        found.extend(name for name in own if name not in found)
    return found, ""


def _keep_jobs(context: StepContext) -> bool:
    """No command changes a job list's entries to something else here: the jobs a server can do follow its declared roles."""
    context.say("The job lists are kept as they are: the jobs a model server can do follow the roles it declares, and setup does not change those roles here. "
                "To give a job to another model server, add that server at the model-server step.")
    return False


_keep_jobs.keep_only = True  # type: ignore[attr-defined]  # Change only says why it is kept (setup_wizard._keep_or_change)


_JOBS_WORDS = ("After you choose, the wizard asks about each job that connection's model server declares, one job at a time. Leaving the connection "
               "out of a job's list is the default. A change to a list shows what changes and asks its own yes.")

_LEFT_OUT = "left_out_"       # a step answer, ``left_out_<job>``: the comma list of connection ids the person left out of that job's list
_LATER_WORDS = "`forgecommand jobs assign` changes that later."


def _left_out(context: StepContext, job: str) -> list[str]:
    held = context.given.get(_LEFT_OUT + job)
    return held.split(",") if isinstance(held, str) and held else []


def _leave_out(context: StepContext, job: str, connection_id: str) -> None:
    context.given[_LEFT_OUT + job] = ",".join(dict.fromkeys([*_left_out(context, job), connection_id]))


def _in_order(names: Sequence[str]) -> str:
    return ", then ".join(map(clean, names))


def _kind_words(row: dict[str, object] | None) -> str:
    """What a job list entry is, in plain words, from its ``models list`` row."""
    if row is None:
        return "not a model connection now"
    if row.get("kind") == "local-model":
        return f"a local model on the model server {clean(row.get('endpoint_id'))}"
    if row.get("kind") == "hosted-api":
        return "a cloud model, called through a provider's model API"
    return "a cloud model, run through an agent command-line tool"


_JOB_TITLES = {"planner": "Planner", "reviewer": "Reviewer", "approval_recommender": "Approval advice", "answerer": "Answerer"}      # as `jobs` shows them


def _job_title(job: str) -> str:
    return _JOB_TITLES.get(job, job)


def _job_heading(context: StepContext, number: int, total: int, job: str) -> None:
    context.say("")
    context.say(f"Job {number} of {total}: {_job_title(job)}")
    context.say("-" * 40)


def _job_details(context: StepContext, job: str, connection_id: str, current: list[str]) -> None:
    rows, why = _rows(context, ["models", "list"], "connections")
    if rows is None:
        raise WizardError(why)
    found = {str(row.get("id")): row for row in rows}
    context.say("")
    if current:
        context.say(f"The {_job_title(job)} list now, in the order tried:")
        for number, name in enumerate(current, 1):
            context.say(f"  {number}. {clean(name)}: {_kind_words(found.get(name))}")
    else:
        context.say(f"The {_job_title(job)} list is empty now.")
    context.say(f"To place: {clean(connection_id)}, {_kind_words(found.get(connection_id))}.")


def _yes_and_no(context: StepContext, job: str, current: list[str], wanted: list[str], unfinished: str = "") -> None:
    """The two lines directly before `jobs assign` asks its own y/N."""
    removed = [name for name in current if name not in wanted]
    gone = f"; {', '.join(map(clean, removed))} {'is' if len(removed) == 1 else 'are'} removed" if removed else ""
    context.say(f"Yes: the {_job_title(job)} list becomes {_in_order(wanted)}{gone}.")
    context.say(f"No: {_job_title(job)} keeps {_in_order(current) if current else 'an empty list'} unchanged{unfinished}.")


def _ask_place(context: StepContext, job: str, connection_id: str, current: list[str]) -> list[str] | None:
    """The numbered question for one job: the new list, or None to leave the connection out (the default).  Only choices that differ and fit are offered."""
    name = clean(connection_id)
    title = _job_title(job)
    room = len(current) < MAX_LIST
    options: list[tuple[str, list[str] | None]] = [(f"Leave {name} out of {title}. The list stays {'as it is' if current else 'empty'}.", None)]
    if current and room:
        options.append((f"Add {name} as the fallback, after the current entries. The list becomes {_in_order([*current, name])}.", [*current, connection_id]))
    if current:
        others = ", ".join(map(clean, current))
        options.append((f"Use only {name}. {others} {'is' if len(current) == 1 else 'are'} removed from the list.", [connection_id]))
    else:
        options.append((f"Use only {name} for {title}. It becomes the only entry.", [connection_id]))
    if current and room:
        options.append((f"Put {name} first, then the current entries. The list becomes {_in_order([name, *current])}.", [connection_id, *current]))
    context.say("")
    if not room:
        context.say(f"The list already holds {MAX_LIST} connections, the most it can, so none can be added.")
    context.say(f"Where should {name} go in the {title} list?")
    for number, (words, _wanted) in enumerate(options, 1):
        context.say(f"  {number}) {words}" + (" (default)" if number == 1 else ""))
    while True:
        reply = _ask_once(context, "job_place", "Type the number of your choice", "1")
        if reply.isdigit() and 1 <= int(reply) <= len(options):
            return options[int(reply) - 1][1]
        context.say(f"Please type a number from 1 to {len(options)}.")


def _jobs_step() -> Step:
    recalled: weakref.WeakSet[StepContext] = weakref.WeakSet()

    def recall(context: StepContext) -> None:
        """--resume: the jobs left out in the earlier run stay left out.  Read once per run of the step, so that ``back`` asks about them again."""
        if context in recalled:
            return
        recalled.add(context)
        for job in JOB_NAMES:
            before = context.previous.get(_LEFT_OUT + job)
            if isinstance(before, str):
                context.given.setdefault(_LEFT_OUT + job, before)

    def connections(context: StepContext) -> list[str] | FactResult:
        """The connections whose jobs this step assigns: each server's own when several are declared (no pick question), else the one the person chooses."""
        several, why = _server_connections(context)
        if several:
            return several
        if why:
            return FactResult(False, why)
        rows, why = _rows(context, ["models", "list"], "connections")
        if rows is None:
            return FactResult(False, why)
        servers = _declared_rows(context)
        order = [str(row["endpoint_id"]) for row in sorted(servers, key=lambda row: row.get("primary") is not True)]       # the primary (the Fleet's first server) first
        local = sorted((row for row in rows if row.get("kind") == "local-model" and str(row.get("endpoint_id")) in order),
                       key=lambda row: order.index(str(row.get("endpoint_id"))))
        names = [str(row.get("id")) for row in local]
        if not names:
            return FactResult(False, "No model connection to a declared model server exists yet; the step before this one adds it.")
        given = context.explicit("connection_id")
        if given is not None and str(given) in names:
            return [str(given)]
        if given is not None and context.from_file:
            return FactResult(False, f"{clean(str(given))[:80]!r} is not a local model connection of a declared model server ({', '.join(names)}). Nothing was changed.")
        context.given.pop("connection_id", None)        # an earlier answer that is no longer offered (an agent program or a retired server's connection) is asked again
        if len(names) == 1:
            return names
        if context.at_terminal and "connection_id" not in context.given:
            context.say(_JOBS_WORDS)
        try:                                                                            # only picks the default: unread or no active Fleet keeps the primary first
            active, _why = _fleet_is_active(context)
            member = _fleet_memberships(context) if active else {}
        except WizardError:
            active, member = None, {}
        serving = {server for server, fleets in member.items() if active in fleets}
        local.sort(key=lambda row: str(row.get("endpoint_id")) not in serving)           # stable: the primary stays first within each group
        names = [str(row.get("id")) for row in local]
        labels = {str(row.get("id")): f"model server {clean(str(row.get('endpoint_id')))}" + ("; in the active Fleet" if str(row.get("endpoint_id")) in serving else "")
                  for row in local}
        return [_pick(context, "connection_id", "Which local model connection should be added to the job lists?", names, labels, default=names[0])]

    def check(context: StepContext) -> FactResult:
        recall(context)
        chosen = connections(context)
        if isinstance(chosen, FactResult):
            return chosen
        lacking: list[str] = []
        done: list[str] = []
        for name in chosen:
            missing, _lists, why = _jobs_missing(context, name)
            if missing is None:
                return FactResult(False, why)
            left = [job for job in missing if name in _left_out(context, job)]
            open_jobs = [job for job in missing if job not in left]
            if open_jobs:
                lacking.append(f"{name!r} is not yet in the list for: {', '.join(open_jobs)}.")
                continue
            wanted, _why = _jobs_of(context, name)
            if not wanted:
                done.append(_NO_JOBS)
            elif not left:
                done.append(f"{name!r} is in the list of every job it can do ({', '.join(wanted)}).")
            else:
                held = [job for job in wanted if job not in left]
                done.append((f"{name!r} is in the list for: {', '.join(held)}. " if held else "") + f"{name!r} was left out of: {', '.join(left)}, as you chose. {_LATER_WORDS}")
        lacking.extend(_deferred_waiting(context))
        if lacking:
            return FactResult(False, " ".join(lacking))
        return FactResult(True, " ".join(dict.fromkeys(done)))

    def act(context: StepContext) -> None:
        chosen = connections(context)
        if isinstance(chosen, FactResult):
            raise WizardError(chosen.reason)
        failed: list[str] = []
        if context.from_file:       # FC-HEADLESS-CONFIRM: the file must name every connection this step will assign, before anything is changed
            assigning: list[str] = []
            for name in chosen:
                missing, _lists, why = _jobs_missing(context, name)
                if missing is None:
                    raise WizardError(why)
                if missing:
                    assigning.append(name)
            context.confirm_named("confirm_assignment", assigning, what="assigning the model connection to its jobs" if len(assigning) < 2 else "assigning these model connections to their jobs", many=True)
        try:
            pairs: list[tuple[str, str]] = []
            for name in chosen:
                missing, _lists, why = _jobs_missing(context, name)
                if missing is None:
                    raise WizardError(why)
                pairs.extend((name, job) for job in missing if name not in _left_out(context, job))
            waiting = _deferred_to_add(context)
            total = len(pairs) + len(waiting)
            if context.at_terminal and total:
                context.say(f"Setup will ask about {total} job{'s, one at a time' if total != 1 else ''}.")
            numbers = itertools.count(1)

            def heading(job: str) -> None:
                _job_heading(context, next(numbers), total, job)
            _assign_jobs(context, chosen, pairs, heading, failed)
            _assign_deferred(context, waiting, heading, failed)
        finally:
            context.withdraw_confirmation()
        if failed:
            raise WizardError(" ".join(failed) + " Each command's own reason is shown above. A local model is used for a job only "
                              "after it is qualified for that job in a Fleet, so a refusal that says so is settled by the Fleet steps, not by trying again here.")

    def _assign_jobs(context: StepContext, chosen: list[str], pairs: list[tuple[str, str]], heading: Callable[[str], None], failed: list[str]) -> None:
        refused: dict[str, list[str]] = {}
        for name, job in pairs:
            lists, why = _entry_ids(context)
            if lists is None:
                raise WizardError(why)
            current = lists.get(job, [])
            heading(job)
            if context.at_terminal:
                _job_details(context, job, name, current)
                picked = _ask_place(context, job, name, current)
                if picked is None:
                    _leave_out(context, job, name)
                    context.say(f"{_job_title(job)}: {clean(name)} is left out. {_LATER_WORDS}")
                    continue
                wanted = picked
                _yes_and_no(context, job, current, wanted)
            else:
                wanted = [*current, name]       # `jobs assign` sets the whole list, so the entries already there are kept and this one is added last
                if len(wanted) > MAX_LIST:
                    refused.setdefault(name, []).append(f"{job} (its list already holds five connections)")
                    continue
            command = ["jobs", "assign", job, *wanted]
            outcome = context.run_answers_confirmed(command, name) if context.from_file else context.passthrough(command)
            if outcome.code != 0:
                refused.setdefault(name, []).append(job)
                continue
            if not context.at_terminal:
                continue
            after, why = _entry_ids(context)
            if after is None:
                raise WizardError(why)
            if after.get(job, []) == current:       # the command's own question was answered no
                _leave_out(context, job, name)
                context.say(f"{_job_title(job)}: the list is unchanged, so {clean(name)} counts as left out. {_LATER_WORDS}")
                continue
            for removed in current:
                if removed not in wanted and removed in chosen:     # the person's "use only" took another of this step's connections out
                    _leave_out(context, job, removed)
        failed.extend(f"{name!r} was not assigned to: {', '.join(refused[name])}." for name in chosen if name in refused)

    return Step(name="model-jobs", title="The model connection is in the list of each job its server does", phase=FLEET_PHASE, check=check, act=act, keep_or_change=("server_jobs",),
                change=_keep_jobs)


def local_model_steps(resolver: Resolver | None = None) -> tuple[Step, ...]:
    """The local model steps.  ``resolver`` turns a machine name into addresses (tests pass a fake; the default is the system's resolver)."""
    return (_server_step(resolver or system_resolver), _connection_step(), _jobs_step())


# ----------------------------------------------------------------------------- the optional hosted API steps

HOSTED_APIS = tuple(_BUILTIN_HOSTED_APIS)      # the choices of `models add --api`, from the same table the parser reads
DEFAULT_KEY_NAME = "hosted-1"
DEFAULT_HOSTED_ID = "hosted-1"
CLOUD_KEY = "cloud_model"                      # the answers-file key of the one choice; "none", "agent" (a program the person is signed in to) or "api" (a provider's model API and its key)
CLOUD_PATHS = ("none", "agent", "api")
_CLOUD_QUESTION = "Also use a cloud model for planning and review? (The jobs are planning, review, approval advice and answering questions. A local-only setup needs none of this.)"
def _cloud_labels() -> tuple[str, str, str]:
    """The three plain choices.  The example program and the providers come from the adapter tables, never from a list written here."""
    kinds = [kind for kind, info in _TOOL_KINDS.items() if info.isolated]
    example = f" (for example {_TOOL_KINDS[kinds[0]].program.capitalize()})" if kinds else ""
    providers = ", ".join(spec.guided_label for spec in _BUILTIN_HOSTED_APIS.values() if spec.guided_label)
    return ("No, local models only",
            f"An agent program you are signed in to{example}",
            "A cloud provider's model API, paid with an API key" + (f" ({providers})" if providers else ""))


_SKIPPED = "Skipped by your choice: no cloud model is being connected for this (nothing here is needed for a local-only setup)."
_LEAVE_WORD = "none"                           # typed at the first question of a step of the cloud path: leave the path, nothing changed by that step
_GRANT_WORDS = "Every repository stays off for cloud connections until you grant it: on the Admin page, or with `forgecommand repo cloud grant`."


class _LeftPath(Exception):
    """The person typed ``none`` at the first question of a step of the cloud path: the path is left and the step changes nothing."""


def _ask_cloud_path(context: StepContext, default: str) -> str:
    context.say(_CLOUD_QUESTION)
    for number, label in enumerate(_cloud_labels(), 1):
        context.say(f"  {number}) {label}")
    while True:
        reply = _ask_once(context, "cloud_model_reply", "Your choice (1, 2 or 3)", str(CLOUD_PATHS.index(default) + 1)).lower()
        if reply.isdigit() and 1 <= int(reply) <= len(CLOUD_PATHS):
            return CLOUD_PATHS[int(reply) - 1]
        if reply in CLOUD_PATHS:
            return reply
        context.say("Please type 1, 2 or 3.")


def _cloud_path(context: StepContext) -> str:
    """Which cloud path the person chose: asked once per run, by number; an answers file gives ``cloud_model`` (the old ``hosted: true`` still means ``api``)."""
    legacy = context.given_in_file(context.step.name, "hosted") is True or context.given_in_file("cloud-on", "hosted") is True
    return context.word_choice(CLOUD_KEY, CLOUD_PATHS, lambda default: _ask_cloud_path(context, default), default="api" if legacy else "none", also_from="cloud-on")


def _leaving(context: StepContext, reply: str, key: str) -> None:
    """At the first question of a step of the cloud path: ``none`` leaves the path.  Nothing is changed by this step, and the later steps of the path pass."""
    if reply.strip().lower() == _LEAVE_WORD:
        context.given.pop(key, None)
        context.change_shared_word(CLOUD_KEY, "none")
        raise _LeftPath


def _optional(name: str, title: str, check: Callable[[StepContext], FactResult], act: Callable[[StepContext], None], *, never: bool = False,
              keep_or_change: tuple[str, ...] = (), change: Callable[[StepContext], bool] | None = None, paths: tuple[str, ...] = ("agent", "api")) -> Step:
    """A step of the cloud path.  It runs only when the person chose one of ``paths``; otherwise it passes, saying so."""
    def gated_check(context: StepContext) -> FactResult:
        try:
            return check(context) if _cloud_path(context) in paths else FactResult(True, _SKIPPED, nothing_found=True)
        except _LeftPath:
            return FactResult(True, _SKIPPED, nothing_found=True)

    def gated_act(context: StepContext) -> None:
        try:
            if _cloud_path(context) not in paths:
                return
            act(context)
        except _LeftPath:
            return

    return Step(name=name, title=title + " (optional)", phase=MODELS_PHASE, check=gated_check, act=gated_act, never_in_answers=never,
                keep_or_change=keep_or_change, change=change)


def _cloud_step() -> Step:
    def check(context: StepContext) -> FactResult:
        outcome = context.read_json(["settings", "show"])
        data = outcome.data
        cloud = data.get("cloud") if isinstance(data, dict) else None
        state = cloud.get("state") if isinstance(cloud, dict) else None
        if outcome.code != 0 or not isinstance(state, str):
            return FactResult(False, _refusal_words(outcome, "`forgecommand settings show` did not give a readable answer, so cloud connections are treated as off."))
        if state == "on":
            return FactResult(True, "Cloud connections are on.")
        if state == "locked":
            return FactResult(False, "Cloud connections are locked off by the air-gapped lock. Removing the lock is your decision, made with `forgecommand settings set cloud.air_gapped_lock false`.")
        return FactResult(False, "Cloud connections are off, so nothing leaves this machine yet.")

    def act(context: StepContext) -> None:
        if check(context).reason.startswith("Cloud connections are locked"):
            raise WizardError("The air-gapped lock is on, so cloud connections cannot be turned on. Remove the lock yourself with `forgecommand settings set cloud.air_gapped_lock false` if you mean to, then retry.")
        context.say("Turning this on lets ForgeCommand send code and prompts away from this machine, to the cloud model's host, for the repositories you later allow. "
                    "It stays off for every repository until you grant it. You can turn it off again with `forgecommand settings set cloud.connections off`.")
        try:
            outcome = context.passthrough(["settings", "set", "cloud.connections", "on", "--reason", "turned on by the setup wizard to connect a cloud model"])
        except NeedsInteractive:
            raise NeedsInteractive("turning on cloud connections is done by you at a terminal (the command asks y/N itself and will not take a scripted yes).") from None
        if outcome.code != 0:
            raise _command_failed(context, outcome, "turn cloud connections on", "choose retry")

    return _optional("cloud-on", "Cloud connections are on for a cloud model", check, act, never=True)


def _api_choice(context: StepContext) -> str:
    """Which wire format the hosted API speaks.  A person picks by the table's plain label (only APIs with a ``guided_label`` are offered); an answers file may still name any table id.

    Asked once per run: the key step needs the host, so it asks first and the connection step reuses the answer.
    """
    known = context.explicit("api")
    if known is None and context.at_terminal:
        offered = {spec.guided_label: name for name, spec in _BUILTIN_HOSTED_APIS.items() if spec.guided_label}
        label = _pick(context, "provider", "Which kind of hosted API is it?", list(offered))
        context.given.pop("provider", None)
        context.previous["provider"] = label
        known = offered[label]
    api = str(known if known is not None else context.value("api", f"Which API it speaks ({', '.join(HOSTED_APIS)})"))
    if api not in HOSTED_APIS:
        context.given.pop("api", None)
        raise WizardError(f"{api[:40]!r} is not an API this release speaks. The choices are: {', '.join(HOSTED_APIS)}.")
    context.given["api"] = api
    context.set_name("api", api)
    return api


def _hosted_address(context: StepContext, api: str) -> tuple[str, str]:
    """The API's base address and the host name derived from it.  The table's address is the default; one the table does not let a person change is not asked."""
    spec = _BUILTIN_HOSTED_APIS[api]
    default = spec.default_base_url
    found = context.explicit("base_url")
    if default and not spec.guided_address_editable:
        if found is not None and found != default:
            context.given.pop("base_url", None)
            raise WizardError(f"This kind of hosted API is used only at {default}, so the address {found[:80]!r} cannot be used with it. Leave the address out, or choose another kind of API.")
        base_url = default
    elif found is not None:
        base_url = found
    elif default and not context.at_terminal:
        base_url = default
    else:
        base_url = str(context.value("base_url", "The API's https address, for example https://api.example.test/v1", default=default or None))
    context.given["base_url"] = base_url
    context.set_name("base_url", base_url)
    host = urlsplit(base_url).hostname or ""
    if not host:
        context.given.pop("base_url", None)
        raise WizardError(f"{base_url[:80]!r} is not an https address with a host name, for example https://api.example.test/v1. Nothing was changed.")
    given_host = context.explicit("host")
    if given_host is not None and given_host != host:
        raise WizardError(f"The host {given_host[:80]!r} does not match the address {base_url[:80]!r}, whose host is {host!r}. The key may be sent only to the address's own host, so leave the host out or make them agree.")
    context.given["host"] = host
    return base_url, host


def _key_inputs(context: StepContext) -> tuple[str, str]:
    name = str(context.value("key_name", f"A short name for the stored key (lowercase letters, digits, hyphens; type {_LEAVE_WORD} to leave this path)", default=DEFAULT_KEY_NAME))
    _leaving(context, name, "key_name")
    _base_url, host = _hosted_address(context, _api_choice(context))
    return name, host


def _key_step() -> Step:
    def check(context: StepContext) -> FactResult:
        name, host = _key_inputs(context)
        rows, why = _rows(context, ["secrets", "list"], "keys")
        if rows is None:
            return FactResult(False, why)
        row = next((item for item in rows if item.get("name") == name), None)
        if row is None:
            return FactResult(False, f"No stored key called {name!r} exists yet.")
        hosts = row.get("hosts")
        if not isinstance(hosts, list) or host not in hosts:
            return FactResult(False, f"A stored key called {name!r} exists, but it is not bound to {host}. Change the answer to use another name.")
        return FactResult(True, f"The stored key {name!r} exists and may be sent only to {host}.")

    def act(context: StepContext) -> None:
        name, host = _key_inputs(context)
        if context.from_file:
            raise NeedsInteractive(f"a key's value is typed at a hidden prompt at a terminal and never read from a file; an answers file can only name a key that is already stored, and {name!r} is not (bound to {host}).")
        context.say("The command will ask for the key's value at its own hidden prompt. The wizard never sees it, and it is never shown again. "
                    f"It will be stored encrypted and bound to {host}, the only host it may be sent to.")
        outcome = context.passthrough(["secrets", "add", name, "--source", "encrypted", "--host", host])
        if outcome.code != 0:
            raise _command_failed(context, outcome, "store the key", "choose retry or change the answer")

    return _optional("hosted-key", "The cloud provider's API key is stored", check, act, paths=("api",))


def _connection_inputs(context: StepContext) -> tuple[str, str, str, str, str]:
    connection_id = str(context.value("connection_id", f"A short name for this cloud provider connection (type {_LEAVE_WORD} to leave this path)", default=DEFAULT_HOSTED_ID))
    _leaving(context, connection_id, "connection_id")
    context.set_name("hosted_connection_id", connection_id)
    api = _api_choice(context)
    base_url, _host = _hosted_address(context, api)
    model = str(context.value("model", "The model name it is asked to use"))
    key = str(context.value("key_name", "The stored key to use", default=DEFAULT_KEY_NAME))
    return connection_id, api, base_url, model, key


def _hosted_connection_step() -> Step:
    def check(context: StepContext) -> FactResult:
        connection_id = str(context.value("connection_id", f"A short name for this cloud provider connection (type {_LEAVE_WORD} to leave this path)", default=DEFAULT_HOSTED_ID))
        _leaving(context, connection_id, "connection_id")
        rows, why = _rows(context, ["models", "list"], "connections")
        if rows is None:
            return FactResult(False, why)
        row = next((item for item in rows if item.get("id") == connection_id), None)
        if row is None:
            return FactResult(False, f"No model connection called {connection_id!r} exists yet.")
        if row.get("kind") != "hosted-api":
            return FactResult(False, f"A connection called {connection_id!r} exists, but it is not a hosted API. Change the answer to use another name.")
        tested = context.read_json(["models", "test", connection_id])
        result = tested.data
        if tested.code != 0 or not isinstance(result, dict) or result.get("ok") is not True:
            return FactResult(False, f"The connection {connection_id!r} exists but its test did not pass: " + _refusal_words(tested, str(result.get("words")) if isinstance(result, dict) else "no readable answer."))
        return FactResult(True, f"The hosted connection {connection_id!r} exists and its test passed.")

    def act(context: StepContext) -> None:
        connection_id, api, base_url, model, key = _connection_inputs(context)
        outcome = _add_connection(context, connection_id, ["models", "add", connection_id, "--kind", "hosted-api", "--api", api, "--base-url", base_url, "--model", model, "--key", key])
        if outcome.code != 0:
            raise _command_failed(context, outcome, "add the connection", "choose retry or change the answer")

    # The reason names only the connection's short name, never its address or key.  The change text names no secret either; the stored key is the step before this one.
    return _optional("hosted-connection", "The cloud provider's model API is a model connection that passes its test", check, act, keep_or_change=("connection_id",), paths=("api",),
                     change=lambda context: _edit_connection(context, str(context.given.get("connection_id") or DEFAULT_HOSTED_ID)))


def _cloud_jobs_step(name: str, title: str, path: str, name_key: str, default_id: str) -> Step:
    """The jobs step of a cloud path: which jobs use the connection, then ``jobs qualify`` and ``jobs assign`` (each asks its own y/N).  ``path`` is ``api`` or ``agent``."""
    agent = path == "agent"

    def inputs(context: StepContext) -> tuple[str, list[str], bool]:
        connection_id = context.explicit(name_key)
        if connection_id is None:
            try:
                connection_id = str(context.value("connection_id", "The connection to use for jobs", default=default_id))
            except NeedsInteractive:
                connection_id = default_id
        try:
            reply = str(context.value("jobs", f"Which jobs should it be used for? A comma list of {', '.join(JOB_NAMES)}, or leave empty for none", default="none"))
        except NeedsInteractive:
            reply = "none"
        words = [item for item in re.split(r"[,\s]+", reply.strip().lower()) if item]
        if words in ([], ["none"]):
            return connection_id, [], True
        unknown = [item for item in words if item not in JOB_NAMES]
        if unknown:
            context.given.pop("jobs", None)
            raise WizardError(f"{', '.join(repr(item[:40]) for item in unknown)} is not a job. The jobs are: {', '.join(JOB_NAMES)}. Nothing was changed.")
        first = True
        if agent:
            try:
                where = context.typed_word("position", "Put it first in each list (tried before your local model), or after (used only when the local model cannot)? Type first or after",
                                           ("first", "after").__contains__, "first or after", default="first").strip().lower()
            except NeedsInteractive:
                where = "first"
            if where not in ("first", "after"):
                context.given.pop("position", None)
                raise WizardError(f"{where[:40]!r} is not first or after. Nothing was changed.")
            first = where == "first"
        return connection_id, [job for job in JOB_NAMES if job in words], first

    def listed(context: StepContext) -> tuple[dict[str, list[dict[str, object]]] | None, str]:
        rows, why = _rows(context, ["jobs", "show"], "jobs")
        if rows is None:
            return None, why
        found: dict[str, list[dict[str, object]]] = {}
        for row in rows:
            entries = row.get("entries")
            found[str(row.get("job"))] = [item for item in entries if isinstance(item, dict)] if isinstance(entries, list) else []
        return found, ""

    def qualified(entries: list[dict[str, object]], connection_id: str) -> bool:
        return any(item.get("connection_id") == connection_id and item.get("state") == "QUALIFIED" for item in entries)

    def check(context: StepContext) -> FactResult:
        connection_id, chosen, _first = inputs(context)
        for job in JOB_NAMES:
            if job not in chosen and context.offered(_DEFERRED_JOB + job):
                context.offer(_DEFERRED_JOB + job, "")          # a job no longer chosen is not added later either
        if not chosen:
            return FactResult(True, "No job uses this connection yet. Add one later with `forgecommand jobs qualify` and `forgecommand jobs assign`, or on the Admin page. " + _GRANT_WORDS)
        lists, why = listed(context)
        if lists is None:
            return FactResult(False, why)
        waiting = [job for job in chosen if str(context.offered(_DEFERRED_JOB + job)).startswith(connection_id + "|")]
        lacking = [job for job in chosen if job not in waiting and not qualified(lists.get(job, []), connection_id)]
        if lacking:
            return FactResult(False, f"{connection_id!r} is not yet qualified and in the list for: {', '.join(lacking)}.")
        if waiting:
            listed_now = [job for job in chosen if job not in waiting]
            return FactResult(True, f"{connection_id!r} is qualified for: {', '.join(chosen)}." + (f" In the list now for: {', '.join(listed_now)}." if listed_now else "")
                              + f' It joins the list for {", ".join(waiting)} at the step "{_LIST_JOBS_TITLE}", after the Fleet steps; until then that list is unchanged. {_GRANT_WORDS}')
        return FactResult(True, f"{connection_id!r} is qualified and in the list for: {', '.join(chosen)}. {_GRANT_WORDS}")

    def act(context: StepContext) -> None:
        connection_id, chosen, first = inputs(context)
        lists, why = listed(context)
        if lists is None:
            raise WizardError(why)
        too_long = [job for job in chosen if len([item for item in lists.get(job, []) if item.get("connection_id") != connection_id]) + 1 > MAX_LIST]
        if too_long:
            raise WizardError(f"The list for {', '.join(too_long)} already holds {MAX_LIST} connections, so {connection_id!r} cannot be added. Nothing was changed. Remove one with `forgecommand jobs assign`, then choose retry.")
        if agent and chosen:
            context.say("Qualifying runs the program for a short test of each job, using the account it is signed in with. It sends no repository data. "
                        f"The list order: {connection_id!r} goes {'first, so it is tried before your local model' if first else 'after the entries already there, so your local model is tried first'}.")
        deferred: dict[str, str] = {}
        results = [assign_one(context, connection_id, job, lists.get(job, []), first, deferred) for job in chosen]      # every chosen job is tried; one plain line each
        for job, held in deferred.items():
            context.offer(_DEFERRED_JOB + job, held)
        for _job, line in results:
            context.say(line)
        failed = [job for job, line in results if line.startswith(f"{job}: not done")]
        if failed:
            raise WizardError(f"Not done for: {', '.join(failed)} (each reason is above). The jobs that passed are kept. Fix what is named, then choose retry.")

    def not_done(context: StepContext, job: str, outcome: CommandOutcome, what: str) -> tuple[str, str]:
        error = _command_failed(context, outcome, what, "choose retry")
        if isinstance(error, NeedsInteractive):
            raise error
        return job, f"{job}: not done: {error}"

    def assign_one(context: StepContext, connection_id: str, job: str, entries: list[dict[str, object]], first: bool, deferred: dict[str, str]) -> tuple[str, str]:
        """Qualify (when needed) and assign one job.  Entries of its list that cannot be used are shown with their reason and dropped unless the person says no."""
        kept: list[str] = []
        dropped: list[str] = []
        waiting: list[str] = []      # kept without a question: the Fleet steps later in this run make them usable again
        blocking = False             # an unusable entry the person kept: the command will not save this list
        for item in entries:
            other = str(item.get("connection_id"))
            if other == connection_id:
                continue
            if item.get("usable") is False:
                context.say(f"In the {job} list, {clean(other)!r} cannot be used: {clean(item.get('words') or item.get('state') or 'no reason given')}.")
                fate = _entry_fate(context, item)
                if fate == "later":
                    context.say(f'In the {job} list, {clean(other)!r} is kept: the steps "The model server is qualified for the Fleet" and "The qualified Fleet is activated" '
                                "later in this run qualify it again. It is not used until then.")
                    waiting.append(other)
                else:
                    gone = fate == "gone"
                    words = ("Nothing in this setup run can make it usable, so it is dropped unless you say no." if gone
                             else "It is kept unless you say yes. A list is saved only when every entry in it can be used, so keeping it leaves this list as it is.")
                    if context.choice(f"drop_{job}_{other}", f"Drop {clean(other)!r} from the {job} list? {words}", default=gone):
                        dropped.append(other)
                        continue
                    blocking = True
            kept.append(other)
        place = "first in" if first else "in"
        try:
            if not qualified(entries, connection_id):
                outcome = context.passthrough(["jobs", "qualify", connection_id, job])
                if outcome.code != 0:
                    return not_done(context, job, outcome, f"qualify {connection_id!r} for {job}")
            wanted = [connection_id, *kept] if first else [*kept, connection_id]
            unchanged = wanted == [str(item.get("connection_id")) for item in entries]       # already as wanted: nothing to assign, so no command is run
            if waiting and not blocking and not unchanged:
                deferred[job] = f"{connection_id}|{'first' if first else 'after'}|{','.join(dropped)}"
                return job, (f"{job}: qualified, not in the list yet: the list cannot be saved while {', '.join(map(clean, waiting))} waits for the Fleet steps, so it is unchanged; "
                             f'{connection_id!r} joins it at the step "{_LIST_JOBS_TITLE}", with its own yes.')
            if not unchanged:
                outcome = context.passthrough(["jobs", "assign", job, *wanted])
        except NeedsInteractive:
            raise NeedsInteractive("qualifying and assigning a job are confirmed by you at a terminal (each command names the host and asks y/N itself and will not take a scripted yes).") from None
        if not unchanged and outcome.code != 0:
            return not_done(context, job, outcome, f"put {connection_id!r} {place} the {job} list")
        rest = ", ".join(map(clean, kept))
        where = ("is first in the list" + (f", then {rest}" if rest else "")) if first else (f"is in the list after {rest}" if rest else "is the only entry in the list")
        return job, f"{job}: done: {connection_id!r} {where}." + (f" Dropped: {', '.join(map(clean, dropped))}." if dropped else "")

    return _optional(name, title, check, act, paths=(path,))


# ----------------------------------------------------------------------------- entries of a job list that cannot be used now (R18)

_LIST_JOBS_TITLE = "The model connection is in the list of each job its server does"
_DEFERRED_JOB = "deferred_job:"              # offered to the job lists step: ``deferred_job:<job>`` is "connection|first or after|dropped ids"
_CHANGED_SINCE_QUALIFIED = "changed since it was qualified"        # the words the job qualification record gives for a changed model, effort or tool


def _entry_fate(context: StepContext, item: dict[str, object]) -> str:
    """What this run can do for a job list entry that cannot be used: ``later`` (the Fleet steps still to come make it usable again), ``gone`` (nothing here
    can: it is no connection any more, its model server is retired, or it is a cloud connection whose model or tool changed) or ``ask`` (anything else, and
    every case that is not certain)."""
    kind = item.get("kind")
    if kind == "unknown":
        return "gone"
    if kind != "local-model":
        return "gone" if item.get("cloud") is True and item.get("state") == "STALE_IDENTITY" and _CHANGED_SINCE_QUALIFIED in str(item.get("words")) else "ask"
    row = _connection_row(context, str(item.get("connection_id")))
    endpoint_id = str(row.get("endpoint_id")) if row is not None else ""
    if not endpoint_id:
        return "ask"
    listed = context.read_json(["setup", "endpoint", "list"])
    retired = listed.data.get("retired_endpoints") if isinstance(listed.data, dict) else None
    if context.offered(_RETIRED_PREFIX + endpoint_id) or any(isinstance(entry, dict) and entry.get("endpoint_id") == endpoint_id for entry in retired or []):
        return "gone"
    return "later" if _requalified_later(context, item, endpoint_id) else "ask"


def _requalified_later(context: StepContext, item: dict[str, object], endpoint_id: str) -> bool:
    """True only when it is certain this run still requalifies the entry: its one fault is a qualification recorded by another controller build, a person is at
    the terminal (an answers file never activates), the qualification, activation and job list steps are still to come, and the active Fleet holds both the
    first model server (the Fleet those steps are about) and this entry's server."""
    from .qualification_gate import QUALIFICATION_CONTROLLER_BUILD_MISMATCH, explain
    if item.get("state") != "STALE_IDENTITY" or explain(QUALIFICATION_CONTROLLER_BUILD_MISMATCH) not in str(item.get("words")):
        return False
    if not context.at_terminal or not {"qualification", "activation", "model-jobs"} <= set(context.later_steps()):
        return False
    try:
        active, why = _fleet_is_active(context)
        if why or not active:
            return False
        servers, why = _newest_version(context, str(active))
    except WizardError:
        return False
    rows, _why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
    first = next((str(row.get("endpoint_id")) for row in rows or [] if row.get("primary") is True), None)
    return not why and first in servers and endpoint_id in servers


def _deferred_jobs(context: StepContext) -> list[tuple[str, str, bool, list[str]]]:
    """``(job, connection, first, dropped)`` for every job list an earlier step of this run left for the job lists step."""
    found: list[tuple[str, str, bool, list[str]]] = []
    for job in JOB_NAMES:
        held = context.offered(_DEFERRED_JOB + job)
        if held:
            connection_id, where, dropped = held.split("|")
            found.append((job, connection_id, where == "first", [name for name in dropped.split(",") if name]))
    return found


def _entry_ids(context: StepContext) -> tuple[dict[str, list[str]] | None, str]:
    rows, why = _rows(context, ["jobs", "show"], "jobs")
    if rows is None:
        return None, why
    return {str(row.get("job")): [str(item.get("connection_id")) for item in row.get("entries") or [] if isinstance(item, dict)] for row in rows}, ""


def _deferred_waiting(context: StepContext) -> list[str]:
    """One line for each connection still waiting to join a list."""
    waiting = _deferred_jobs(context)
    if not waiting:
        return []
    lists, why = _entry_ids(context)
    if lists is None:
        return [why]
    return [f"{name!r} is qualified for {job} and waits to join its list." for job, name, _first, _dropped in waiting if name not in lists.get(job, [])]


def _deferred_to_add(context: StepContext) -> list[tuple[str, str, bool, list[str]]]:
    """The waiting entries of ``_deferred_jobs`` that are not in their list yet."""
    waiting = _deferred_jobs(context)
    if not waiting:
        return []
    lists, why = _entry_ids(context)
    if lists is None:
        raise WizardError(why)
    return [item for item in waiting if item[1] not in lists.get(item[0], [])]


def _assign_deferred(context: StepContext, waiting: list[tuple[str, str, bool, list[str]]], heading: Callable[[str], None], failed: list[str]) -> None:
    """After the Fleet steps: put each waiting connection into its list with `jobs assign` (its own y/N).  The list is read now; only entries the person
    already agreed to drop are left out."""
    for job, connection_id, first, dropped in waiting:
        lists, why = _entry_ids(context)
        if lists is None:
            raise WizardError(why)
        current = lists.get(job, [])
        others = [name for name in current if name not in dropped]
        wanted = [connection_id, *others] if first else [*others, connection_id]
        heading(job)
        if context.at_terminal:
            _job_details(context, job, connection_id, current)
            context.say(f"You already chose to put it {'first in this list' if first else 'after the entries already in this list'}.")
            context.say("")
        if len(wanted) > MAX_LIST:
            failed.append(f"{connection_id!r} was not added to the {job} list.")
            continue
        if context.at_terminal:
            _yes_and_no(context, job, current, wanted, f", and this step stays unfinished while {clean(connection_id)} waits to join")
        if context.passthrough(["jobs", "assign", job, *wanted]).code != 0:
            failed.append(f"{connection_id!r} was not added to the {job} list.")


def _hosted_jobs_step() -> Step:
    return _cloud_jobs_step("hosted-jobs", "The cloud provider's model API is qualified and used for the jobs you choose", "api", "hosted_connection_id", DEFAULT_HOSTED_ID)


def hosted_steps() -> tuple[Step, ...]:
    """The optional cloud provider steps (path 3): cloud on, the stored key, the connection, the jobs that use it.  Each passes, saying so, unless the person chose that path.
    The first step, cloud on, is shared with the agent program path (``assistant_steps``) and asks the one choice."""
    return (_cloud_step(), _key_step(), _hosted_connection_step(), _hosted_jobs_step())


# ----------------------------------------------------------------------------- the optional agent program steps (path 2)

ASSISTANT_DEFAULT_ID = "assistant-1"
ASSISTANT_NAME_KEY = "assistant_connection_id"


def assistant_kinds() -> list[str]:
    """The agent program kinds this path offers: those of the adapter table that can be run isolated, which is what the Admin "Connect an assistant" sheet offers for a job."""
    return [kind for kind, info in _TOOL_KINDS.items() if info.isolated]


def _assistant_kind(context: StepContext) -> str:
    kinds = assistant_kinds()
    if context.explicit("agent_kind") is None and context.at_terminal:
        context.say(f"Which agent program? (type {_LEAVE_WORD} to leave this path)")
        for number, kind in enumerate(kinds, 1):
            context.say(f"  {number}) {kind} (runs the {_TOOL_KINDS[kind].program} program)")
    reply = context.typed_word("agent_kind", "Type its number", lambda word: word == _LEAVE_WORD or word in kinds or (word.isdigit() and 1 <= int(word) <= len(kinds)),
                               f"a number from 1 to {len(kinds)}", default="1" if context.at_terminal else None,
                               remembered=lambda before: _number_of(kinds, before)).strip()
    _leaving(context, reply, "agent_kind")
    chosen = kinds[int(reply) - 1] if reply.isdigit() and 1 <= int(reply) <= len(kinds) else reply
    if chosen not in kinds:
        context.given.pop("agent_kind", None)
        raise WizardError(f"{reply[:40]!r} is not one of the agent programs ({', '.join(kinds)}). Pick one by its number. Nothing was changed.")
    context.given["agent_kind"] = chosen
    return chosen


def _agent_model(context: StepContext, kind: str) -> str:
    """The model id as the program spells it, checked here with the rule `models add` applies (``canonical_connection``) and asked again in place."""
    prompt = "The model id as the program spells it (for example example-model-id)"
    while True:
        model = str(context.value("model", prompt)).strip()
        try:
            canonical_connection({"id": "check", "kind": kind, "model": model})
        except ConnectionInvalid as exc:
            context.given.pop("model", None)
            if not context.at_terminal:
                raise WizardError(clean(exc)) from None
            context.say(clean(exc).removesuffix(" Nothing was changed.") + " Please try again.")
            continue
        return model


def _assistant_inputs(context: StepContext) -> tuple[str, str, str, str, str | None]:
    kind = _assistant_kind(context)
    connection_id = str(context.value("connection_id", "A short name for this connection", default=ASSISTANT_DEFAULT_ID))
    context.set_name(ASSISTANT_NAME_KEY, connection_id)
    program = _TOOL_KINDS[kind].program
    found = shutil.which(program, path=context.environment.get("PATH"))
    context.say_once(f"Found {program} at {found}." if found else f"No program called {program} was found on the PATH; give its full path.")
    executable = str(context.value("executable", "The program to run, as a full path", default=found))
    path = Path(executable)
    if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
        context.given.pop("executable", None)
        raise WizardError(f"{executable[:80]!r} is not the full path of a program that can be run. Nothing was changed.")
    model = _agent_model(context, kind)
    efforts = _TOOL_KINDS[kind].efforts
    effort: str | None = None
    if efforts:
        try:
            reply = context.typed_word("effort", f"The reasoning effort ({', '.join(efforts)}, or none)", (*efforts, "none").__contains__,
                                       f"{', '.join(efforts)} or none", default="none").strip().lower()
        except NeedsInteractive:
            reply = "none"
        if reply != "none" and reply not in efforts:
            context.given.pop("effort", None)
            raise WizardError(f"{reply[:40]!r} is not an effort this kind of program offers ({', '.join(efforts)}). Nothing was changed.")
        effort = None if reply == "none" else reply
    return kind, connection_id, executable, model, effort


_ASSISTANT_EDITED = "assistant_edited:"


_ASSISTANT_JOBS_TITLE = "The agent program is qualified and used for the jobs you choose"


def _show_assistants(context: StepContext, found: list[dict[str, object]]) -> list[str]:
    """One line for each agent program connection, where jobs are chosen, and why a connection cannot be removed.  Returns the ones no job list uses
    (none when the lists cannot be read: nothing is offered for removal on a guess)."""
    jobs, _why = _rows(context, ["jobs", "show"], "jobs")
    uses: dict[str, list[str]] = {}
    for row in found:
        name = str(row["id"])
        uses[name] = [str(job.get("job")) for job in jobs or [] if isinstance(job.get("entries"), list)
                      and any(isinstance(item, dict) and item.get("connection_id") == name for item in job["entries"])]
        context.say(f"Found: {clean(name)}, {clean(row.get('kind'))}, model {clean(row.get('model') or 'not set')}, effort {clean(row.get('effort') or 'none')}, "
                    f"used by {', '.join(uses[name]) if uses[name] else 'no job'}.")
    context.say(f'The jobs a connection does are chosen in the next step, "{_ASSISTANT_JOBS_TITLE}".')
    if jobs is None:
        context.say("Remove is not offered: the job lists could not be read.")
        return []
    used = [f"{clean(name)} (used by {', '.join(found_in)})" for name, found_in in uses.items() if found_in]
    if used:
        context.say(f"Remove is not offered for {', '.join(used)}: a connection a job list uses is not removed. Take it out of the list first with "
                    "`forgecommand jobs assign` (it sets a job's whole list) or on the Admin page.")
    return [name for name, found_in in uses.items() if not found_in]


def _remove_assistant(context: StepContext, removable: list[str]) -> None:
    """`models remove` for a connection no job list uses: the command asks its own y/N.  "nothing" leaves every connection."""
    target = removable[0]
    if len(removable) > 1:
        target = _pick(context, "remove_connection", "Which connection should be removed? (no job list uses these)", [*removable, "nothing"], default="nothing")
    context.forget("remove_connection")
    context.forget("agent_existing")          # removing is never the default of a later question
    if target == "nothing":
        return
    context.forget("connection_id")
    outcome = context.passthrough(["models", "remove", target])
    if outcome.code != 0:
        context.say(_refusal_words(outcome, "The connection was not removed."))


def _existing_assistant(context: StepContext) -> bool:
    """Before a name is asked: every connection of an agent-program kind is found and shown ("Found: name, kind, model, effort, jobs that use it"), and the person
    keeps one, changes it (with `models edit`, its own y/N), adds another, or removes one no job list uses (`models remove`, its own y/N).  True when an existing
    one is used (its name and kind are then this step's answers); False when another is to be added, or none exists."""
    if context.explicit("connection_id") is not None or not context.at_terminal:
        return False
    while True:
        rows, _why = _rows(context, ["models", "list"], "connections")
        found = [row for row in rows or [] if row.get("kind") in assistant_kinds() and isinstance(row.get("id"), str)]
        if not found:
            return False
        removable = _show_assistants(context, found)
        words = ("keep", "change", "add", "remove") if removable else ("keep", "change", "add")
        listed = f"{', '.join(words[:-1])} or {words[-1]}"
        question = ("Keep it, change its model or effort, add another connection, or remove one that no job list uses?" if removable
                    else "Keep it, change its model or effort, or add another connection?")
        while True:
            reply = str(context.value("agent_existing", f"{question} Type {listed}", default="keep", remembered=_one_of(words))).strip().lower()
            if reply in words:
                break
            context.say(f"Please type {listed}.")
            context.forget("agent_existing")
        if reply != "remove":
            break
        _remove_assistant(context, removable)
    if reply == "add":
        return False
    names = [str(row["id"]) for row in found]
    chosen = names[0] if len(names) == 1 else _pick(context, "connection_id", "Which connection?", names)
    if reply == "change" and not context.offered(_ASSISTANT_EDITED + chosen):
        _edit_connection(context, chosen, clear=False)
        context.offer_for_attempt(_ASSISTANT_EDITED + chosen, "yes")
    row = next(item for item in found if item["id"] == chosen)
    context.given["connection_id"] = chosen
    context.given["agent_kind"] = str(row["kind"])
    context.given["agent_existing_id"] = chosen
    return True


def _assistant_connection_step() -> Step:
    def check(context: StepContext) -> FactResult:
        _existing_assistant(context)
        kind = _assistant_kind(context)
        connection_id = str(context.value("connection_id", "A short name for this connection", default=ASSISTANT_DEFAULT_ID))
        context.set_name(ASSISTANT_NAME_KEY, connection_id)
        rows, why = _rows(context, ["models", "list"], "connections")
        if rows is None:
            return FactResult(False, why)
        row = next((item for item in rows if item.get("id") == connection_id), None)
        if row is None:
            return FactResult(False, f"No model connection called {connection_id!r} exists yet.")
        if row.get("kind") != kind:
            return FactResult(False, f"A connection called {connection_id!r} exists, but it is not a {kind} connection. Change the answer to use another name.")
        tested = context.read_json(["models", "test", connection_id])
        result = tested.data
        if tested.code != 0 or not isinstance(result, dict) or result.get("ok") is not True:
            return FactResult(False, f"The connection {connection_id!r} exists but its test did not pass: " + _refusal_words(tested, str(result.get("words")) if isinstance(result, dict) else "no readable answer."))
        return FactResult(True, f"The connection {connection_id!r} to the agent program exists and its test passed.")

    def act(context: StepContext) -> None:
        if _existing_assistant(context) or context.given.get("agent_existing_id"):        # an existing connection is used: nothing is added unless "add" was chosen
            raise WizardError(f"{check(context).reason} The existing connection is kept and nothing was added. Choose retry, or change it at this step.")
        kind, connection_id, executable, model, effort = _assistant_inputs(context)
        context.say("This adds a connection that runs the program with the account it is signed in with. It stores no key. The command asks y/N itself.")
        command = ["models", "add", connection_id, "--kind", kind, "--model", model, *(["--effort", effort] if effort else []), "--executable", executable]
        outcome = _add_connection(context, connection_id, command)
        if outcome.code != 0:
            raise _command_failed(context, outcome, "add the connection", "choose retry or change the answer")

    return _optional("assistant-connection", "The agent program is a model connection that passes its test", check, act, keep_or_change=("connection_id",), paths=("agent",),
                     change=lambda context: _edit_connection(context, str(context.given.get("connection_id") or ASSISTANT_DEFAULT_ID)))


def assistant_steps() -> tuple[Step, ...]:
    """The optional agent program steps (path 2): the connection that passes its test, then the jobs that use it.  Each passes, saying so, unless the person chose that path."""
    return (_assistant_connection_step(), _cloud_jobs_step("assistant-jobs", "The agent program is qualified and used for the jobs you choose", "agent", ASSISTANT_NAME_KEY, ASSISTANT_DEFAULT_ID))


# ----------------------------------------------------------------------------- the optional "more model servers" step (FC-41.1g slice g1)

MORE_SERVERS_STEP = "more-servers"
EXTRA_SERVERS_OFFER = "extra_servers"            # offered to later steps: the short names of the extra servers this step declared, comma separated
EXTRA_ROLES_OFFER = "extra_roles:"               # offered per server: ``extra_roles:<short name>`` is its roles, comma separated
ADD_FLEET_OFFER = "add_server_fleet"             # offered when servers are added to a set-up Fleet: the id of the NEW Fleet (never the active Fleet's id, D-016)
ADD_BASE_OFFER = "add_server_base"               # ... the model servers the active Fleet already holds, comma separated, in its own order
ADD_PROFILE_OFFER = "add_server_profile"         # ... the deployment name the active Fleet uses (the new Fleet keeps it)
FLEET_ID_NAME = re.compile(r"[a-z][a-z0-9-]{0,62}")   # a Fleet id (the controller's own pattern)
_ADD_SAID_OFFER = "add_server_said"              # the three statements were already shown in this run
ADD_CONFIRM_KEY = "add_server_new_fleet"         # the yes (a true in an answers file) to making a new Fleet for the added servers
_MORE_SERVERS_QUESTION = ("Add more model servers? Each one is another server (on this machine or your own network) with its own jobs. "
                          "Most setups need only the one you already entered.")
_KEYS_PER_SERVER = 12                            # the answers one extra server can take from an answers file, at most
MAX_EXTRA_SERVERS = (MAX_STEP_INPUTS - 1) // _KEYS_PER_SERVER
_JOB_WORDS = {"planner": "planning", "reviewer": "review", "approval_recommender": "approval advice", "answer": "answering questions"}
_FIRST_EXTRA_INDEX = 2                           # the first server is number 1; answers for the extras are numbered from 2


class _ExtraServer(NamedTuple):
    """Everything the person decided about one extra model server (no secret: it has none)."""

    index: int
    endpoint_id: str
    connection_id: str
    scheme: str
    literal: str
    url: str
    limits: list[str]
    roles: list[str]


def declared_extra_servers(context: StepContext) -> list[tuple[str, list[str]]]:
    """For later steps: every extra model server the ``more-servers`` step declared in this run, as ``(short name, roles)`` in the order they were entered."""
    names = [item for item in (context.offered(EXTRA_SERVERS_OFFER) or "").split(",") if item]
    return [(name, [role for role in (context.offered(EXTRA_ROLES_OFFER + name) or "").split(",") if role]) for name in names]


def _limit_values(limits: list[str]) -> dict[str, str]:
    return {limits[index]: limits[index + 1] for index in range(0, len(limits) - 1, 2)}


def _extra_jobs(context: StepContext, index: int, endpoint_id: str) -> list[str]:
    """The roles of one extra server: its worker roles (see ``_worker_roles``), then each job chosen (a comma list in the answers file, a yes or no each at a terminal)."""
    row = next((item for item in _declared_rows(context) if item.get("endpoint_id") == endpoint_id), None)
    workers, vision = _worker_roles(context, endpoint_id, f"worker_roles_{index}", row)
    if context.from_file:
        text = str(context.value(f"jobs_{index}", "The jobs this server does")).lower()
        chosen = [item.strip() for item in text.split(",") if item.strip()]
        unknown = [item for item in chosen if item not in (*_BASE_ROLES, *_JOB_ROLE_LIST)]
        if unknown:
            raise WizardError(f"The jobs for {endpoint_id!r} name {', '.join(map(clean, unknown))}, which is not a job. Use any of {', '.join(_JOB_ROLE_LIST)} "
                              "(implementation is always included), separated by commas. Nothing was changed.")
        return [*workers, *[role for role in _JOB_ROLE_LIST if role in chosen], *vision]
    context.say(f"{endpoint_id!r} can also do the controller's jobs. Each job it does is qualified with the server, which takes longer.")
    return [*workers, *[role for role in _JOB_ROLE_LIST
                        if context.choice(f"job_{role}_{index}", f"Also use {endpoint_id!r} for {_JOB_WORDS[role]}?", default=False)], *vision]


def _gather_extra(context: StepContext, resolver: Resolver, index: int, taken: list[str]) -> _ExtraServer:
    """Ask (or read) everything about the extra server number ``index``; nothing is run that changes anything.  Refuses a repeated name and an ``https`` address."""
    suffix = f"_{index}"
    endpoint_id = str(context.value(f"endpoint_id{suffix}", f"A short name for model server number {index} (letters, digits, dots, dashes)", default=f"model-server-{index}")).strip()
    if not ENDPOINT_ID.fullmatch(endpoint_id):
        raise WizardError(f"{clean(endpoint_id)[:80]!r} cannot be used as a name. Use lower-case letters, digits and dots and dashes, starting with a letter or digit, up to 63 characters. "
                          "Nothing was changed.")
    if endpoint_id in taken:
        raise WizardError(f"The name {endpoint_id!r} is already used for another server in this setup. Each model server needs its own short name. Nothing was changed.")
    scheme, literal, url = _server_target(context, resolver, suffix, plain_only=True)
    limits = _server_limits(context, url, suffix)
    roles = _extra_jobs(context, index, endpoint_id)
    connection_id = str(context.explicit(f"connection_id{suffix}") or endpoint_id)
    if not ENDPOINT_ID.fullmatch(connection_id):
        raise WizardError(f"{clean(connection_id)[:80]!r} cannot be used as a connection name. Use lower-case letters, digits, dots and dashes. Nothing was changed.")
    return _ExtraServer(index, endpoint_id, connection_id, scheme, literal, url, limits, roles)


def _extra_count(context: StepContext) -> int:
    """How many extra servers are wanted: the ``count`` answer (0 when absent) from an answers file, else a yes or no at a terminal (the questions then repeat)."""
    if context.from_file:
        found = context.given_in_file(context.step.name, "count")
        if found is None:
            return 0
        if isinstance(found, bool) or not isinstance(found, int) or found < 0:
            raise WizardError('"count" in the answers file for this step must be a whole number: how many more model servers to declare (0 for none).')
        if found > MAX_EXTRA_SERVERS:
            raise WizardError(f'The answers file asks for {found} more model servers, but one setup run adds at most {MAX_EXTRA_SERVERS}: each server needs about {_KEYS_PER_SERVER} answers '
                              f"and a step takes at most {MAX_STEP_INPUTS} from an answers file. Nothing was changed. Lower \"count\" to {MAX_EXTRA_SERVERS} and run setup again later for the rest.")
        context.given["count"] = found
        return found
    return 1 if context.choice("more_servers", _MORE_SERVERS_QUESTION, default=False) else 0


def _fleet_is_active(context: StepContext) -> tuple[str | None, str]:
    """``(active Fleet id, "")`` when the controller names an active Fleet; ``(None, "")`` when it plainly has none; ``(None, why)`` when it could not be read (fail closed)."""
    listed = context.read_json(["fleet", "list"])
    data = listed.data if isinstance(listed.data, dict) else None
    error = data.get("error") if data is not None else None
    if isinstance(error, dict) and error.get("code") == "DATABASE_MISSING":
        return None, ""
    if listed.code != 0 or data is None or not isinstance(data.get("fleets"), list):
        return None, _refusal_words(listed, "`forgecommand fleet list` did not give a readable answer, so nothing is confirmed.")
    active = data.get("active_fleet_id")
    return (active if isinstance(active, str) and active else None), ""


_NOT_THIS_FLEET = ("A Fleet is already active, and adding model servers after setup is complete is not supported yet for it: {why} "
                   "Nothing was changed; the active Fleet keeps serving.")


def _fleet_servers_named(context: StepContext, fleet_id: str, digest: str) -> tuple[list[str], str, str]:
    """``(model servers in order, deployment name, "")`` for one Fleet version from ``fleet status``, or ``([], "", why)``."""
    status = context.read_json(["fleet", "status", "--fleet-id", fleet_id, "--manifest-digest", digest])
    body = status.data if isinstance(status.data, dict) else None
    capabilities = body.get("capabilities") if body is not None else None
    profile = body.get("deployment_profile_id") if body is not None else None
    names = list(dict.fromkeys(str(item["endpoint_id"]) for item in capabilities.values() if isinstance(item, dict) and isinstance(item.get("endpoint_id"), str))) \
        if isinstance(capabilities, dict) else []
    if status.code != 0 or not names or not isinstance(profile, str) or not profile:
        return [], "", _refusal_words(status, f"`forgecommand fleet status` for Fleet {clean(fleet_id)} did not name its model servers and deployment, so nothing was changed.")
    return names, profile, ""


def _never_activated(context: StepContext, fleet_id: str, digest: str) -> bool:
    """True only when ``fleet status`` says this Fleet is inactive and has never been activated (no activation of its own); False when it was, or cannot say."""
    status = context.read_json(["fleet", "status", "--fleet-id", fleet_id, "--manifest-digest", digest])
    state = status.data if status.code == 0 and isinstance(status.data, dict) else {}
    return state.get("activation") == "INACTIVE" and "activation_head" in state and state["activation_head"] is None


def _imported_with_servers(context: StepContext, names: Sequence[str], active: str) -> str | None:
    """The id of the newest imported Fleet that is not the active one, has never been activated, and whose newest version names exactly these servers (an earlier,
    interrupted add): reused, so a resume does not import another Fleet.  A Fleet that was active before and was replaced is never reused: its old qualifications
    would skip the qualification the new Fleet needs.  ``None`` when there is none or the controller cannot say (the next free id is used then; an extra inactive
    Fleet grants nothing)."""
    listed = context.read_json(["fleet", "list"])
    fleets = listed.data.get("fleets") if isinstance(listed.data, dict) else None
    if listed.code != 0 or not isinstance(fleets, list):
        return None
    found: str | None = None
    for row in fleets:
        fleet_id, digest = (row.get("fleet_id"), row.get("manifest_digest")) if isinstance(row, dict) else (None, None)
        if not isinstance(fleet_id, str) or fleet_id == active or not isinstance(digest, str) or not _HEX64.fullmatch(digest):
            continue
        held, _profile, why = _fleet_servers_named(context, fleet_id, digest)
        if not why and set(held) == set(names) and _never_activated(context, fleet_id, digest):
            found = fleet_id
    return found


def _add_to_active(context: StepContext, active: str) -> tuple[list[str], str]:
    """FC-41.1g4 (G7): a re-run whose Fleet is the active one.  Says what adding a server does, asks yes or no, and returns ``(the active Fleet's servers, "")`` to go on,
    or ``([], why)`` to stop with nothing changed.  Raises ``WizardError`` when the controller cannot be read (fail closed).  The active Fleet's id is never imported under
    again (D-016): the new Fleet gets the next free id, which later steps read from the ``ADD_FLEET_OFFER``."""
    own = context.explicit("fleet_id")
    if own is not None and own != active:
        return [], _NOT_THIS_FLEET.format(why=f"the Fleet named in this setup is {clean(own)!r}, not the active Fleet {clean(active)!r}.")
    found, why = _active_fleet(context.read_json, active)
    if found is None:
        raise WizardError(f"{why} Nothing was changed, so the active Fleet keeps serving.")
    names, profile, why = _fleet_servers_named(context, active, found[1])
    if why:
        raise WizardError(why)
    rows, why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
    if rows is None:
        raise WizardError(why)
    first = next((str(row.get("endpoint_id")) for row in rows if row.get("primary") is True), None)
    if first is None:
        raise WizardError("The first model server is not declared yet, so no more can be added. Finish the model server step first.")
    if first not in names:
        return [], _NOT_THIS_FLEET.format(why=f"it does not include this setup's first model server {clean(first)!r}.")
    gone = [name for name in names if name not in {str(row.get("endpoint_id")) for row in rows}]
    if gone:
        raise WizardError(f"The active Fleet {clean(active)!r} names {', '.join(map(clean, gone))}, which the controller's configuration no longer lists, so a new Fleet cannot be drafted "
                          "from it. Nothing was changed; the active Fleet keeps serving.")
    checked = context.read_json(["fleet", "check-id", active])
    info = checked.data if isinstance(checked.data, dict) else None
    suggested = info.get("suggested_id") if info is not None else None
    if checked.code != 0 or not isinstance(suggested, str) or not FLEET_ID_NAME.fullmatch(suggested) or suggested == active:
        raise WizardError(_refusal_words(checked, f"`forgecommand fleet check-id {active}` did not name a free Fleet id, so nothing was changed."))
    if not context.offered(_ADD_SAID_OFFER):
        context.offer(_ADD_SAID_OFFER, "yes")
        context.say(f"The Fleet {clean(active)!r} is active and takes work. Adding a model server does not change it. It makes a new Fleet under the next free id, "
                    f"{suggested!r}, holding the {len(names)} model server{'s' if len(names) != 1 else ''} it has ({_names_list(names)}) and the new one(s).")
        context.say(f"Every model server in the new Fleet must pass qualification again before {suggested!r} can be activated. {clean(active)!r} keeps serving until then; "
                    "only you can activate the new Fleet, at a terminal with a typed yes, and that replaces the active one.")
        context.say("A model server must be idle while it is qualified, because qualification is refused for a server that has work running. Before you qualify, run "
                    "`forgecommand workers drain` (it stops new work being given out; wait until work already running has finished), and when qualification is "
                    "done run `forgecommand workers resume`. Work does not continue on a server while it is being qualified.")
    if not context.choice(ADD_CONFIRM_KEY, f"Make the new Fleet {suggested!r} with the added server(s)?", default=False):
        hint = f' Add "{ADD_CONFIRM_KEY}": true to this step\'s answers to say yes.' if context.from_file else ""
        return [], f"You did not say yes to making a new Fleet, so nothing was changed. The active Fleet {clean(active)!r} keeps serving.{hint}"
    context.offer_for_attempt(ADD_FLEET_OFFER, context.offered(ADD_FLEET_OFFER) or suggested)
    context.offer_for_attempt(ADD_BASE_OFFER, ",".join(names))
    context.offer_for_attempt(ADD_PROFILE_OFFER, profile)
    return names, ""


def _added_fleet(context: StepContext) -> str | None:
    """The new Fleet's id when servers are being added to a set-up Fleet in this run, else ``None``."""
    return context.offered(ADD_FLEET_OFFER) or None


def _extra_differences(row: dict[str, object], spec: _ExtraServer) -> list[str]:
    """What an already declared server has that is not what was asked for (address with its literal, limits, roles), in plain words; empty when it is identical."""
    found: list[str] = []
    if row.get("url") != spec.url:
        found.append(f"its address is {clean(row.get('url'))}, not {spec.url}")
    declared = row.get("model_roles")
    if not isinstance(declared, list) or set(declared) != set(spec.roles) or len(declared) != len(set(declared)):
        found.append(f"its jobs are {', '.join(map(clean, declared)) if isinstance(declared, list) else 'unknown'}, not {', '.join(spec.roles)}")
    wanted = _limit_values(spec.limits)
    pairs = (("--context-capacity", "context_capacity", "context window"), ("--max-output-tokens", "max_output_tokens", "output limit"))
    for flag, key, label in pairs:
        if str(row.get(key)) != wanted[flag]:
            found.append(f"its {label} is {clean(row.get(key))}, not {wanted[flag]}")
    if row.get("supports_developer_role") is not (wanted["--developer-role"] == "yes"):
        found.append(f"its developer message role setting is {_text(row.get('supports_developer_role'))}, not {wanted['--developer-role']}")
    for flag, key, label, fallback in (("--tier", "capability_tier", "capability tier", CAUTIOUS["capability_tier"]), ("--max-risk", "max_risk", "max risk", CAUTIOUS["max_risk"]),
                                       ("--slots", "slots", "slots", CAUTIOUS["slots"])):
        if flag in wanted and str(row.get(key, fallback)) != wanted[flag]:
            found.append(f"its {label} is {clean(row.get(key, fallback))}, not {wanted[flag]}")
    return found


def _extra_status(context: StepContext, spec: _ExtraServer) -> tuple[str, str]:
    """Read the controller (never memory) for one extra server: ``("none", why)`` when it is not declared, ``("endpoint", why)`` when only the server is,
    ``("connection", why)`` when the connection exists but its test does not pass, ``("done", why)`` when everything is in place.  A server or connection
    of that name that differs from what was asked for is refused (raises), in plain words (FC-41.1g R2)."""
    endpoints, why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
    if endpoints is None:
        raise WizardError(why)
    row = next((item for item in endpoints if item.get("endpoint_id") == spec.endpoint_id), None)
    if row is None:
        return "none", f"No model server called {spec.endpoint_id!r} is declared yet."
    if row.get("primary") is True:
        raise WizardError(f"{spec.endpoint_id!r} is the first model server you entered, not an extra one. Give the extra server its own short name. Nothing was changed.")
    different = _extra_differences(row, spec)
    if different:
        raise WizardError(f"A model server called {spec.endpoint_id!r} already exists but is not the one you described: " + "; ".join(different) + ". No command changes an existing server "
                          "in this release, and controller.json must not be edited by hand, so give this server another short name, or give exactly the details it has.")
    connections, why = _rows(context, ["models", "list"], "connections")
    if connections is None:
        raise WizardError(why)
    found = next((item for item in connections if item.get("id") == spec.connection_id), None)
    if found is None:
        return "endpoint", f"The model server {spec.endpoint_id!r} is declared, but its connection {spec.connection_id!r} is not added yet."
    if found.get("kind") != "local-model" or found.get("endpoint_id") != spec.endpoint_id:
        raise WizardError(f"A connection called {spec.connection_id!r} exists, but it is not a local model on the server {spec.endpoint_id!r}. Change the answer to use another connection name.")
    tested = context.read_json(["models", "test", spec.connection_id])
    result = tested.data
    if tested.code != 0 or not isinstance(result, dict) or result.get("ok") is not True:
        return "connection", f"The connection {spec.connection_id!r} exists but its test did not pass: " + _refusal_words(tested, str(result.get("words")) if isinstance(result, dict) else "no readable answer.")
    return "done", f"The model server {spec.endpoint_id!r} ({', '.join(spec.roles)}) at {spec.url} and its connection {spec.connection_id!r} are in place and its test passed."


def _declare_extra(context: StepContext, spec: _ExtraServer) -> None:
    """Declare one extra server, each change on its own yes: the endpoint (plan, show, yes, apply) and then the connection.  Whatever the controller already has
    in place (and identical) is skipped, so a run that stopped half way resumes here.  The authorisation is cleared after each change."""
    stage, _why = _extra_status(context, spec)
    suffix = f"_{spec.index}"
    if stage == "none":
        args = _plan_args(context, spec.endpoint_id, spec.url, spec.scheme, spec.literal, spec.limits, spec.roles, suffix, plain_only=True)
        args, digest = _plan_server(context, args, spec.url, suffix)
        try:
            if not context.confirm_each(f"Add the model server {spec.endpoint_id!r}?", f"confirm_endpoint@{spec.endpoint_id}"):
                raise WizardError(f"You did not say yes to {spec.endpoint_id!r}, so nothing was changed for it.")
            applied = context.apply_plan(args, digest)
        finally:
            context.withdraw_confirmation()
        if applied.code != 0:
            raise WizardError(_refusal_words(applied, "The command did not make the change, so nothing was changed."))
        context.say(f"Added {spec.endpoint_id!r}.")
        stage, _why = _extra_status(context, spec)
    if stage == "endpoint":
        add = ["models", "add", spec.connection_id, "--kind", "local-model", "--endpoint", spec.endpoint_id]
        # P4-10: from an answers file the extra server's connection is confirmed like the first one's, by naming its exact id (the command will not take a
        # piped yes); at a terminal the command asks its own y/N.
        outcome = _add_connection(context, spec.connection_id, add, answer_key=f"confirm_connection@{spec.endpoint_id}")
        if outcome.code != 0:
            raise _command_failed(context, outcome, f"add the connection {spec.connection_id!r}", "choose retry or change the answer")


def _more_servers_step(resolver: Resolver) -> Step:
    """The optional Advanced step: more model servers, each with its own jobs.  It only declares servers and their connections (Fleet, qualification and the job
    lists are other steps); default no, and a no changes nothing."""

    def specs(context: StepContext) -> tuple[list[_ExtraServer], str]:
        """The extra servers asked for, in order, and a reason to stop early (empty when there is none); skipped (no servers) when none is wanted."""
        wanted = _extra_count(context)
        if wanted == 0:
            return [], ""
        active, why = _fleet_is_active(context)
        if why:
            raise WizardError(why)
        base: list[str] = []
        if active:
            base, stop = _add_to_active(context, active)
            if stop:
                return [], stop
        rows, why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
        if rows is None:
            raise WizardError(why)
        first = next((str(row.get("endpoint_id")) for row in rows if row.get("primary") is True), None)
        if first is None:
            raise WizardError("The first model server is not declared yet, so no more can be added. Finish the model server step first.")
        taken = list(dict.fromkeys([first, *base]))
        found: list[_ExtraServer] = []
        index = _FIRST_EXTRA_INDEX
        while True:
            found.append(_gather_extra(context, resolver, index, taken))
            taken.append(found[-1].endpoint_id)
            index += 1
            if context.from_file:
                if len(found) >= wanted:
                    break
            elif len(found) >= MAX_EXTRA_SERVERS:
                context.say(f"That is the most model servers one setup run adds ({MAX_EXTRA_SERVERS} more).")
                break
            elif not context.choice(f"another_server_{index}", "Add another model server?", default=False):
                break
        if base:
            wholly = _imported_with_servers(context, [*base, *[spec.endpoint_id for spec in found]], str(active))
            if wholly:
                context.offer_for_attempt(ADD_FLEET_OFFER, wholly)
                context.say(f"The Fleet {clean(wholly)!r} already holds exactly these model servers and is not active, so it is used instead of making another.")
        return found, ""

    def check(context: StepContext) -> FactResult:
        found, stop = specs(context)
        if stop:
            return FactResult(True, covered(context, _declared_rows(context), stop), nothing_found=True)
        if not found:
            declared, _why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
            kept = [str(row.get("endpoint_id")) for row in declared or [] if row.get("primary") is not True]
            if kept:
                return FactResult(True, covered(context, declared, f"{', '.join(map(clean, kept))} {'is' if len(kept) == 1 else 'are'} already declared and kept; no more are being added."),
                                  nothing_found=True)
            return FactResult(True, covered(context, declared, "Skipped by your choice: no more model servers are being added."), nothing_found=True)
        words = []
        for spec in found:
            stage, why = _extra_status(context, spec)
            if stage != "done":
                return FactResult(False, why)
            words.append(why)
        context.offer(EXTRA_SERVERS_OFFER, ",".join(spec.endpoint_id for spec in found))
        for spec in found:
            context.offer(EXTRA_ROLES_OFFER + spec.endpoint_id, ",".join(spec.roles))
        return FactResult(True, covered(context, _declared_rows(context), " ".join(words)))

    def covered(context: StepContext, rows: list[dict[str, object]] | None, words: str) -> str:
        live = [row for row in rows or [] if isinstance(row.get("endpoint_id"), str) and not row.get("retired")]
        return " ".join(part for part in (words, _uncovered_words(live, _controller_root(context))) if part)

    def act(context: StepContext) -> None:
        found, _stop = specs(context)
        for spec in found:
            _declare_extra(context, spec)

    return Step(name=MORE_SERVERS_STEP, title="Advanced: more model servers (optional)", phase=MODELS_PHASE, check=check, act=act)


def more_server_steps(resolver: Resolver | None = None) -> tuple[Step, ...]:
    """The optional "more model servers" step.  ``resolver`` turns a machine name into addresses (tests pass a fake; the default is the system's resolver)."""
    return (_more_servers_step(resolver or system_resolver),)


def registered_model_steps() -> tuple[Step, ...]:
    """The model steps that run before the Fleet: the server and its connection, then the optional hosted API steps.  ``model-jobs`` is registered in ``fleet_steps()``
    after ``activation``, because ``jobs assign`` refuses a local model until it is qualified for the job in the active Fleet."""
    return (*local_model_steps()[:2], *hosted_steps(), *assistant_steps(), *more_server_steps())


# ----------------------------------------------------------------------------- the Fleet and qualification steps (slice e1)

FLEET_PHASE = "Fleet and qualification and activation"
DEFAULT_FLEET_ID = DEFAULT_ENDPOINT_ID      # the Fleet and the deployment reuse the model server's name unless told otherwise
DEFAULT_PROFILE_ID = DEFAULT_ENDPOINT_ID
_FLEET_REASON = "Imported the Fleet drafted by the setup wizard"
_QUALIFICATION_REASON = "Qualified by the setup wizard"


def _actor() -> str:
    try:
        name = getpass.getuser()
    except Exception:  # noqa: BLE001 - no account name is a normal condition in some containers
        name = ""
    return re.sub(r"[^A-Za-z0-9._-]", "-", name)[:64].strip("-.") or "operator"


_ENTERED_PREFIX = "entered_endpoint:"
_POLICY_LABEL = "inference endpoint URL "
_POLICY_RETRY = "Next: run `forgecommand doctor`, fix what it names, then choose retry."


def _policy_view(context: StepContext) -> tuple[dict[str, str] | None, str]:
    """The servers the controller's inference policy refuses, as ``{name: reason}``, from the controller's own doctor report; ``(None, why)`` when it cannot be read."""
    outcome = context.read_json(["doctor"])
    checks = outcome.data.get("checks") if isinstance(outcome.data, dict) else None
    found = next((item for item in checks if isinstance(item, dict) and item.get("check_id") == "inference.network_policy"), None) if isinstance(checks, list) else None
    evidence = found.get("evidence") if isinstance(found, dict) else None
    names = evidence.get("disabled_endpoint_names") if isinstance(evidence, dict) else None
    listed = evidence.get("disabled_endpoints") if isinstance(evidence, dict) else None
    if not isinstance(names, list) or not isinstance(listed, list) or not all(isinstance(name, str) for name in names):
        return None, "`forgecommand doctor` did not report the inference network policy"
    reasons: dict[str, str] = {}
    for item in listed:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            reasons.setdefault(item["name"], str(item.get("reason") or ""))
    return {name: reasons.get(name, "") for name in names}, ""


def _refused_words(endpoint_id: str, reason: str) -> str:
    """One sentence: why the policy refuses this server (the policy's own words)."""
    text = " ".join(reason.split()).rstrip(".")
    if text.startswith(_POLICY_LABEL):
        text = text[len(_POLICY_LABEL):]
    name = clean(endpoint_id)
    return f"The model server {name!r} {text}." if text.startswith("is ") else f"The model server {name!r} is refused by the inference policy{': ' + text if text else ''}."


def _fleet_memberships(context: StepContext) -> dict[str, list[str]]:
    """``{server name: [Fleet id, ...]}``: every imported Fleet whose newest version names the server, in the controller's order."""
    listed = context.read_json(["fleet", "list"])
    error = listed.data.get("error") if isinstance(listed.data, dict) else None
    if isinstance(error, dict) and error.get("code") == "DATABASE_MISSING":
        return {}
    fleets = listed.data.get("fleets") if isinstance(listed.data, dict) else None
    if listed.code != 0 or not isinstance(fleets, list):
        raise WizardError(_refusal_words(listed, "`forgecommand fleet list` did not give a readable answer, so nothing is confirmed."))
    member: dict[str, list[str]] = {}
    for row in fleets:
        fleet_id, digest = (row.get("fleet_id"), row.get("manifest_digest")) if isinstance(row, dict) else (None, None)
        if not isinstance(fleet_id, str) or not isinstance(digest, str) or not _HEX64.fullmatch(digest):
            continue
        status = context.read_json(["fleet", "status", "--fleet-id", fleet_id, "--manifest-digest", digest])
        capabilities = status.data.get("capabilities") if isinstance(status.data, dict) else None
        if status.code != 0 or not isinstance(capabilities, dict):
            raise WizardError(_refusal_words(status, f"`forgecommand fleet status` for Fleet {clean(fleet_id)} did not give a readable answer, so nothing is confirmed."))
        for item in capabilities.values():
            if isinstance(item, dict) and isinstance(item.get("endpoint_id"), str) and fleet_id not in member.setdefault(item["endpoint_id"], []):
                member[item["endpoint_id"]].append(fleet_id)
    return member


def _qualification_server(context: StepContext, default: str | None) -> tuple[str, str]:
    """The model server to qualify, or ``("", why)``.

    Several servers: a numbered list that says where each came from and leaves out those the controller's policy refuses (one line says how many).
    A chosen server the policy refuses, or a policy that cannot be read, is a failure with one cause and one Next (never a guess).
    """
    rows, _why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
    names = [str(item.get("endpoint_id")) for item in rows or []]
    refused, unread = _policy_view(context)
    if refused is None:
        return "", f"The controller's inference policy could not be read ({unread}), so no model server can be shown as allowed. {_POLICY_RETRY}"
    if context.explicit("endpoint_id") is None and len(names) > 1:
        usable = [name for name in names if name not in refused]
        if not usable:
            return "", f"None of the {len(names)} model servers is allowed by the inference policy. Next: allow the server with `forgecommand setup endpoint add ENDPOINT_ID --url ADDRESS --private-target ADDRESS` (`forgecommand doctor` says which plain-HTTP statement or certificate pin it needs), then choose retry."
        try:
            usable, labels, primary = _server_choices(context, usable)
        except WizardError as exc:
            return "", str(exc)
        left = len([name for name in names if name in refused])
        if left and context.at_terminal:
            context.say(f"{left} model server{'s' if left != 1 else ''} left out because the inference policy refuses {'them' if left != 1 else 'it'}. `forgecommand doctor` says which and why.")
        _pick(context, "endpoint_id", "Which model server should be qualified?", usable, labels or None, default=primary)
    chosen = _endpoint_id(context, default or None, entered=True)
    if chosen in refused:
        others = [name for name in names if name != chosen and name not in refused]
        fix = (f"Next: choose change, then pick {clean(others[0])!r} by its id." if others
               else "Next: allow the server with `forgecommand setup endpoint add ENDPOINT_ID --url ADDRESS --private-target ADDRESS` (`forgecommand doctor` says what it needs), then choose retry.")
        return "", f"{_refused_words(chosen, refused[chosen])} {fix}"
    return chosen, ""


def _fleet_inputs(context: StepContext, *, qualify: bool = False) -> tuple[str, str, str, str]:
    """The endpoint, Fleet id and deployment profile id this step works on, or a failure as ``("", "", "", why)``.

    When the ``more-servers`` step declared extra servers in this run, the endpoint is the first server and the Fleet and deployment are named after it (no pick)."""
    servers, why = _fleet_servers(context)
    if why:
        return "", "", "", why
    if servers:
        added = _added_fleet(context)
        if added:           # servers added to a set-up Fleet: a NEW Fleet under the next free id, keeping the active Fleet's deployment name (the active Fleet's id is never reused)
            return servers[0], added, context.explicit("deployment_profile_id") or context.offered(ADD_PROFILE_OFFER) or "", ""
        return servers[0], _existing_fleet(context, servers[0]), _existing_fleet(context, servers[0], profile=True), ""
    default, why = _endpoint_default(context)
    if default is None:
        return "", "", "", why
    if qualify:
        _carried_server(context)
        endpoint_id, why = _qualification_server(context, default)
        if why:
            return "", "", "", why
    else:
        endpoint_id = _endpoint_id(context, default or None, entered=True)
    fleet_id = _existing_fleet(context, endpoint_id)
    profile = _existing_fleet(context, endpoint_id, profile=True)
    if not qualify:
        context.offer(_FLEET_STEP_SERVER, endpoint_id)       # carried into the qualify step, which asks only if the person wants a different one
        context.offer(_FLEET_STEP_FLEET, fleet_id)
    return endpoint_id, fleet_id, profile, ""


_FLEET_STEP_SERVER = "fleet_step_server"
_FLEET_STEP_FLEET = "fleet_step_fleet"


def _carried_server(context: StepContext) -> None:
    """The qualify step: the server chosen at the Fleet step is the one qualified ("Qualify SERVER for Fleet NEW"); a different one is picked only on a yes."""
    server, fleet = context.offered(_FLEET_STEP_SERVER), context.offered(_FLEET_STEP_FLEET)
    if not server or context.explicit("endpoint_id") is not None or not context.at_terminal:
        return
    declared = [str(row.get("endpoint_id")) for row in _declared_rows(context)]
    if server not in declared:
        return
    context.say_once(f"Qualify {clean(server)!r} for Fleet {clean(fleet or server)!r} (chosen at the Fleet step).")
    if len(declared) < 2 or not context.choice("qualify_other", "Qualify a different model server?", default=False):
        context.given["endpoint_id"] = server


def _fleet_servers(context: StepContext) -> tuple[list[str], str]:
    """The model servers one first-run Fleet covers, as ``([first, *extras], "")``: the first server (the controller's ``primary`` row) then every extra server the
    ``more-servers`` step declared in this run, in the order entered.  ``([], "")`` when none was declared (the one-server flow); ``([], why)`` when the controller's
    live list cannot be read or does not hold a declared server (fail closed: the live list is the authority, not the wizard's memory)."""
    extras = [name for name, _roles in declared_extra_servers(context)]
    if not extras:
        return _recovered_servers(context)
    rows, why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
    if rows is None:
        return [], why
    first = next((str(row.get("endpoint_id")) for row in rows if row.get("primary") is True), None)
    live = {str(row.get("endpoint_id")) for row in rows}
    head = [name for name in (context.offered(ADD_BASE_OFFER) or "").split(",") if name] or ([first] if first else [])     # the active Fleet's own servers when adding to it
    absent = [name for name in [*head, *extras] if name not in live]
    if first is None or absent:
        return [], ("The model servers declared in this setup are not all in the controller's configuration now"
                    + (f" ({', '.join(map(clean, absent))} missing)" if absent else " (the first server is missing)") + ", so nothing is confirmed. Run the more model servers step again, then choose retry.")
    return [*head, *[name for name in extras if name not in head]], ""


def _newest_version(context: StepContext, fleet_id: str) -> tuple[list[str], str]:
    """``(servers of the newest imported version of this Fleet, "")``; ``([], "")`` when no such Fleet is imported; ``([], why)`` when the controller cannot say."""
    listed = context.read_json(["fleet", "list"])
    error = listed.data.get("error") if isinstance(listed.data, dict) else None
    if isinstance(error, dict) and error.get("code") == "DATABASE_MISSING":
        return [], ""
    fleets = listed.data.get("fleets") if isinstance(listed.data, dict) else None
    if listed.code != 0 or not isinstance(fleets, list):
        return [], _refusal_words(listed, "`forgecommand fleet list` did not give a readable answer, so nothing is confirmed. Next: choose retry.")
    row = next((item for item in fleets if isinstance(item, dict) and item.get("fleet_id") == fleet_id), None)
    digest = row.get("manifest_digest") if row is not None else None
    if row is None or not isinstance(digest, str) or not _HEX64.fullmatch(digest):
        return [], ""
    names, _profile, why = _fleet_servers_named(context, fleet_id, digest)
    return names, (f"{why} Next: choose retry." if why else "")


def _recovered_servers(context: StepContext) -> tuple[list[str], str]:
    """FC-41.1g5 (D2): no extra server was declared in this run (a resumed session forgets them), so the live controller says what the Fleet holds.  When the newest
    imported version of the first server's Fleet names more than one server and every one is still in the controller's configuration, that whole set is the one to
    import and qualify, first server first.  ``([], "")`` when there is nothing to recover (the one-server flow); ``([], why)`` when the controller cannot be read."""
    rows, why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
    if rows is None:
        return [], ""            # the one-server flow reports an unreadable endpoint list itself
    first = next((str(row.get("endpoint_id")) for row in rows if row.get("primary") is True), None)
    if first is None:
        return [], ""
    if len(rows) < 2:
        return [], ""
    fleet_id = _existing_fleet(context, first)
    held, why = _newest_version(context, fleet_id)
    if why:
        return [], f"The model servers the imported Fleet {clean(fleet_id)!r} holds could not be read from the controller: {why}"
    live = {str(row.get("endpoint_id")) for row in rows}
    if len(held) < 2 or first not in held or any(name not in live for name in held):
        return [], ""
    return [first, *[name for name in held if name != first]], ""


def _narrowing(context: StepContext, fleet_id: str, servers: Sequence[str]) -> str:
    """FC-41.1g5 (D2): the refusal when importing ``servers`` as a new version of ``fleet_id`` would drop a server the newest imported version holds and that the
    controller still declares (so the person did not remove it); empty when nothing is dropped.  An unreadable controller is a refusal as well (fail closed)."""
    held, why = _newest_version(context, fleet_id)
    if why:
        return why
    rows, why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
    if rows is None:
        return why
    live = {str(row.get("endpoint_id")) for row in rows}
    dropped = [name for name in held if name not in servers and name in live]
    if not dropped:
        return ""
    return (f"Fleet {clean(fleet_id)!r} holds {_names_list(held)}, and importing {_names_list(servers)} would drop {_names_list(dropped)}, which is still declared. "
            f"Nothing was changed. Next: to replace {_names_list(dropped)}, run this step at a terminal and say yes to recording the new set as a new Fleet; the wizard "
            f"imports it, qualifies it and asks before activating it, each with its own plan and yes, and once it is active you can retire {_names_list(dropped)} at the "
            "model server step (choose change there). To keep the whole set instead, choose retry.")


_NEXT_FREE = re.compile(r"next free id '([^']+)'")


def _replace_in_new_fleet(context: StepContext, fleet_id: str, servers: Sequence[str], refused: str) -> str:
    """The narrowing refusal at a terminal: offer the real replace path, a new Fleet under the next free id holding ``servers`` (imported here, then qualified and
    activated by the next steps, each with its own plan and yes).  Returns the new Fleet id; anything else raises the one refusal."""
    if not context.at_terminal:
        raise WizardError(refused)
    taken = context.read_json(["fleet", "check-id", fleet_id])
    info = taken.data if isinstance(taken.data, dict) else {}
    found = info.get("suggested") if isinstance(info.get("suggested"), str) else None
    if found is None:
        match = _NEXT_FREE.search(str(info.get("message") or ""))
        found = match.group(1) if match else None
    context.say_once(refused.split(" Next:")[0])
    if found is None or not context.choice("new_fleet_for_set", f"Record {_names_list(servers)} as a new Fleet instead? Fleet {clean(fleet_id)!r} is not changed and keeps "
                                           "serving until you activate the new one.", default=False):
        raise WizardError(refused)
    chosen = _choose_new_fleet_id(context, found)
    context.set_name("fleet_id", chosen)
    context.given["fleet_id"] = chosen          # the check after the import, and the next steps, read the new Fleet
    return chosen


def _names_list(names: Sequence[str]) -> str:
    return ", ".join(repr(clean(name)) for name in names)


def _draft(context: StepContext, endpoint_ids: str | Sequence[str], fleet_id: str, profile: str) -> tuple[CommandOutcome, dict[str, object] | None]:
    names = [endpoint_ids] if isinstance(endpoint_ids, str) else list(endpoint_ids)
    outcome = context.read_json(["fleet", "draft", "--fleet-id", fleet_id, "--deployment-profile-id", profile, *[word for name in names for word in ("--endpoint", name)]])
    data = outcome.data
    ok = (outcome.code == 0 and isinstance(data, dict) and isinstance(data.get("payload"), dict) and isinstance(data.get("payload_sha256"), str))
    return outcome, (data if ok and isinstance(data, dict) else None)


def _change_fleet(context: StepContext) -> bool:
    """The person chose to change the imported Fleet: a Fleet id can never be reused (its history is kept), so ask for a new Fleet id and deployment name; the step then
    imports it through its own plan and yes.  Returns False when no usable new name was given.  When the old Fleet is the active one, Enter takes the next free id."""
    old = str(context.explicit("fleet_id") or "")
    old_profile = str(context.explicit("deployment_profile_id") or "")
    context.say(f"The Fleet {clean(old)!r} stays recorded with its history and cannot be reused. Importing records a new Fleet under a new name; it grants no work until it is qualified and activated.")
    suggested = _next_free_id(context, old) if old else None
    context.clear_inputs()
    for key, label, before in (("fleet_id", "Fleet", old), ("deployment_profile_id", "deployment", old_profile)):
        free = (lambda earlier: earlier if earlier != old and _never_recorded(context, earlier) else None) if key == "fleet_id" else None
        name = str(context.value(key, f"A short name for the new {label} (letters, digits, dots, dashes), or nothing to keep the Fleet",
                                 default=suggested if key == "fleet_id" else before, remembered=free)).strip()
        context.forget(key)
        if name.lower() == "nothing":
            context.say(f"Nothing was changed: the Fleet {clean(old)!r} is kept.")
            return False
        if not ENDPOINT_ID.fullmatch(name) or (key == "fleet_id" and name == old):
            context.say(f"{clean(name)[:80]!r} cannot be used" + (f", it must differ from {clean(old)!r}" if key == "fleet_id" else "") + ". Nothing was changed, so the Fleet is kept.")
            return False
        context.set_name(key, name)
    return True


def _change_fleet_after_failure(context: StepContext) -> bool:
    """"Change the answer" in the failure menu of the Fleet step: the Fleet name question (``_change_fleet``), not only the server and Fleet pickers.  When servers are
    being added to a set-up Fleet, the step's own act asks the new Fleet's name again, so only the answers are cleared."""
    if _added_fleet(context):
        context.clear_inputs()
        return True
    return _change_fleet(context)


def _suggested_id(info: object) -> str | None:
    """The next free Fleet id a ``fleet check-id`` answer names, or None."""
    if not isinstance(info, dict):
        return None
    found = info.get("suggested_id") or info.get("suggested")
    if not isinstance(found, str):
        match = _NEXT_FREE.search(str(info.get("message") or ""))
        found = match.group(1) if match else None
    return found if isinstance(found, str) and FLEET_ID_NAME.fullmatch(found) else None


def _next_free_id(context: StepContext, fleet_id: str) -> str | None:
    """The next free id when ``fleet_id`` is taken (the active Fleet), else None (also when the controller cannot say)."""
    checked = context.read_json(["fleet", "check-id", fleet_id])
    info = checked.data if isinstance(checked.data, dict) else None
    if checked.code != 0 or info is None or info.get("available") is not False:
        return None
    return _suggested_id(info)


_DIFFERENCE_WORDS = {"server": "the model server", "model": "the model", "address": "the address", "roles": "the roles", "deployment": "the deployment name",
                     "network": "the network settings", "release": "this release's qualification suite and health limits"}
_ENDPOINT_FIELD_WORDS = {"url": "address", "model": "model", "roles": "roles"}


def _manifest_differences(held: dict[str, object], wanted: dict[str, object]) -> list[str]:
    """What differs between two Fleet manifest payloads, compared field by field (the Fleet's own id is not compared), as keys of ``_DIFFERENCE_WORDS`` in their order.
    ``release`` alone means only the release defaults differ: the required suites' versions and the health limits."""
    found: set[str] = set()
    if held.get("deployment_profile_id") != wanted.get("deployment_profile_id"):
        found.add("deployment")
    old_policy, new_policy = ({**body["activation_policy"]} if isinstance(body.get("activation_policy"), dict) else {} for body in (held, wanted))
    if any(held.get(key) != wanted.get(key) for key in ("network", "tls", "auth", "lan_http_acknowledgement_digest")) \
            or any(old_policy.get(key) != new_policy.get(key) for key in ("confirmation_required", "allow_lan_http")):
        found.add("network")
    old_servers, new_servers = ({str(item.get("endpoint_id")): item for item in body.get("endpoints") or [] if isinstance(item, dict)}       # type: ignore[union-attr]
                                for body in (held, wanted))
    if list(old_servers) != list(new_servers):
        found.add("server")
    for name in set(old_servers) & set(new_servers):
        old, new = old_servers[name], new_servers[name]
        found.update(_ENDPOINT_FIELD_WORDS.get(key, "server") for key in set(old) | set(new) if old.get(key) != new.get(key))
    old_suites, new_suites = ({(item.get("capability_id"), item.get("role"), item.get("suite_id")): item.get("suite_version")
                               for item in policy.get("required_suites") or [] if isinstance(item, dict)} for policy in (old_policy, new_policy))  # type: ignore[union-attr]
    if set(old_suites) != set(new_suites) and not found & {"server", "roles"}:
        found.add("roles")
    if any(old_suites[key] != new_suites[key] for key in set(old_suites) & set(new_suites)) or old_policy.get("health_policy") != new_policy.get("health_policy"):
        found.add("release")
    return [key for key in _DIFFERENCE_WORDS if key in found]


def _qualified_until(listing: object, now: datetime) -> datetime | None:
    """When every role of every server in a qualification listing is qualified now: the earliest time one of those qualifications expires; else None."""
    endpoints = listing.get("endpoints") if isinstance(listing, dict) else None
    if not isinstance(endpoints, list) or not endpoints or not isinstance(listing, dict):
        return None
    ends: list[datetime] = []
    for entry in endpoints:
        name = str(entry.get("endpoint_id")) if isinstance(entry, dict) else ""
        if not _qualification_fact(listing, name, now).done:
            return None
        for role in map(str, entry.get("roles") or []):
            times = [_parse_time(record.get("expires_at")) for record in listing["records"] if isinstance(record, dict) and record.get("endpoint_id") == name
                     and role in (record.get("roles") or []) and record.get("manifest_digest") == listing.get("manifest_digest") and record.get("result") == "PASS"
                     and record.get("availability") == "AVAILABLE"]
            best = max((found for found in times if found is not None and found > now), default=None)
            if best is None:
                return None
            ends.append(best)
    return min(ends) if ends else None


def _differs_fact(context: StepContext, fleet_id: str, digest: str, active: bool, servers: Sequence[str], payload: object) -> FactResult:
    """The imported Fleet's newest version is not the one this configuration and release draft.  When only the release defaults differ and the Fleet is active and
    qualified, it keeps serving until its qualification expires (done, with a note).  Otherwise not done, naming what differs."""
    listed = context.read_json(["qualification", "list", "--fleet-id", fleet_id, "--manifest-digest", digest])
    listing = listed.data if listed.code == 0 and isinstance(listed.data, dict) and listed.data.get("manifest_digest") == digest else None
    held = listing.get("payload") if listing is not None else None
    differs = _manifest_differences(held, payload) if isinstance(held, dict) and isinstance(payload, dict) else []
    if differs == ["release"] and active:
        until = _qualified_until(listing, datetime.now(UTC))
        if until is not None:
            policy = payload.get("activation_policy") if isinstance(payload, dict) else None
            suites = policy.get("required_suites") if isinstance(policy, dict) else None
            versions = sorted({str(item.get("suite_version")) for item in suites or [] if isinstance(item, dict)})
            return FactResult(True, f"Fleet {fleet_id!r} keeps serving; its qualification is valid until {until.date().isoformat()}. This release qualifies with suite version "
                                    f"{', '.join(versions)}; to move to it now, record a new Fleet and qualify it (choose Change); otherwise you are asked again when the "
                                    "qualification expires.")
    what = ", ".join(_DIFFERENCE_WORDS[key] for key in differs) if differs else "what differs could not be read from the controller"
    after = (f"Fleet {fleet_id!r} is active and keeps serving, so this step records the new one as a new Fleet under a free name." if active
             else "Importing records a new version.")
    return FactResult(False, f"The newest imported version of Fleet {fleet_id!r} differs from the Fleet the current configuration of {_names_list(servers)} gives ({what}). {after}")


def _choose_new_fleet_id(context: StepContext, suggested: str) -> str:
    """The id the new Fleet is imported under: the suggested next free one, or another the person types (an answers file may give ``new_fleet_id``).  The id is
    checked by ``fleet check-id`` before anything is imported, and an id the active Fleet holds is refused there (D-016)."""
    if context.from_file:
        said = context.given_in_file(context.step.name, "new_fleet_id")
        chosen = suggested if said is None else str(said).strip()
    else:
        before = context.previous.get("new_fleet_id")       # an earlier answer stands only while no Fleet has taken that name; the sentence names what Enter uses
        offered = str(before) if isinstance(before, str) and _never_recorded(context, before) else suggested
        context.say(f"The new Fleet will be recorded as {offered!r}. Press Enter to use that, or type another name that is free.")
        chosen = str(context.value("new_fleet_id", "A name for the new Fleet (letters, digits, dashes)", default=suggested, remembered=lambda _before: offered)).strip()
    if not FLEET_ID_NAME.fullmatch(chosen):
        raise WizardError(f"{clean(chosen)[:80]!r} cannot be used as a Fleet name (lower-case letters, digits and dashes, starting with a letter). Nothing was imported.")
    return chosen


def _never_recorded(context: StepContext, name: str) -> bool:
    """True when ``name`` can be a Fleet name and the controller says no imported Fleet has it (False when that cannot be read)."""
    if not FLEET_ID_NAME.fullmatch(name):
        return False
    listed = context.read_json(["fleet", "list"])
    data = listed.data if isinstance(listed.data, dict) else {}
    error = data.get("error")
    if isinstance(error, dict) and error.get("code") == "DATABASE_MISSING":
        return True
    fleets = data.get("fleets")
    return listed.code == 0 and isinstance(fleets, list) and all(isinstance(row, dict) and row.get("fleet_id") != name for row in fleets)


def _manifest_content(payload: object, fleet_id: str) -> str | None:
    """Everything a Fleet manifest payload holds apart from the Fleet's own id, as one canonical text; None when it is not that Fleet's payload."""
    if not isinstance(payload, dict) or payload.get("fleet_id") != fleet_id:
        return None
    return json.dumps({key: value for key, value in payload.items() if key != "fleet_id"}, sort_keys=True)


def _recorded_identical(context: StepContext, fleet_id: str, servers: Sequence[str], profile: str) -> str | None:
    """The newest imported Fleet, other than ``fleet_id``, that already holds exactly what recording ``servers`` under a new name would hold: its newest version's
    whole manifest equals the draft apart from the id, it has never been activated (so it is neither the active Fleet nor one that was replaced or deactivated),
    and it is not qualified.  None when there is none, or when the controller does not establish every one of these."""
    listed = context.read_json(["fleet", "list"])
    data = listed.data if listed.code == 0 and isinstance(listed.data, dict) else {}
    rows = [(str(row["fleet_id"]), str(row["manifest_digest"])) for row in data.get("fleets") or []
            if isinstance(row, dict) and isinstance(row.get("fleet_id"), str) and row["fleet_id"] not in (fleet_id, data.get("active_fleet_id"))
            and row.get("state") != "ACTIVE" and _HEX64.fullmatch(str(row.get("manifest_digest")))]
    if not rows:
        return None
    _outcome, draft = _draft(context, servers, fleet_id, profile)
    wanted = _manifest_content(draft.get("payload"), fleet_id) if draft is not None else None
    if wanted is None:
        return None
    for other, digest in reversed(rows):        # newest first
        status = context.read_json(["fleet", "status", "--fleet-id", other, "--manifest-digest", digest])
        state = status.data if status.code == 0 and isinstance(status.data, dict) else {}
        if state.get("activation") != "INACTIVE" or state.get("activation_head", "unreported") is not None:
            continue
        shown = context.read_json(["qualification", "list", "--fleet-id", other, "--manifest-digest", digest])
        listing = shown.data if shown.code == 0 and isinstance(shown.data, dict) else {}
        if (listing.get("manifest_digest") == digest and isinstance(listing.get("records"), list) and _manifest_content(listing.get("payload"), other) == wanted
                and _qualified_until(listing, datetime.now(UTC)) is None):
            return other
    return None


def _use_recorded_fleet(context: StepContext, fleet_id: str, servers: Sequence[str], profile: str, why: str = "") -> bool:
    """Before another Fleet is recorded: when an identical one is recorded already (``_recorded_identical``), offer it instead (at a terminal only).  True when the
    person takes it: it becomes this setup's Fleet and nothing is imported."""
    if not context.at_terminal:
        return False
    found = _recorded_identical(context, fleet_id, servers, profile)
    if found is None:
        return False
    if why:
        context.say_once(why)
    context.say(f"Fleet {clean(found)!r} was recorded earlier and holds exactly the Fleet that would be recorded now; only the name differs. It has never been "
                "activated and is not qualified.")
    if not context.choice("use_recorded_fleet", f"Use Fleet {clean(found)!r} instead of recording another?", default=True):
        return False
    if _added_fleet(context):
        context.offer_for_attempt(ADD_FLEET_OFFER, found)
    else:
        context.set_name("fleet_id", found)
        context.given["fleet_id"] = found          # the check after this step, and the next steps, read that Fleet
    context.say(f"Nothing was recorded: Fleet {clean(found)!r} is used. The next steps qualify and activate it, each with its own plan and yes.")
    return True


def _fleet_import_step() -> Step:
    def check(context: StepContext) -> FactResult:
        kept = context.given.get("fleet_id")       # R18: the Fleet this step settled on before (kept for --resume, or set by its own act), never a yes
        endpoint_id, fleet_id, profile, why = _fleet_inputs(context)
        if why:
            return FactResult(False, why)
        fact = imported_fact(context, endpoint_id, fleet_id, profile)
        if fact.done and kept == fleet_id and not _added_fleet(context):
            context.set_name("fleet_id", fleet_id)      # confirmed live just now: the qualification and activation steps work on this Fleet, not the active one
        return fact

    def imported_fact(context: StepContext, endpoint_id: str, fleet_id: str, profile: str) -> FactResult:
        listed = context.read_json(["fleet", "list"])
        error = listed.data.get("error") if isinstance(listed.data, dict) else None
        if isinstance(error, dict) and error.get("code") == "DATABASE_MISSING":
            return FactResult(False, "The controller has no database yet, so no Fleet has been imported.")
        fleets = listed.data.get("fleets") if isinstance(listed.data, dict) else None
        if listed.code != 0 or not isinstance(fleets, list):
            return FactResult(False, _refusal_words(listed, "`forgecommand fleet list` did not give a readable answer, so nothing is confirmed."))
        row = next((item for item in fleets if isinstance(item, dict) and item.get("fleet_id") == fleet_id), None)
        if row is None:
            return FactResult(False, f"No Fleet called {fleet_id!r} has been imported yet.")
        servers = _fleet_servers(context)[0] or [endpoint_id]
        if _narrowing(context, fleet_id, servers):          # the one refusal, with its one Next, comes from the action (never twice)
            return FactResult(False, f"The newest version of Fleet {fleet_id!r} does not hold {_names_list(servers)}.")
        outcome, draft = _draft(context, servers, fleet_id, profile)
        if draft is None:
            return FactResult(False, f"The Fleet {fleet_id!r} is imported, but it cannot be compared with the current configuration: "
                                     + _refusal_words(outcome, "`fleet draft` did not give a readable answer."))
        if row.get("manifest_digest") != draft.get("payload_sha256"):
            active = isinstance(listed.data, dict) and listed.data.get("active_fleet_id") == fleet_id
            return _differs_fact(context, fleet_id, str(row.get("manifest_digest")), active, servers, draft.get("payload"))
        return FactResult(True, f"Fleet {fleet_id!r} is imported and its newest version is the one the current configuration of {_names_list(servers)} gives.")

    def act(context: StepContext) -> None:
        endpoint_id, fleet_id, profile, why = _fleet_inputs(context)
        if why:
            raise WizardError(why)
        wanted = _fleet_servers(context)[0] or [endpoint_id]
        if _added_fleet(context):
            if _use_recorded_fleet(context, fleet_id, wanted, profile):
                return
            fleet_id = _choose_new_fleet_id(context, fleet_id)
        else:
            refused = _narrowing(context, fleet_id, wanted)
            if refused:                 # before the id check: a replaced server is one refusal with one Next (or the new-Fleet offer), never two
                if _use_recorded_fleet(context, fleet_id, wanted, profile, refused.split(" Next:")[0]):
                    return
                fleet_id = _replace_in_new_fleet(context, fleet_id, wanted, refused)
        taken = context.read_json(["fleet", "check-id", fleet_id])
        info = taken.data if isinstance(taken.data, dict) else None
        if taken.code != 0 or info is None:
            raise WizardError(_refusal_words(taken, f"`forgecommand fleet check-id {fleet_id}` did not give a readable answer, so nothing was changed."))
        kept = ""
        if info.get("available") is not True:
            taken_words = str(info.get("message") or f"The Fleet id {fleet_id!r} cannot be used.")
            suggested = None if _added_fleet(context) else _suggested_id(info)
            if suggested is None:
                raise WizardError(f"{taken_words} Nothing was imported. Next: choose change the answer and type a free name for the new Fleet.")
            if _use_recorded_fleet(context, fleet_id, wanted, profile, f"Fleet {fleet_id!r} is active and keeps serving; a different Fleet cannot be recorded under its name."):
                return
            context.say(f"Fleet {fleet_id!r} is active and keeps serving; a different Fleet cannot be recorded under its name, so this one is recorded as a new Fleet. "
                        "It grants no work until it is qualified and activated, each with its own plan and yes.")
            chosen = _choose_new_fleet_id(context, suggested)
            again = context.read_json(["fleet", "check-id", chosen])
            if again.code != 0 or not isinstance(again.data, dict) or again.data.get("available") is not True:
                said = again.data.get("message") if isinstance(again.data, dict) else None
                raise WizardError(f"{clean(str(said or f'The Fleet id {chosen!r} cannot be used.'))} Nothing was imported. Next: choose change the answer and type a free name "
                                  "for the new Fleet.")
            context.set_name("fleet_id", chosen)
            context.given["fleet_id"] = chosen          # the check after the import, and the next steps, read the new Fleet
            kept, fleet_id = fleet_id, chosen
        if _added_fleet(context) and fleet_id != _added_fleet(context):
            context.offer_for_attempt(ADD_FLEET_OFFER, fleet_id)          # the free name the person typed, kept for qualification and activation
        servers = _fleet_servers(context)[0] or [endpoint_id]
        refused = _narrowing(context, fleet_id, servers)
        if refused:
            raise WizardError(refused)
        outcome, draft = _draft(context, servers, fleet_id, profile)
        if draft is None:
            raise WizardError(_refusal_words(outcome, "`fleet draft` did not give a Fleet, so nothing was changed."))
        payload = draft["payload"]
        context.say("Nothing has been imported yet. This is the Fleet that would be recorded (it grants no work by itself; a Fleet does nothing until it is qualified and activated):")
        if _added_fleet(context):
            context.say("It is a NEW Fleet; the active Fleet is not changed and keeps serving. Before qualifying, run `forgecommand workers drain`, and afterward `forgecommand workers resume`.")
        elif kept:
            context.say(f"It is a NEW Fleet; Fleet {kept!r} is not changed and keeps serving until you activate the new one.")
        context.say(f"  Fleet {fleet_id!r}, deployment {profile!r}, network {payload.get('network')}")  # type: ignore[union-attr]
        for entry in payload.get("endpoints", []) if isinstance(payload, dict) else []:
            if isinstance(entry, dict):
                context.say(f"  model server {entry.get('endpoint_id')!r} at {entry.get('url')}, model {entry.get('model')!r}, roles {', '.join(map(str, entry.get('roles', [])))}")
        if not context.confirm_plan("Import this Fleet?"):
            raise WizardError("You did not say yes, so nothing was imported.")
        context.state_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        target = context.state_root / f"fleet-{fleet_id}.json"
        descriptor, temporary = tempfile.mkstemp(prefix=".fleet-", suffix=".tmp", dir=context.state_root)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(draft, sort_keys=True, indent=2) + "\n")
            os.replace(temporary, target)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(temporary)
            raise
        imported = context.run_confirmed(["fleet", "import", "--manifest", str(target), "--actor", _actor(), "--reason", _FLEET_REASON])
        if imported.code != 0:
            raise WizardError(_refusal_words(imported, "The command did not import the Fleet, so nothing was changed."))
        context.say(f"Imported. The Fleet is saved as {target}.")

    return Step(name="fleet-import", title="The server you just entered is part of an imported Fleet", phase=FLEET_PHASE, check=check, act=act,
                keep_or_change=("fleet_id", "deployment_profile_id"), change=_change_fleet, change_after_failure=_change_fleet_after_failure)


def _parse_time(value: object) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _qualification_fact(listing: object, endpoint_id: str, now: datetime) -> FactResult:
    """Whether the controller's own listing shows every role of ``endpoint_id`` qualified now, for the Fleet's newest manifest digest."""
    if not isinstance(listing, dict) or not isinstance(listing.get("manifest_digest"), str) or not isinstance(listing.get("records"), list):
        return FactResult(False, "`forgecommand qualification list` did not give a readable answer, so nothing is confirmed.")
    digest = listing["manifest_digest"]
    entry = next((item for item in listing.get("endpoints", []) if isinstance(item, dict) and item.get("endpoint_id") == endpoint_id), None)
    if entry is None or not isinstance(entry.get("roles"), list):
        return FactResult(False, f"The newest version of the Fleet does not name the model server {endpoint_id!r}.")
    ready = entry.get("dispatch_ready_roles")
    if not isinstance(ready, list):
        return FactResult(False, f"The controller could not confirm that it would accept the existing results for the model server {endpoint_id!r}, so the server is qualified again.")
    missing: list[str] = []
    unaccepted: list[str] = []
    for role in map(str, entry["roles"]):
        good = False
        for record in listing["records"]:
            if not isinstance(record, dict) or record.get("endpoint_id") != endpoint_id or role not in (record.get("roles") or []):
                continue
            expires = _parse_time(record.get("expires_at"))
            observed = _parse_time(record.get("observed_at"))
            if (record.get("manifest_digest") == digest and record.get("result") == "PASS" and record.get("availability") == "AVAILABLE"
                    and expires is not None and observed is not None and observed <= now < expires):
                good = True
                break
        if good and role not in ready:
            unaccepted.append(role)
        elif not good:
            missing.append(role)
    if unaccepted and not missing:
        return FactResult(False, f"The controller would not accept the existing result for the role(s) {', '.join(unaccepted)} (for example it was made by another build of ForgeCommand or "
                                 "another copy of the agent tool), so the server is qualified again.")
    if missing:
        return FactResult(False, f"No passing, unexpired qualification for the newest version of the Fleet covers the role(s): {', '.join(missing)}.")
    return FactResult(True, f"The model server {endpoint_id!r} is qualified for every role the Fleet names ({', '.join(map(str, entry['roles']))}), "
                            "bound to the newest version of the Fleet, and the controller counts the result as current.")


_MACHINE_ID = re.compile(r"[a-z][a-z0-9-]{0,62}")
_SERVICE_NAME = re.compile(r"[a-z][a-z0-9-]{0,47}")


_UNIT_UNPROVEN = "SETUP_WORKER_LISTENER_UNIT_UNPROVEN"       # setup_worker_listener.CODE + UNPROVEN: the unit is not what setup wrote
_WORKER_LISTEN = re.compile(r"--worker-listen[ =](\S+)")
_ENROLL_POLL_SECONDS = 2.0
_ENROLL_NOTE_SECONDS = 30.0


def _listener_address(context: StepContext) -> str | None:
    """The address the service unit's ExecStart line lists after --worker-listen, or None when the unit is missing, unreadable or has no listener.

    In the container (FC-41.3d8) it is the ``FORGECOMMAND_WORKER_ADDRESS`` the worker-listener compose overlay passes in, when ``FORGECOMMAND_WORKER_LISTEN`` is set and the address is HOST:PORT;
    the unit file is never read there.  Read only.  It uses the unit path and ExecStart reader the worker-listener command itself uses, so the two cannot disagree about where the unit is.
    """
    if _in_container(context):
        # The controller is this container's main process and there is no service unit: the compose overlay passes the address workers connect to in as FORGECOMMAND_WORKER_ADDRESS.
        from .workstation_setup import WORKER_ADDRESS_VARIABLE, WORKER_LISTEN_VARIABLE
        environment = context.environment
        address = environment.get(WORKER_ADDRESS_VARIABLE, "").strip()
        host, _, port = address.rpartition(":")
        if not environment.get(WORKER_LISTEN_VARIABLE) or not host.strip("[]") or not port.isdigit() or not 0 < int(port) < 65536:
            return None
        return address
    from . import setup_reset, setup_worker_listener
    from .errors import ConductorError
    try:
        text = Path(setup_reset.setup_roots(context.environment)["unit"]).read_text(encoding="utf-8")
    except (ConductorError, OSError, ValueError):
        return None
    found = _WORKER_LISTEN.search(setup_worker_listener._exec_line(text))
    return found.group(1) if found else None


def _lifetime_words(seconds: object) -> str:
    total = seconds if isinstance(seconds, int) and seconds > 0 else 3600
    if total >= 5400:
        return f"about {round(total / 3600)} hours"
    return f"about {max(1, round(total / 60))} minutes"


def _turn_on_listener(context: StepContext, row: dict[str, object]) -> str:
    """D9 step 1: make the controller listen for machines (the worker-listener command, plan then confirm).  Returns the address workers connect to."""
    if _in_container(context):
        # That command edits the service unit and restarts it with systemctl; a container has neither.  The listener is a start option of the controller process, set by the
        # worker-listener compose overlay, so the change is made from the host and the wizard is resumed.
        prefix = _compose(context)
        raise _hand_off(context, "The controller must listen for the model host's machine before that machine can enroll. In the container install that is a Compose file you add from "
                                 "the host, which recreates the controller container; your settings and data stay on the state volume. The listener uses TLS 1.3 with a client certificate. "
                                 "Publish it on the address of this host that the model host's machine reaches (an address such as 10.0.0.20 is a placeholder; do not use 0.0.0.0 unless "
                                 "the network is isolated). The settings step writes that choice to the .env file in the repository root, so every later Compose command keeps it. "
                                 "Plan it, apply the plan with the digest the plan prints, then start the controller:",
                        "sh deploy/compose/settings.sh plan --overlay worker-listener --worker-address <the host address the model host reaches, for example 10.0.0.20>",
                        "sh deploy/compose/settings.sh apply --confirm <digest from the plan> --overlay worker-listener --worker-address <the same address>",
                        f"{prefix} up -d",
                        action="reconfigure",
                        pod_why="The controller must listen for the model host's machine before that machine can enroll, and it does not yet. In the Kubernetes install the listener is a setting "
                                "chosen when the install is set up on your machine, so it is changed there, not from inside this pod. Your settings and data stay on the state volume.")
    context.say("The controller must listen for the other machine before it can enroll. It does not do that yet, so the next part adds it to the service the wizard set up.")
    default = urlsplit(str(row.get("url"))).hostname or ""
    try:
        ipaddress.ip_address(default)
    except ValueError:
        default = ""
    host = str(context.value("model_host_ip", "The network address of the machine that runs the model server (a number such as 192.0.2.5, not a name)", default=default or None)).strip()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        raise WizardError(f"{host[:80]!r} is not a network address. Give the address itself, for example 192.0.2.5, then choose retry.") from None
    args = ["setup", "worker-listener", "--model-host", host]
    outcome = context.read_json([*args, "--plan"])
    data = outcome.data
    error = data.get("error") if isinstance(data, dict) else None
    if outcome.code != 0 and isinstance(error, dict) and error.get("code") == _UNIT_UNPROVEN:
        # The service unit is not what setup wrote.  Say so, show what would be replaced, and replace it only on the person's own yes.
        context.say("The service unit was changed outside setup, so setup cannot be sure what it would overwrite. " + _refusal_words(outcome, ""))
        if not context.confirm_each("Replace the service unit? Setup keeps an exact copy first and gives you one command that puts it back.", "adopt_unit", verb="replace it"):
            raise WizardError("You did not say yes, so the service unit was not replaced. To do it later run: forgecommand setup worker-listener --model-host " + host + " --adopt --plan")
        context.withdraw_confirmation()
        args = [*args, "--adopt"]
        outcome = context.read_json([*args, "--plan"])
        data = outcome.data
    digest = data.get("digest") if isinstance(data, dict) else None
    if outcome.code != PLAN_EXIT_CODE or not isinstance(data, dict) or data.get("status") != "PLAN" or not isinstance(digest, str):
        raise WizardError(_refusal_words(outcome, "The command did not give a plan, so nothing was changed. Look at its message, then choose retry."))
    if isinstance(data.get("replaced_lines"), list):
        context.say("  lines that will be replaced:")
        for line in data["replaced_lines"][:41]:
            context.say("    " + clean(line)[:210])
    if isinstance(data.get("listeners_not_kept"), list):
        from .setup_worker_listener import NOT_KEPT_HEADER
        context.say(NOT_KEPT_HEADER)
        for note in data["listeners_not_kept"]:
            context.say(clean(note["what"]))
            if note["commands"]:
                context.say_commands(*note["commands"])
    context.say("Nothing has been changed yet. This is exactly what would change:")
    for label, key in (("service unit", "unit"), ("listens on", "listen"), ("start line before", "exec_before"), ("start line after", "exec_after"),
                       ("restart", "restart"), ("health check", "health_check"), ("if it fails", "rollback")):
        if isinstance(data.get(key), str):
            context.say(f"  {label}: {clean(data[key])}")
    if not context.confirm_plan("Turn the listener on and restart the controller service?"):
        raise WizardError("You did not say yes, so nothing was changed.")
    applied = context.apply_plan(args, digest)
    result = applied.data if isinstance(applied.data, dict) else {}
    listen = result.get("listen")
    if applied.code != 0 or result.get("status") != "LISTENING" or not isinstance(listen, str):
        said = result.get("next")
        raise WizardError(_refusal_words(applied, (said[0] if isinstance(said, list) and said and isinstance(said[0], str) else
                                                   "The listener was not turned on. Look at the service's log, then choose retry."))[:1200])
    context.say(f"The controller now listens for machines on {clean(listen)}.")
    if isinstance(result.get("rollback_command"), str):
        context.say("  To undo this change and bring the previous service settings back exactly, run: " + clean(result["rollback_command"]))
    return listen


def _codes_for(context: StepContext, machine: str) -> list[dict[str, object]]:
    rows, why = _rows(context, ["machine", "code", "list"], "codes")
    if rows is None:
        raise WizardError(why)
    return [item for item in rows if item.get("machine_id") == machine]


def _is_waiting(context: StepContext, machine: str) -> bool | None:
    """True when the controller lists ``machine`` as enrolled and waiting; False when it does not; None when the answer was not readable."""
    outcome = context.read_json(["machine", "pending"])
    data = outcome.data
    if outcome.code != 0 or not isinstance(data, dict) or not isinstance(data.get("machines"), list):
        return None
    return any(isinstance(item, dict) and item.get("machine_id") == machine for item in data["machines"])


def _make_code(context: StepContext, machine: str, listen: str) -> tuple[str, float]:
    """D9 step 2: make the one-time code and show it once.  Returns (when it expires as text, seconds it is valid).  The secret lives only in this function."""
    if not context.confirm_plan(f"Make a one-time code for the machine {machine!r} now?", verb="make it"):
        raise WizardError("You did not say yes, so no code was made.")
    made = context.run_confirmed(["machine", "code", "create", "--machine-id", machine])
    data = made.data if isinstance(made.data, dict) else {}
    secret = data.get("enrollment_secret")
    expires = data.get("expires_at")
    valid = data.get("valid_for_seconds")
    if made.code != 0 or not isinstance(secret, str) or not secret or not isinstance(expires, str):
        raise WizardError(_refusal_words(made, "The code could not be made, so nothing was changed."))
    seconds = float(valid) if isinstance(valid, (int, float)) and not isinstance(valid, bool) and valid > 0 else 3600.0
    context.warn("Here is the one-time code. It is shown only now and is not saved anywhere; copy it before you go on:")
    context.say("")
    context.say(f"      {clean(secret)}")
    context.say("")
    context.say(f"  The controller's address for machines: {clean(listen)}")
    context.say(f"  The code works once, for {_lifetime_words(valid)} (until {clean(time_words.words(expires))}).  If it is lost or runs out, the wizard makes a new one.")
    context.say("  On the machine that runs the model server, in a terminal, run one command. If ForgeCommand is not installed there yet:")
    context.say_commands("./install.sh --worker")
    context.say("  If it is installed:")
    context.say_commands("forgecommand-worker setup")
    context.say("  It asks for the controller's address (type the address above) and for the code (typing is hidden). Do not put the code in a file, a chat or a command line.")
    del secret
    return expires, seconds


def _wait_for_machine(context: StepContext, machine: str, expires: str, seconds: float, clock: Callable[[], float], sleep: Callable[[float], None]) -> bool:
    """D9 step 3: poll ``machine pending`` until ``machine`` is listed (True) or the code's life is over (False).  Ctrl-C leaves the code valid."""
    context.say(f"Waiting for the machine {machine!r} to enroll. At that machine you should see the prompts for the controller's address and the code, "
                "then its self-test, and then a message that it enrolled and is waiting for approval. Press Ctrl-C to stop waiting.")
    deadline = clock() + seconds
    next_note = clock() + _ENROLL_NOTE_SECONDS
    unreadable = 0
    try:
        while True:
            waiting = _is_waiting(context, machine)
            if waiting:
                context.say(f"The machine {machine!r} has enrolled and is waiting for approval.")
                return True
            unreadable = unreadable + 1 if waiting is None else 0
            if unreadable >= 3:
                raise WizardError("`forgecommand machine pending` did not give a readable answer three times in a row, so the wizard stopped waiting. "
                                  "Check that the controller database is readable, then choose retry.")
            if clock() >= deadline:
                return False
            if clock() >= next_note:
                context.say(f"Still waiting for {machine!r}. The code is valid until {clean(time_words.words(expires))}.")
                next_note = clock() + _ENROLL_NOTE_SECONDS
            sleep(_ENROLL_POLL_SECONDS)
    except KeyboardInterrupt:
        context.say(f"Stopped waiting. Nothing is undone. If the code has not been used it stays valid until {clean(time_words.words(expires))}; it works once.")
        raise


_RESTART_COMMAND = "systemctl --user restart forgecommand-workstation.service"
RESTART_COMMAND = _RESTART_COMMAND      # NF3e1: the same command, public so the Settings card names it without reaching for a private name

# FC-41.3a1 (D2 to D6): in the controller image (``FORGECOMMAND_CONTAINER=1``) the controller is the container's main process.  The wizard runs in an ``exec`` beside it, so it
# can neither start nor restart it, never touches a service manager or the Docker socket, and hands each such change to the person at the host as the exact commands below.
def _compose(context: StepContext) -> str:
    from .workstation_setup import host_compose_command
    return host_compose_command(context.environment)


_HOST_FOLDER = "On the machine that runs Docker, in the folder that holds deploy/compose,"


def _host_resume(context: StepContext) -> str:
    from .workstation_setup import host_resume_command
    return host_resume_command(context.environment)


def _in_container(context: StepContext) -> bool:
    """True only when the wizard's environment says ``FORGECOMMAND_CONTAINER=1`` (D2): one explicit signal, nothing guessed from the machine."""
    from .workstation_setup import container_mode
    return container_mode(context.environment)


def _in_kubernetes(context: StepContext) -> bool:
    """FC-41.4 (D3): True only when the wizard's environment says ``FORGECOMMAND_KUBERNETES=1`` (the chart sets it in the controller pod).  It wins over container mode, which the pod's image also sets."""
    from .workstation_setup import kubernetes_mode
    return kubernetes_mode(context.environment)


def _hand_off(context: StepContext, why: str, *host_steps: str, action: str, pod_why: str) -> NeedsInteractive:
    """D6: the wizard's existing "stop here and resume later" exit (a step's ``NeedsInteractive``: the place is saved, nothing after it runs, exit code 1, the resume
    command printed).  The exact host commands are said first, as a code block, then the line that says why the wizard stops; the caller raises what this returns.

    FC-41.4 (D3, r1-S2): in the Kubernetes install nothing but ``pod_why`` and the one host sentence is printed.  ``action`` (one of ``HOST_ACTIONS``) is recorded in the resume
    record for the host half, which maps it to its own fixed command; the pod never prints or supplies a command, and ``why`` and ``host_steps`` are not used there."""
    if _in_kubernetes(context):
        context.request_host_action(action)
        context.say(pod_why)
        context.say(f"To make this change, {_host_resume(context)}. The host side asks for your yes before it changes anything, then continues this wizard "
                    "(every step is checked again first, so nothing is repeated that is already done).")
        return NeedsInteractive("this change has to be made from your machine, which ends this wizard; your place is saved, so continue with the line above.")
    context.say(why)
    context.say(_HOST_FOLDER + " run:")
    context.say_commands(*host_steps)
    context.say("Then continue the wizard with this host command (it checks every step again first, so nothing is repeated that is already done):")
    context.say_commands(_host_resume(context))
    return NeedsInteractive("this change has to be made from the host, which ends this wizard; your place is saved, so continue with the host commands above.")


def _offer_restart(context: StepContext, listen: str, seams: tuple[Callable[..., tuple[int, str]], Callable[[str, int], bool]] | None,
                   clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep) -> None:
    """The listener was already on, so this wizard did not restart the controller.  The running controller reads its settings only when it starts, so one that started before
    the model server was declared does not know the server, and then sends the model host's machine no grant.  No read-only command shows what the running process knows,
    so the person is asked.  Yes restarts the wizard's own unit and checks that it came back; no says plainly what will not happen and the exact command."""
    from . import setup_worker_listener as swl
    if _in_container(context):
        # The wizard runs inside the container it would restart, so it cannot do this and never asks to.  What the running process knows still cannot be read, so the person is
        # asked once whether the restart already happened: that answer is what ends the hand-off after the wizard is resumed (without it every resume would hand off again).
        if context.choice("controller_restarted", f"Has the controller {'pod' if _in_kubernetes(context) else 'container'} been restarted since the model server settings were saved?", default=False):
            context.say("The controller was restarted after the settings were saved, so it uses the model server settings.")
            return
        raise _hand_off(context, "The controller reads its settings when it starts, so one that started before the model server was set up does not know the server, and then "
                                 "sends the model host's machine no grant. The controller is this container's main process, so it is restarted from the host:", f"{_compose(context)} restart forgecommand",
                         action="restart",
                         pod_why="The controller reads its settings when it starts, so one that started before the model server was set up does not know the server, and then sends the model "
                                 "host's machine no grant. The controller is this pod's main process, so the wizard cannot restart it from inside; it is restarted from your machine.")
    if not context.choice("restart_controller", "The controller reads its settings when it starts. Restart the controller service now so it uses the model server settings?", default=False):
        context.say("The service was not restarted. A controller that started before the model server was set up does not know the server, so the grant will not arrive "
                    "at the model host until the service restarts. To restart it, run:")
        context.say_commands(_RESTART_COMMAND)
        return
    runner, connector = seams if seams is not None else (run_systemctl, swl._tcp_accepts)
    environment = context.environment
    code, text = swl._systemctl(environment, runner, "restart", UNIT_NAME)
    if code != 0:
        raise WizardError(f"`{_RESTART_COMMAND}` failed ({swl._said(text)}), so the controller may not be running. Nothing else was changed. "
                          f"Look at `journalctl --user -u {UNIT_NAME}`, start the service yourself, then choose retry.")
    host, _, port = listen.rpartition(":")
    host = host.strip("[]")
    try:
        unspecified = ipaddress.ip_address(host).is_unspecified
        probe = ("::1" if ":" in host else "127.0.0.1") if unspecified else host
        number = int(port)
    except ValueError:
        probe, number = host, 0
    problem = swl._healthy(environment, runner, connector if number else None, probe, number, clock, sleep)
    if problem is not None:
        raise WizardError(f"The controller service was restarted but did not become healthy within {swl.HEALTH_SECONDS} seconds: {problem}. "
                          f"Look at `journalctl --user -u {UNIT_NAME}`, fix the cause, then choose retry.")
    context.say("The controller service was restarted and is running again; it now uses the model server settings.")


_RESTART_OFFERED = "restart_offered"


def _enroll_machine(context: StepContext, row: dict[str, object], clock: Callable[[], float], sleep: Callable[[float], None],
                    seams: tuple[Callable[..., tuple[int, str]], Callable[[str, int], bool]] | None = None, *, tag: str = "") -> None:
    """Contract D9 steps 1 to 3: the listener, the machine ID and its one-time code, and the wait for the enrollment.  The code is never kept.

    ``tag`` is ``@<endpoint id>`` when several servers are qualified in one run: the machine's name is then that server's own answer (``telemetry_machine@<id>``, no default),
    whether the person still has its code is asked per machine, and the controller's restart is offered once for the whole run."""
    listen = _listener_address(context)
    if listen is None:
        listen = _turn_on_listener(context, row)
    else:
        context.say(f"The controller already listens for machines on {clean(listen)}.")
        if not (tag and context.offered(_RESTART_OFFERED)):
            _offer_restart(context, listen, seams, clock, sleep)
            if tag:
                context.offer(_RESTART_OFFERED, "yes")
    machine = str(context.value(f"telemetry_machine{tag}", "A name for the machine that runs the model server (lower-case letters, digits and dashes)", default=None if tag else "model-server-1"))
    if not _MACHINE_ID.fullmatch(machine):
        raise WizardError(f"{machine[:80]!r} is not a usable machine ID. Use lower-case letters, digits and dashes, for example example-machine, then choose retry.")
    waiting = _is_waiting(context, machine)
    if waiting:
        context.say(f"The machine {machine!r} has already enrolled and is waiting for approval, so no new code is needed.")
        return
    codes = _codes_for(context, machine)
    if any(item.get("state") == "USED" for item in codes):
        # A used code is not proof that the machine is enrolled now: it may have been revoked since, or the record may be gone.  The machine's own record decides.
        detail = _machine_detail(context, machine)
        state = str(detail.get("state")) if detail is not None else None
        if state in _GRANTABLE_STATES:
            context.say(f"A code for {machine!r} was already used, and the machine is enrolled ({state.lower()}). No new code is needed.")
            return
        if state is not None:
            raise WizardError(f"A code for {machine!r} was used, but the machine is now {state.lower()}, so it cannot be used again under that name. Nothing was changed. "
                              "Choose retry and give the machine a new name; the wizard then makes a new code for it.")
        context.say(f"A code for {machine!r} was used, but the controller has no usable record of that machine now, so a new code is needed.")
        codes = [item for item in codes if item.get("state") != "USED"]
    unused = next((item for item in codes if item.get("state") == "ACTIVE" and isinstance(item.get("expires_at"), str)), None)
    if unused is not None:
        expires = str(unused["expires_at"])
        context.say(f"A one-time code for {machine!r} was made earlier and has not been used. It is valid until {clean(time_words.words(expires))}. The wizard cannot show it again.")
        if context.choice(f"have_code{'@' + machine if tag else ''}", "Do you still have that code?", default=False):
            moment = _parse_time(expires)
            left = (moment - datetime.now(UTC)).total_seconds() if moment is not None else 0.0
            if _wait_for_machine(context, machine, expires, max(left, 1.0), clock, sleep):
                return
            raise WizardError("The code ran out before the machine enrolled. Nothing was changed. Choose retry to make a new code.")
        if not context.confirm_plan("Stop the earlier code from working and make a new one?", verb="do it"):
            raise WizardError("You did not say yes, so nothing was changed.")
        token = unused.get("token_id")
        if not isinstance(token, str):
            raise WizardError("The earlier code could not be identified, so it was not replaced. Revoke it with `forgecommand machine code list` and `forgecommand machine code revoke`, then choose retry.")
        revoked = context.run_confirmed(["machine", "code", "revoke", "--token", token, "--reason", "replaced by a new code from the setup wizard"])
        if revoked.code != 0:
            raise WizardError(_refusal_words(revoked, "The earlier code could not be revoked, so no new code was made."))
    expires, seconds = _make_code(context, machine, listen)
    if not _wait_for_machine(context, machine, expires, seconds, clock, sleep):
        raise WizardError(f"The code ran out ({clean(time_words.words(expires))}) before the machine enrolled. Nothing was changed. "
                          "Choose retry to make a new code, then run the command at the model host again.")


_GRANTABLE_STATES = ("QUARANTINED", "APPROVED")
_TELEMETRY_GRANT_REASON = "Telemetry grant made by the setup wizard after the machine's key fingerprint was confirmed"
_TYPED_KEY = "machine_fingerprint_typed"


def _machine_detail(context: StepContext, machine: str) -> dict[str, object] | None:
    """The controller's enrollment record of ``machine`` (``machine show``), or None when it has none or the answer is not readable."""
    outcome = context.read_json(["machine", "show", "--machine-id", machine])
    data = outcome.data
    detail = data.get("enrollment") if outcome.code == 0 and isinstance(data, dict) else None
    return detail if isinstance(detail, dict) else None


def _current_key_tail(detail: dict[str, object]) -> str | None:
    """The last 16 hex digits of the CURRENT certificate's key fingerprint, or None when the record does not hold a well-formed one."""
    certificates = detail.get("certificates")
    for item in certificates if isinstance(certificates, list) else []:
        if isinstance(item, dict) and item.get("state") == "CURRENT":
            digest = item.get("public_key_sha256")
            return digest[-16:].lower() if isinstance(digest, str) and re.fullmatch(r"[0-9a-fA-F]{64}", digest) else None
    return None


def _self_test_words(detail: dict[str, object]) -> list[str]:
    tests = detail.get("self_test")
    lines: list[str] = []
    model_host = detail.get("role") == ROLE_MODEL_HOST
    for name, item in (tests.items() if isinstance(tests, dict) else []):
        if isinstance(item, dict) and len(lines) < 12:
            if model_host and item.get("ok") is not True and name == "model_runtime":     # (FC-44m3e: a model host runs no work, so it has no agent program; words only)
                lines.append(f"    {'not needed':<6} {clean(str(name))[:40]} - {NOT_NEEDED_ON_MODEL_HOST['detail']}")
                continue
            lines.append(f"    {'ok    ' if item.get('ok') is True else 'not ok'} {clean(str(name))[:40]} - {clean(str(item.get('detail', '')))[:100]}")
    return lines


def _check_identity_and_grant(context: StepContext, machine: str, endpoint_id: str) -> None:
    """D9 step 4 (FC-44j2a): confirm out of band that the machine that enrolled is the one the administrator set up, then make the telemetry grant.

    The machine shows the last 16 digits of its own key fingerprint on its own screen; the administrator types them here.  They are compared with the key the controller
    signed; a mismatch grants nothing.  The grant is made by the existing command at the person's terminal, and read back from the controller before it is believed.
    """
    detail = _machine_detail(context, machine)
    if detail is None or detail.get("state") not in _GRANTABLE_STATES:
        raise WizardError(f"The controller has no enrolled machine {machine!r} that can be given a grant (state: {clean(str(detail.get('state') if detail else 'not found')).lower()}). "
                          "Nothing was changed. Check `forgecommand machine list`, then choose retry.")
    held = detail.get("telemetry_grant")
    if isinstance(held, dict) and held.get("endpoint_id") == endpoint_id:
        context.say(f"The machine {machine!r} already has a telemetry grant for {endpoint_id!r} (until {clean(time_words.words(held.get('expires_at')))}), so no new grant is made.")
        return
    tail = _current_key_tail(detail)
    if tail is None:
        raise WizardError(f"The controller's record of {machine!r} holds no readable key fingerprint, so the machine cannot be checked and nothing was granted. Revoke it and enroll it again.")
    context.say(f"The machine {machine!r} enrolled. Its self-test said:")
    for line in _self_test_words(detail):
        context.say(line)
    if context.from_file:
        raise NeedsInteractive("The machine's key fingerprint must be read off that machine's own screen and typed by a person here, so an answers file cannot make the telemetry grant. "
                               "Nothing was granted. Run the wizard at a terminal to continue.")
    context.say("Before the controller trusts this machine, check that it is the machine you set up: at the model host, setup showed 'This machine's key fingerprint ends' with 16 hex digits "
                "(two groups of 8). Type them here exactly as that screen shows them.")
    typed = re.sub(r"\s+", "", str(context.value(_TYPED_KEY, "The 16 digits shown at the model host"))).lower()
    context.given.pop(_TYPED_KEY, None)         # never kept, never offered again, never reused on a retry
    context.previous.pop(_TYPED_KEY, None)
    if not hmac.compare_digest(typed.encode("utf-8", "replace"), tail.encode("ascii")):
        raise WizardError(f"The digits you typed do not match the key of the machine that enrolled as {machine!r}. The machine that enrolled may not be the one you set up, "
                          f"so nothing was granted. Revoke it (forgecommand machine revoke --machine-id {machine} --actor YOU --reason 'fingerprint did not match'), "
                          "then choose retry to make a new code.")
    context.say("The digits match. The next step gives the machine a telemetry grant: the controller may read its operating-system telemetry for this model server only. "
                "It is not an approval, and the machine gets no work. The grant lasts a year; Status warns a week before it ends. "
                "To keep it running, revoke it and grant it again before then: forgecommand machine telemetry-revoke --machine-id " + machine + " --actor YOU --reason 'why', "
                "then forgecommand machine telemetry-grant with the same machine and endpoint and --expires-days 365.")
    command = ["machine", "telemetry-grant", "--machine-id", machine, "--endpoint", endpoint_id, "--expires-days", "365", "--actor", _actor(), "--reason", _TELEMETRY_GRANT_REASON]
    context.say("The command is: forgecommand " + " ".join(command))
    if not context.confirm_plan(f"Give {machine!r} a telemetry grant for {endpoint_id!r}?", verb="grant it"):
        raise WizardError("You did not say yes, so nothing was granted.")
    done = context.passthrough(command)
    if done.code != 0:
        raise WizardError(f"The telemetry grant was not made (the command exited with {done.code}). Read the command's own message, fix what it names, then choose retry.")
    after = _machine_detail(context, machine)
    granted = after.get("telemetry_grant") if after else None
    if not isinstance(granted, dict) or granted.get("endpoint_id") != endpoint_id:
        raise WizardError("The command ended, but the controller does not show a telemetry grant for this machine, so the wizard does not count it as made. Check `forgecommand machine show`, then choose retry.")
    context.say(f"The grant is recorded (until {clean(time_words.words(granted.get('expires_at')))}).")


_SERVICE_WAIT_SECONDS = 900.0       # 15 minutes: long enough to set the worker up at the model host, short enough that a stuck wizard says so
_SERVICE_NOTE_SECONDS = 60.0


def _services_for(detail: dict[str, object] | None, endpoint_id: str) -> list[dict[str, object]]:
    """The entries of the machine's latest report that name ``endpoint_id`` (the report is untrusted evidence; anything not shaped like a service entry is ignored)."""
    listed = detail.get("services") if detail is not None else None
    return [item for item in (listed if isinstance(listed, list) else []) if isinstance(item, dict) and item.get("endpoint") == endpoint_id]


def _stamp(value: object) -> datetime | None:
    """A controller time stamp (ISO 8601 with an offset, as ``enrollment`` writes them) as an aware time, or None when it is missing, not text, not a time, or has no offset."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _wait_for_service(context: StepContext, machine: str, endpoint_id: str, clock: Callable[[], float], sleep: Callable[[float], None]) -> str:
    """D9 step 5: wait until a report the machine made AFTER its telemetry grant names a service for ``endpoint_id`` (read with ``machine show``) and return that service's name.

    FC-44j2c: only a fresh report counts.  ``last_report_at`` is the controller's own time of receiving the machine's latest report and ``telemetry_grant.granted_at`` the controller's time
    of the grant (both written by the controller to the whole second), so the report is fresh only when it is strictly later than the grant; a report in the same second as the grant
    is treated as older (it can cost one more report interval, never a pass on stale evidence).  A report that is older than the grant, or a time that is missing or cannot be read,
    is not used and the wizard keeps waiting; times that cannot be read three polls in a row stop the wait.  No grant for this endpoint at all is an error, because the machine would never
    report anything the controller may read.  No matching entry means keep waiting; two or more, or an entry with an unusable name, fail closed.  Ctrl-C leaves the wizard's resume line."""
    context.say(f"Next, the model host {machine!r} must describe the model server and report it. At that machine, `forgecommand-worker setup` should go on to the stage where it says the worker "
                f"started and is reporting a service for the endpoint {endpoint_id!r}. The wizard reads that report from the controller; it cannot see the machine's screen, and it uses only a "
                f"report the controller received after the telemetry grant. It waits up to {int(_SERVICE_WAIT_SECONDS // 60)} minutes. Press Ctrl-C to stop waiting.")
    deadline = clock() + _SERVICE_WAIT_SECONDS
    next_note = clock() + _SERVICE_NOTE_SECONDS
    unreadable = 0
    said_stale = False
    try:
        while True:
            detail = _machine_detail(context, machine)
            grant = detail.get("telemetry_grant") if detail is not None else None
            if detail is not None and (not isinstance(grant, dict) or grant.get("endpoint_id") != endpoint_id):
                raise WizardError(f"The controller shows no telemetry grant for {machine!r} that covers {endpoint_id!r} (it may have been revoked, have expired, or be for another model server), "
                                  "so a report from that machine cannot be used and the controller may not read its telemetry. Nothing was recorded. Give the machine a new grant "
                                  f"(forgecommand machine telemetry-grant --machine-id {machine} --endpoint {endpoint_id} --actor YOU --reason ...), then choose retry.")
            granted_at = _stamp(grant.get("granted_at")) if isinstance(grant, dict) else None
            reported = detail.get("last_report_at") if detail is not None else None
            reported_at = _stamp(reported)
            unreadable = unreadable + 1 if detail is None or granted_at is None or (reported is not None and reported_at is None) else 0
            if unreadable >= 3:
                raise WizardError(f"`forgecommand machine show` did not give a readable answer for {machine!r} three times in a row (including the times of the grant and of the machine's last report), "
                                  "so the wizard stopped waiting. Check that the controller database is readable and the machine is still enrolled, then choose retry.")
            found = _services_for(detail, endpoint_id)
            fresh = granted_at is not None and reported_at is not None and reported_at > granted_at
            if found and not fresh:
                if granted_at is not None and reported_at is not None and not said_stale:
                    context.say(f"The report on file from {machine!r} ({clean(str(reported))}) is older than the telemetry grant ({clean(str(grant.get('granted_at')))}), so the wizard does not use it. "
                                "It is waiting for the machine's next report; the worker reports about every minute.")
                    said_stale = True
                found = []
            if len(found) > 1:
                raise WizardError(f"The machine {machine!r} reports {len(found)} services for the endpoint {endpoint_id!r}. The controller cannot tell which one runs the model server, "
                                  "so nothing was recorded. At the model host, list one service for that endpoint in services.json, restart the worker, then choose retry.")
            if found:
                name = found[0].get("name")
                if not isinstance(name, str) or not _SERVICE_NAME.fullmatch(name):
                    raise WizardError(f"The machine {machine!r} reports a service for {endpoint_id!r} whose name is not usable ({clean(str(name))[:60]!r}), so nothing was recorded. "
                                      "At the model host, use a name of lower-case letters, digits and dashes (for example model-a) in services.json, restart the worker, then choose retry.")
                context.say(f"The machine {machine!r} reports the service {name!r} for {endpoint_id!r}.")
                return name
            if clock() >= deadline:
                late = (" The only report that named it was older than the telemetry grant, and no newer report arrived; check that the worker is running and reporting." if said_stale else "")
                raise WizardError(f"No report from {machine!r} made after its telemetry grant named a service for {endpoint_id!r} within {int(_SERVICE_WAIT_SECONDS // 60)} minutes.{late} Nothing was changed. "
                                  "At the model host check that `forgecommand-worker setup` reached the worker-started stage, that the worker is running (`systemctl --user status`), and that "
                                  f"services.json lists a service for {endpoint_id!r}. Then choose retry.")
            if clock() >= next_note:
                context.say(f"Still waiting for a report from {machine!r} that names a service for {endpoint_id!r}. At the model host, `forgecommand-worker setup` should be at the worker-started stage.")
                next_note = clock() + _SERVICE_NOTE_SECONDS
            sleep(_ENROLL_POLL_SECONDS)
    except KeyboardInterrupt:
        context.say("Stopped waiting. Nothing is undone; the machine stays enrolled and granted.")
        raise


def _probe_model(context: StepContext, endpoint_id: str, row: dict[str, object]) -> None:
    """The controller's own check, before anything is bound: it can reach the model server and the server serves the model the endpoint is configured for.

    This is the existing read-only ``model observe`` (the catalog read, the network policy and its limits stay the command's).  The configured model is passed as ``--model``, so the
    command refuses it unless the server's catalog lists it.  The exit code is not trusted: ``model observe`` also exits non-zero when the endpoint declares no harness or
    configuration identity source, which says nothing about the served model.  The wizard reads the JSON: an observed identity must name the model; with no identity (the usual case
    here) the catalog source must be free of problems."""
    served = row.get("served_model_id")
    if not isinstance(served, str) or not served or served == "pending":
        raise WizardError(f"The controller's configuration does not name the model that {endpoint_id!r} serves, so the controller cannot check that it reaches the same model the machine reports for. "
                          "Nothing was recorded. Run the model server step again, then choose retry.")
    outcome = context.read_json(["model", "observe", "--endpoint", endpoint_id, f"--model={served}"])
    data = outcome.data
    problems = data.get("problems") if isinstance(data, dict) else None
    if not isinstance(data, dict) or data.get("endpoint_id") != endpoint_id or not isinstance(problems, list):
        raise WizardError(_refusal_words(outcome, f"`forgecommand model observe` gave no readable answer for {endpoint_id!r}, so the controller cannot tell that it reaches the model server. "
                                                  "Nothing was recorded. Check that the model server is running and reachable from this machine, then choose retry."))
    observed = data.get("observed")
    catalog = [item for item in problems if isinstance(item, dict) and item.get("source") == "catalog"]
    if isinstance(observed, dict):
        reached = observed.get("served_model_id") == served
    else:
        reached = not catalog and all(isinstance(item, dict) for item in problems)
    if not reached:
        why = clean(str(catalog[0].get("reason")))[:300] if catalog else "the server's answer did not name that model"
        raise WizardError(f"The controller could not confirm that the model server {endpoint_id!r} serves {clean(served)[:80]!r} ({why}). It matters because the machine reports on the server "
                          "it runs, and the controller must reach the same model, or the check would measure a different one. Nothing was recorded. Check that the server at the endpoint's "
                          "address is running, reachable from this machine and serving that model, then choose retry.")
    context.say(f"The controller reached the model server {endpoint_id!r} and it serves {clean(served)[:80]!r}.")


_SECURE_FRONT_REASON = "Secure front chosen in the setup wizard"


def _refusal_code(outcome: object) -> str:
    data = getattr(outcome, "data", None)
    error = data.get("error") if isinstance(data, dict) else None
    code = error.get("code") if isinstance(error, dict) else None
    return code if isinstance(code, str) else ""


def _front_address(text: str) -> str:
    """``ADDRESS:PORT`` as the person typed it, or a WizardError in plain words.  This accepts only what ``setup endpoint tls --front`` accepts: a literal IPv4 address, or a literal
    IPv6 address in brackets, and a port from 1 to 65535.  A host name is refused here (the verb refuses it too, and a front certificate is signed for an address)."""
    clean_text = text.strip()
    host, _sep, port = clean_text.rpartition(":")
    try:
        if host.startswith("[") and host.endswith("]"):
            ipaddress.IPv6Address(host[1:-1])
        else:
            ipaddress.IPv4Address(host)
        valid = True
    except ValueError:
        valid = False
    if not valid or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise WizardError(f"{clean_text[:80]!r} is not an ADDRESS:PORT the secure front can use. Give the literal IP address and port the model host's front listens on, for example "
                          "10.42.0.10:8443 (an IPv6 address goes in brackets; a host name is not accepted). It is the one its worker configuration names; `forgecommand-worker front` "
                          "shows it. Then choose retry.")
    return clean_text


_FRONT_WAIT_SECONDS = 300.0
_FRONT_POLL_SECONDS = 15.0


def _wait_for_front(context: StepContext, endpoint_id: str, row: dict[str, object], clock: Callable[[], float], sleep: Callable[[float], None]) -> None:
    """After a FIRST switch to the secure front (the plan had no live check): the front has no certificate until the machine's next report after the controller has reloaded its
    configuration.  Retry the read-only probe about every 15 seconds for up to about 5 minutes; on time-out say plainly what is still missing."""
    context.say(f"The endpoint {endpoint_id!r} is switched, but the machine's front gets its certificate only from the machine's next report after the controller has reloaded this "
                "configuration. The wizard now waits (up to about 5 minutes) for the controller to reach the model server through the front.")
    deadline = clock() + _FRONT_WAIT_SECONDS
    while True:
        try:
            _probe_model(context, endpoint_id, row)
            return
        except WizardError:
            if clock() + _FRONT_POLL_SECONDS > deadline:
                raise WizardError(f"The endpoint {endpoint_id!r} is switched to the machine's secure front, but the controller could not reach the model server through it within about 5 minutes. "
                                  "The front has no certificate yet: the machine must report once more after the running controller has reloaded its configuration, and a controller that "
                                  "has not reloaded does not sign one. Wait for the machine's next report (the controller reloads its configuration by itself and needs no restart), then choose retry (the switch itself stays made). If the address you gave for the front was wrong, run the command shown above again with the right address in place of RIGHT-ADDRESS:PORT, then with --confirm and the digest that plan prints.") from None
        sleep(_FRONT_POLL_SECONDS)


def _refresh_url(context: StepContext, endpoint_id: str, row: dict[str, object]) -> None:
    """After the endpoint uses its secure front: ``row["url"]`` from ``setup endpoint list``, so the checks that follow test that address.  No readable answer stops
    the step (the move stays made; a retry reports it as already done) rather than letting the checks run against the old address."""
    listed, why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
    fresh = next((item for item in listed or [] if item.get("endpoint_id") == endpoint_id), None)
    if fresh is None or not isinstance(fresh.get("url"), str):
        raise WizardError(f"The endpoint {endpoint_id!r} uses the machine's secure front, but `forgecommand setup endpoint list` did not give its address "
                          f"({clean(why)[:200] or 'no entry for it'}), so the checks that follow could test the old one. Nothing more was changed. "
                          "Check that the list answers, then choose retry.")
    row["url"] = fresh["url"]


def _offer_secure_front(context: StepContext, endpoint_id: str, machine: str, row: dict[str, object], tag: str) -> bool:
    """ECO-D-071: after the machine has reported (so its front certificate is recorded), offer to move the endpoint to the machine's secure front with the existing
    ``setup endpoint tls`` verb.  Never fatal: every refusal is said in plain words and the wizard goes on with the address the endpoint has.  After a switch ``row`` is refreshed
    from ``setup endpoint list`` so the probe, the plain-HTTP note, the telemetry record and the qualification run read the new address.

    The answers file key is ``use_secure_front`` (``use_secure_front@<endpoint id>`` when several servers run).  Without a terminal and without that key nothing is switched.

    Returns True only when the endpoint was just switched by a plan with no live check (the first time: the front has no certificate yet), so the caller waits before probing."""
    key = f"use_secure_front{tag}"
    later = f"forgecommand setup endpoint tls {endpoint_id} --machine {machine} --front ADDRESS:PORT --plan"
    if not context.at_terminal and not context.from_file:
        context.say(f"The endpoint {endpoint_id!r} keeps the address it has. To move it to the machine's secure front later, run: {later}")
        return False
    if context.from_file:
        said = context.given_in_file(context.step.name, key)
        if said is None:
            context.say(f"The answers file has no {key!r}, so the endpoint {endpoint_id!r} keeps the address it has (its pinned https or plain http). "
                        f"To use the machine's secure front, set {key} to true in this step's inputs, or run later: {later}")
            return False
        if said is not True and said is not False:
            raise WizardError(f"The answer {key!r} in the answers file must be exactly true or false.")
        if said is False:
            context.say(f"The endpoint {endpoint_id!r} keeps the address it has, as the answers file says. To change that later, run: {later}")
            return False
    if not context.from_file and not context.choice(key, "Use the machine's secure front (recommended)?", default=True):
        context.say(f"The endpoint {endpoint_id!r} keeps the address it has. To move it later, run: {later}")
        return False
    # the controller cannot read the front's address from the machine's report (it is in the model host's own worker configuration), so it is asked for and never guessed
    front = _front_address(str(context.value(f"front{tag}", "The address and port of the machine's secure front, as ADDRESS:PORT (from the model host's worker configuration)")))
    later = later.replace("ADDRESS:PORT", front)
    args = ["setup", "endpoint", "tls", endpoint_id, "--machine", machine, "--front", front, "--reason", _SECURE_FRONT_REASON]
    outcome = context.read_json([*args, "--plan"])
    data = outcome.data
    digest = data.get("digest") if isinstance(data, dict) else None
    if outcome.code != PLAN_EXIT_CODE or not isinstance(data, dict) or data.get("status") != "PLAN" or not isinstance(digest, str):
        code = _refusal_code(outcome)
        if code.endswith("_UNCHANGED"):
            _refresh_url(context, endpoint_id, row)
            context.say(f"The endpoint {endpoint_id!r} already uses the machine's secure front ({_where(str(row.get('url')))}), so nothing needs to change.")
        elif code.endswith(("_FRONT_MISSING", "_FRONT_GRANT")):
            context.say(f"The machine {machine!r} has not yet reported a secure front for this endpoint's grant, so the endpoint keeps its pinned https or plain http address as it is. "
                        f"It matters only for how the traffic is protected; setup goes on. Once the machine has reported again, run: {later}")
        else:
            context.say(_refusal_words(outcome, "The command did not give a plan.") + f" The endpoint {endpoint_id!r} keeps the address it has; setup goes on. To try again later, run: {later}")
        return False
    _show_plan(context, data)
    try:
        if not context.confirm_each(f"Move the endpoint to the machine's secure front at {front}?", key, verb="move the endpoint to it"):
            context.say(f"The endpoint {endpoint_id!r} keeps the address it has. To move it later, run: {later}")
            return False
        applied = context.apply_plan(args, digest)
    finally:
        context.withdraw_confirmation()
    if applied.code != 0:
        context.say(_refusal_words(applied, "The command did not make the change, so nothing was changed.") + f" The endpoint {endpoint_id!r} keeps the address it has; setup goes on.")
        return False
    _refresh_url(context, endpoint_id, row)
    pending = data.get("live_check") is False
    context.say(f"The endpoint {endpoint_id!r} now uses the machine's secure front ({_where(str(row.get('url')))}). Traffic to the model server is encrypted and the machine proves who it is. "
                "The running controller reads the new address by itself before it starts new work, once no worker is running (no restart is needed); the checks below use the new address."
                + (f" If the front address you gave is wrong, run the command again with the right one: {later.replace(front, 'RIGHT-ADDRESS:PORT')}, then with --confirm and the digest that plan prints." if pending else ""))
    return pending


def _yes(context: StepContext, question: str, kind: str, tag: str, *, verb: str = "apply it") -> bool:
    """One change's yes.  One server: the step's own yes, as ever.  Several servers (``tag`` is ``@<endpoint id>``): that server's own yes, ``confirm_<kind>@<id>`` in an
    answers file, which the step's confirmation never covers."""
    return context.confirm_each(question, f"confirm_{kind}{tag}", verb=verb) if tag else context.confirm_plan(question, verb=verb)


_CONSENT_ONE = "1 of 2: record the telemetry source"
_CONSENT_TWO = "2 of 2: run the qualification"


def _qualify_remote(context: StepContext, endpoint_id: str, fleet_id: str, row: dict[str, object], clock: Callable[[], float] = time.monotonic,
                    sleep: Callable[[float], None] = time.sleep, seams: tuple[Callable[..., tuple[int, str]], Callable[[str, int], bool]] | None = None, *, tag: str = "",
                    collected: list[list[str]] | None = None) -> None:
    """A model server on another machine: its restarts, memory kills and swap use are read from the enrolled machine that runs it (FC-46g, FC-44j1).
    ``tag`` is ``@<endpoint id>`` when several servers are qualified in one run (every answer and yes is then this server's own).  With ``collected`` (QF-4b) the run is
    not started here: after this server's yes its command is appended to ``collected`` and the caller runs all of them together."""
    context.say(f"The model server {endpoint_id!r} ({_where(str(row.get('url')))}) runs on another machine. The check reads the server's restarts, out-of-memory kills and swap use, "
                "so that machine must be enrolled with ForgeCommand and allowed to report them. The wizard enrolls it now, one action at a time, waits for that machine's own report of the model server, and checks that the controller reaches it.")
    _enroll_machine(context, row, clock, sleep, seams, tag=tag)
    machine_prompt = "The enrolled machine ID that runs the model server (lower-case letters, digits and dashes)"
    _check_identity_and_grant(context, str(context.value(f"telemetry_machine{tag}", machine_prompt)), endpoint_id)
    machine = str(context.value(f"telemetry_machine{tag}", machine_prompt))
    if not _MACHINE_ID.fullmatch(machine):
        raise WizardError(f"{machine[:80]!r} is not a usable machine ID. Use the lower-case letters, digits and dashes the machine was enrolled with, for example example-machine, then choose retry.")
    service = _wait_for_service(context, machine, endpoint_id, clock, sleep)
    if _offer_secure_front(context, endpoint_id, machine, row, tag):
        _wait_for_front(context, endpoint_id, row, clock, sleep)
    else:
        _probe_model(context, endpoint_id, row)
    if urlsplit(str(row.get("url"))).scheme == "http" and context.given.get("accepted_url") is None:
        context.say("The server is reached over plain HTTP, so prompts and code cross your network unencrypted and anyone on that network could read them. Activating the Fleet later asks you to acknowledge that.")
    args = ["setup", "endpoint", "telemetry", endpoint_id, "--machine", machine, "--service", service, "--reason", _QUALIFICATION_REASON]
    outcome = context.read_json([*args, "--plan"])
    data = outcome.data
    digest = data.get("digest") if isinstance(data, dict) else None
    if outcome.code != PLAN_EXIT_CODE or not isinstance(data, dict) or data.get("status") != "PLAN" or not isinstance(digest, str):
        raise WizardError(_refusal_words(outcome, "The command did not give a plan, so nothing was changed."))
    two = data.get("unchanged") is not True       # both consents are asked only when the source still has to be recorded
    if not two:
        context.say(f"already recorded: machine {machine} service {service}")
    else:
        context.say(_CONSENT_ONE)
        _show_plan(context, data)
        try:
            if not _yes(context, "Record this machine and service as the model server's telemetry source?", "telemetry", tag):
                raise WizardError("You did not say yes, so nothing was changed.")
            applied = context.apply_plan(args, digest)
        finally:
            if tag:
                context.withdraw_confirmation()
        if applied.code != 0:
            raise WizardError(_refusal_words(applied, "The command did not make the change, so nothing was changed."))
    if two:
        context.say("Recorded.")
        context.say(_CONSENT_TWO)
    context.say(("This" if two else "Next, this") + " runs ForgeCommand's built-in quick check against the model server: it sends it test requests, takes several minutes (each test request stops at its time limit; the run states its estimate after the first request), and loads the server meanwhile. "
                "It records the result in the controller. It does not activate anything.")
    run_args = ["qualification", "run", "--endpoint", endpoint_id, "--fleet-id", fleet_id, "--telemetry-machine", machine, "--machine-service", service,
                "--actor", _actor(), "--reason", _QUALIFICATION_REASON]
    try:
        if not _yes(context, "Run the qualification now?", "qualification", tag):
            raise WizardError("You did not say yes, so the qualification was not run (the telemetry source stays recorded).")
        if collected is not None:
            collected.append([*context.defer_passthrough(run_args), "--progress-lines"])     # QF-4c: the runs are piped, so each case line is asked for
            return
        done = context.passthrough(run_args)
    finally:
        if tag:
            context.withdraw_confirmation()
    if done.code != 0:
        said = shown_output(done)
        if said:
            context.say("The command said: " + said)
        raise WizardError(f"The qualification did not pass (the command exited with {done.code}). Read the command's own message, fix what it names, then choose retry.")


def _qualification_targets(context: StepContext, fleet_id: str, servers: Sequence[str]) -> tuple[list[str], dict[str, object] | None, str]:
    """Several servers (first run): every model server in the newest version of the Fleet, in the Fleet's order, and the controller's qualification listing, or ``([], None, why)``.

    Fails closed: an unreadable listing, a version that does not name a declared server (it was imported before that server was added), or a server the inference policy
    refuses (one line, one next) is a reason, never a guess."""
    outcome = context.read_json(["qualification", "list", "--fleet-id", fleet_id])
    listing = outcome.data if isinstance(outcome.data, dict) else None
    endpoints = listing.get("endpoints") if listing is not None else None
    if outcome.code != 0 or listing is None or not isinstance(endpoints, list):
        return [], None, _refusal_words(outcome, "`forgecommand qualification list` did not give a readable answer, so nothing is confirmed.")
    targets = [str(item["endpoint_id"]) for item in endpoints if isinstance(item, dict) and isinstance(item.get("endpoint_id"), str)]
    if not targets or len(targets) != len(endpoints) or len(set(targets)) != len(targets):
        return [], None, "`forgecommand qualification list` did not name the Fleet's model servers readably, so nothing is confirmed."
    absent = [name for name in servers if name not in targets]
    if absent:
        return [], None, (f"The newest version of Fleet {clean(fleet_id)!r} does not name {_names_list(absent)}, so it was imported before they were declared. "
                          "Next: run the Fleet import step again, then qualify.")
    refused, unread = _policy_view(context)
    if refused is None:
        return [], None, f"The controller's inference policy could not be read ({unread}), so no model server can be shown as allowed. {_POLICY_RETRY}"
    blocked = [name for name in targets if name in refused]
    if blocked:
        return [], None, (f"{_refused_words(blocked[0], refused[blocked[0]])} Next: allow the server with `forgecommand setup endpoint add ENDPOINT_ID --url ADDRESS --private-target ADDRESS` (`forgecommand doctor` says what it needs), "
                          f"or remove {clean(blocked[0])!r} from this setup, then choose retry.")
    return targets, listing, ""


def _every_server_fact(listing: object, targets: Sequence[str], now: datetime) -> FactResult:
    """True only when every server in the newest version is qualified for every role it declares (each one by ``_qualification_fact``)."""
    problems = []
    for name in targets:
        result = _qualification_fact(listing, name, now)
        if not result.done:
            problems.append(f"{name!r}: {result.reason}")
    if problems:
        return FactResult(False, f"{len(problems)} of the {len(targets)} model servers in the Fleet are not qualified yet. " + " ".join(problems))
    return FactResult(True, f"Every model server in the newest version of the Fleet ({_names_list(targets)}) is qualified for every role it declares, "
                            "bound to that version, and the controller counts each result as current.")


def _refuse_in_container(context: StepContext, endpoint_id: str) -> None:
    if _in_container(context):
        # The quick check reads restarts and memory use from a systemd unit on this machine; a container has none, and a loopback address inside it is the container itself.
        raise WizardError(f"The model server {clean(endpoint_id)!r} is at an address that means this container itself, which runs no model server and has no service manager "
                          "for the check to read, so nothing was run and nothing was changed. A server on the host or on another machine is declared by an address the container can reach.")


def _local_plan(context: StepContext, endpoint_id: str) -> tuple[list[str], dict[str, object]]:
    """FC-49r4c R11: the plan that finds (never asks for) the service on this machine that runs the model server.  Returns the command words and the plan, or raises with the command's own words."""
    args = ["setup", "endpoint", "telemetry", endpoint_id, "--local", "--reason", _QUALIFICATION_REASON]
    outcome = context.read_json([*args, "--plan"])
    data = outcome.data
    if (outcome.code != PLAN_EXIT_CODE or not isinstance(data, dict) or data.get("status") != "PLAN" or not isinstance(data.get("digest"), str) or not isinstance(data.get("unit"), str)
            or not isinstance(data.get("system"), bool) or not (data.get("container") is None or isinstance(data.get("container"), str))):
        raise WizardError(_refusal_words(outcome, "The command did not name the service that runs the model server, so nothing was changed."))
    return args, data


def _record_local(context: StepContext, endpoint_id: str, tag: str, *, then_run: bool = False) -> tuple[str, bool, str | None, bool]:
    """The service unit, whether it is a system service and the container (or None) for one local server, found by ForgeCommand and recorded with one yes, and whether
    that yes was the first of two (``then_run``: the qualification is asked next).  When the entry is already recorded that way (D9) it says so and asks nothing.
    With several servers each is asked under its own keyed yes."""
    _refuse_in_container(context, endpoint_id)
    args, data = _local_plan(context, endpoint_id)
    unit, system, container = str(data["unit"]), bool(data["system"]), data.get("container") if isinstance(data.get("container"), str) else None
    sentence = clean(str(data.get("sentence") or ""))[:300]
    if data.get("unchanged") is True:
        context.say(f"already recorded: {sentence}")
        return unit, system, container, False
    if then_run:
        context.say(_CONSENT_ONE)
    _show_plan(context, data)
    if sentence:
        context.say(sentence)
    try:
        if not _yes(context, "Record this as the model server's telemetry source?", "telemetry", tag):
            raise WizardError("You did not say yes, so nothing was changed.")
        applied = context.apply_plan(args, str(data["digest"]))
    finally:
        if tag:
            context.withdraw_confirmation()
    if applied.code != 0:
        raise WizardError(_refusal_words(applied, "The command did not make the change, so nothing was changed."))
    return unit, system, container, then_run


def _local_container_fact(context: StepContext, endpoint_id: str) -> FactResult | None:
    """A local server's recorded source must name the container when the listener is one: None when it does (or the listener is not a container), else the reason it is not done."""
    try:
        _args, data = _local_plan(context, endpoint_id)
    except WizardError as exc:
        return FactResult(False, f"The service that runs the model server {clean(endpoint_id)!r} could not be found, so its telemetry source is not confirmed: {clean(str(exc))[:400]}")
    if data.get("container") and data.get("unchanged") is not True:
        return FactResult(False, f"The model server {clean(endpoint_id)!r} {clean(str(data.get('sentence') or ''))[:200]}, but its recorded telemetry source does not name the container, so its own memory cannot be read. "
                                 "Run forgecommand setup and choose the qualification step: it finds the container and asks you to confirm it.")
    return None


def _qualify_local(context: StepContext, endpoint_id: str, fleet_id: str, unit: str, system: bool, container: str | None, second: bool, tag: str,
                   collected: list[list[str]] | None = None) -> None:
    if second:
        context.say(_CONSENT_TWO)
    context.say("This runs ForgeCommand's built-in quick check against the model server" + (f" {clean(endpoint_id)!r}" if tag else "")
                + ": it sends it test requests, takes several minutes (each test request stops at its time limit; the run states its estimate after the first request), and loads the server meanwhile. It records the result in the controller. It does not activate anything.")
    args = ["qualification", "run", "--endpoint", endpoint_id, "--fleet-id", fleet_id, "--service-unit", unit,
            *(["--system-service"] if system else []), *(["--container", container] if container else []), "--actor", _actor(), "--reason", _QUALIFICATION_REASON]
    try:
        if not _yes(context, "Run the qualification now?", "qualification", tag):
            raise WizardError("You did not say yes, so nothing was run.")
        if collected is not None:
            collected.append([*context.defer_passthrough(args), "--progress-lines"])     # QF-4c
            return
        done = context.passthrough(args)
    finally:
        if tag:
            context.withdraw_confirmation()
    if done.code != 0:
        said = shown_output(done)
        if said:       # an answers file has no terminal, so the command's own words were captured: show them
            context.say("The command said: " + said)
        raise WizardError(f"The qualification did not pass (the command exited with {done.code}). Read the command's own message, fix what it names, then choose retry.")


def _local_boot_id() -> str | None:
    """This machine's boot id (Linux), or None when it cannot be read.  A container shares its host kernel's boot id, so a controller in a container still reads its host's."""
    try:
        text = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    except (OSError, ValueError):
        return None
    return text or None


def _reported_boot_id(detail: dict[str, object] | None) -> str | None:
    """The boot id a machine's newest report claims (untrusted text), or None when absent or malformed."""
    facts = detail.get("facts") if detail is not None else None
    telemetry = facts.get("telemetry") if isinstance(facts, dict) else None
    boot = telemetry.get("boot_id") if isinstance(telemetry, dict) else None
    return boot.strip() or None if isinstance(boot, str) else None


def _machine_names(context: StepContext, rows: Sequence[dict[str, object]], pending: Sequence[str], boots: dict[str, str] | None = None) -> dict[str, str]:
    """Several servers: before anything changes, the enrolled machine each pending server on another machine runs on (its keyed answer, no default).  Two servers that name
    the same machine are refused, and so is a machine whose telemetry grant already covers another server of this Fleet: the controller holds one telemetry grant per
    machine, so one machine cannot serve two model servers yet (R6).  Reads only; no grant, code or listener is touched."""
    found: dict[str, str] = {}
    for name in pending:
        row = next((item for item in rows if item.get("endpoint_id") == name), None)
        if row is None:
            raise WizardError(f"The model server {clean(name)!r} could not be found in the controller's configuration, so it cannot be qualified. Run the model server step first.")
        if urlsplit(str(row.get("url"))).hostname in THIS_MACHINE:
            continue
        machine = str(context.value(f"telemetry_machine@{name}", f"The enrolled machine ID that runs the model server {clean(name)!r} (lower-case letters, digits and dashes)")).strip()
        if not _MACHINE_ID.fullmatch(machine):
            raise WizardError(f"{machine[:80]!r} is not a usable machine ID. Use lower-case letters, digits and dashes, for example example-machine, then choose retry.")
        other = next((first for first, used in found.items() if used == machine), None)
        if other is not None:
            raise WizardError(f"The model servers {clean(other)!r} and {clean(name)!r} both name the machine {machine!r}. The controller can give one machine a telemetry grant for one "
                              "model server only, so two model servers on one machine are not supported yet, and nothing was changed. Give each server its own machine, "
                              "or leave one of them out of this setup.")
        found[name] = machine
    for name, machine in found.items():
        detail = _machine_detail(context, machine)
        reported = _reported_boot_id(detail)
        if boots is not None and reported is not None:
            boots[name] = reported
        held = detail.get("telemetry_grant") if detail is not None else None
        covered = held.get("endpoint_id") if isinstance(held, dict) else None
        if isinstance(covered, str) and covered != name and covered in {item.get("endpoint_id") for item in rows}:
            raise WizardError(f"The machine {machine!r} already has a telemetry grant for the model server {clean(covered)!r}. The controller can give one machine a telemetry grant for one "
                              f"model server only, so it cannot also serve {clean(name)!r} yet, and nothing was changed. Give {clean(name)!r} its own machine.")
    return found


def _parallel_limit(context: StepContext) -> tuple[int, str]:
    """QF-4b: how many qualification runs may go at once, read through the controller's own command (never from the file); ``(1, why)`` when it cannot be read."""
    outcome = context.read_json(["setup", "setting", "list"])
    rows = outcome.data.get("settings") if outcome.code == 0 and isinstance(outcome.data, dict) else None
    row = next((item for item in rows if isinstance(item, dict) and item.get("key") == "qualification_parallel"), None) if isinstance(rows, list) else None
    value = row.get("current") if row is not None else None
    if isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 8:
        return value, ""
    return 1, ("the controller did not report how many may run at the same time, so they run one after the other; set it with: forgecommand setup setting qualification_parallel --set 2")


def _qualification_step(clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                        seams: tuple[Callable[..., tuple[int, str]], Callable[[str, int], bool]] | None = None) -> Step:
    def check(context: StepContext) -> FactResult:
        endpoint_id, fleet_id, _profile, why = _fleet_inputs(context, qualify=True)
        if why:
            return FactResult(False, why)
        servers = _fleet_servers(context)[0]
        if servers:
            targets, listing, why = _qualification_targets(context, fleet_id, servers)
            if listing is None:
                return FactResult(False, why)
            fact = _every_server_fact(listing, targets, datetime.now(UTC))
            if not fact.done:
                return fact
            rows, _why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
            if rows is None:
                return FactResult(False, f"{clean(_why)[:300]} So whether the telemetry source names the container is not confirmed.")
            for row in rows:
                if row.get("endpoint_id") in targets and urlsplit(str(row.get("url"))).hostname in THIS_MACHINE:
                    problem = _local_container_fact(context, str(row["endpoint_id"]))
                    if problem is not None:
                        return problem
            return fact
        outcome = context.read_json(["qualification", "list", "--fleet-id", fleet_id])
        if outcome.code != 0:
            return FactResult(False, _refusal_words(outcome, "`forgecommand qualification list` did not give a readable answer, so nothing is confirmed."))
        fact = _qualification_fact(outcome.data, endpoint_id, datetime.now(UTC))
        if not fact.done:
            return fact
        rows, _why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
        if rows is None:
            return FactResult(False, f"{clean(_why)[:300]} So whether the telemetry source names the container is not confirmed.")
        row = next((item for item in rows if item.get("endpoint_id") == endpoint_id), None)
        if row is not None and urlsplit(str(row.get("url"))).hostname in THIS_MACHINE:
            return _local_container_fact(context, endpoint_id) or fact
        return fact

    def act_several(context: StepContext, fleet_id: str, servers: Sequence[str]) -> None:
        """Several servers: each one that is not yet qualified, in the Fleet's order.  Everything is asked (and the machines checked) before the first change."""
        targets, listing, why = _qualification_targets(context, fleet_id, servers)
        if listing is None:
            raise WizardError(why)
        rows, why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
        if rows is None:
            raise WizardError(why)
        now = datetime.now(UTC)
        pending = [name for name in targets if not _qualification_fact(listing, name, now).done]
        context.say(f"The Fleet has {len(targets)} model servers ({_names_list(targets)}). Each is qualified on its own, in this order, with its own answers and its own yes."
                    + (f" Already qualified: {_names_list([name for name in targets if name not in pending])}." if len(pending) < len(targets) else ""))
        boots: dict[str, str] = {}
        machines = _machine_names(context, rows, pending, boots)
        own_boot = _local_boot_id() if boots else None
        for name in pending:
            if name not in machines:
                _refuse_in_container(context, name)
        jobs: list[RunJob] = []
        for name in pending:
            row = next(item for item in rows if item.get("endpoint_id") == name)
            tag = f"@{name}"
            context.say(f"Model server {clean(name)!r} ({targets.index(name) + 1} of {len(targets)}):")
            collected: list[list[str]] = []
            if name in machines:
                _qualify_remote(context, name, fleet_id, row, clock, sleep, seams, tag=tag, collected=collected)
            else:
                _qualify_local(context, name, fleet_id, *_record_local(context, name, tag, then_run=True), tag, collected)
            # servers read from the same machine never run together (one machine's swap, memory-kill and restart counters would mix); the controller's own machine is "" and a
            # server whose machine is not told apart is treated as sharing it
            group = machines.get(name, "")
            if own_boot is not None and boots.get(name) == own_boot:       # QF-4d: the "other" machine reports this controller's own boot, so it shares its swap and memory: queue it with the local runs
                group = ""
                context.say(f"The machine {clean(machines[name])!r} reports the same boot as this controller's machine, so the model server {clean(name)!r} is qualified after the local runs here, not alongside them.")
            jobs.extend(RunJob(name, command, group) for command in collected)
        if not jobs:
            return
        limit, limit_why = _parallel_limit(context)
        if len(jobs) > 1:
            context.say(f"Now the {len(jobs)} qualification runs start, " + (f"at most {limit} at the same time" if limit > 1 else "one at a time")
                        + (f" ({limit_why})" if limit_why else "") + ". Each line is shown with the model server's name in front. Servers on this machine, or on one machine, take their turn one after the other. "
                        "Ctrl-C stops every run that is going.")
        context.run_together(jobs, limit)
        context.note_qualified_fleet(fleet_id)      # reached only when every run passed

    def act(context: StepContext) -> None:
        _with_agent_tool_question(context, lambda: act_one(context))

    def act_one(context: StepContext) -> None:
        endpoint_id, fleet_id, _profile, why = _fleet_inputs(context, qualify=True)
        if why:
            raise WizardError(why)
        servers = _fleet_servers(context)[0]
        if servers:
            act_several(context, fleet_id, servers)
            return
        rows, why = _rows(context, ["setup", "endpoint", "list"], "endpoints")
        if rows is None:
            raise WizardError(why)
        row = next((item for item in rows if item.get("endpoint_id") == endpoint_id), None)
        host = urlsplit(str(row.get("url"))).hostname if row else None
        if host not in THIS_MACHINE:
            if row is None:
                raise WizardError("The model server could not be found in the controller's configuration, so it cannot be qualified. Run the model server step first.")
            _qualify_remote(context, endpoint_id, fleet_id, row, clock, sleep, seams)
        else:
            _qualify_local(context, endpoint_id, fleet_id, *_record_local(context, endpoint_id, "", then_run=True), "")
        context.note_qualified_fleet(fleet_id)      # reached only when the run passed

    return Step(name="qualification", title="The model server is qualified for the Fleet", phase=FLEET_PHASE, check=check, act=act, needs_agent_program=True)


# ----------------------------------------------------------------------------- the activation step and the final check (slice e2)

def _switch_sentence(context: StepContext) -> tuple[str, bool]:
    """``(what the pause and drain switches say now, whether one of them holds work back)``; unread switches are said to be unread."""
    found = read_switches(context.read_json)
    if found is None:
        return "Whether the controller is paused or its workers are drained could not be read (`forgecommand status` shows both).", True
    return switch_words(*found), any(found)


_NETWORK_WORDS = {"LOOPBACK": "this computer only (loopback)", "PRIVATE": "your private network"}
_SIGN_IN_WORDS = {"LOCAL_ADMIN": "local administrator"}


def posture_words(posture: dict[str, object]) -> str:
    """The Fleet's network, encryption and sign-in in plain words, as the Status page says them; an unknown value is shown as lower-case words."""
    def words(value: object, known: dict[str, str]) -> str:
        text = clean(value)
        return known.get(text, text.replace("_", " ").lower())
    tls = posture.get("tls")
    encryption = "encrypted" if tls is True else "not encrypted" if tls is False else words(tls, {})
    return f"{words(posture.get('network'), _NETWORK_WORDS)}, {encryption}, sign-in: {words(posture.get('auth'), _SIGN_IN_WORDS)}"


_ACTIVATION_REASON = "Activated by the setup wizard"
_HEX64 = re.compile(r"[0-9a-f]{64}")
_CONFIRMATION_WORDS = {
    "FLEET_ACTIVATION": "FLEET_ACTIVATION: the Fleet may take work. Activating starts no work by itself and does not pause or resume the controller.",
    "LAN_HTTP_DATA_BOUNDARY": "LAN_HTTP_DATA_BOUNDARY: data crosses the network unencrypted. Prompts and code are sent to a model server over plain HTTP, which anyone on that network could read.",
    "PROFILE_CHANGE": "PROFILE_CHANGE: the controller's deployment profile changes to the one this Fleet names.",
}
_FLEET_NOTE = re.compile(r"needs \d+ confirmation\(s\)[^:]*: ([A-Z_, ]+)\.")
_Read = Callable[[Sequence[str]], CommandOutcome]


def _short(digest: str) -> str:
    return digest[:12]


NEW_FLEET_NOT_ACTIVE = "is qualified but not active yet."     # the words of a Fleet made in this run that is not the active one (the wizard then skips its "done when you stopped" lead-in)


def _active_fleet(read: _Read, fleet_id: str | None) -> tuple[tuple[str, str, str] | None, str]:
    """A fresh controller read of the active Fleet: ``((fleet id, active manifest digest, newest manifest digest), "")``, or ``(None, why)``.

    The Fleet counts as active only when ``fleet list`` names it active and ``fleet status`` for that exact version says ACTIVE (a Fleet whose
    activation was invalidated, or deactivated, is not).  ``fleet_id`` None accepts whichever Fleet is active.
    """
    listed = read(["fleet", "list"])
    error = listed.data.get("error") if isinstance(listed.data, dict) else None
    if isinstance(error, dict) and error.get("code") == "DATABASE_MISSING":
        return None, "The controller has no database yet, so no Fleet is active."
    data = listed.data if isinstance(listed.data, dict) else None
    fleets = data.get("fleets") if data is not None else None
    if listed.code != 0 or data is None or not isinstance(fleets, list):
        return None, _refusal_words(listed, "`forgecommand fleet list` did not give a readable answer, so nothing is confirmed.")
    active = data.get("active_fleet_id")
    if not isinstance(active, str) or not active:
        return None, "No Fleet is active in the controller."
    if fleet_id is not None and active != fleet_id:
        return None, f"The new Fleet {fleet_id!r} {NEW_FLEET_NOT_ACTIVE} The active Fleet is {active!r}."
    row = next((item for item in fleets if isinstance(item, dict) and item.get("fleet_id") == active and item.get("state") == "ACTIVE"), None)
    running, newest = (row.get("active_manifest_digest"), row.get("manifest_digest")) if row is not None else (None, None)
    if not (isinstance(running, str) and isinstance(newest, str) and _HEX64.fullmatch(running) and _HEX64.fullmatch(newest)):
        return None, f"The controller names {active!r} as active but gave no readable version for it, so nothing is confirmed."
    status = read(["fleet", "status", "--fleet-id", active, "--manifest-digest", running])
    body = status.data if isinstance(status.data, dict) else None
    if status.code != 0 or body is None or body.get("activation") != "ACTIVE" or body.get("fleet_id") != active or body.get("manifest_digest") != running:
        return None, _refusal_words(status, f"The controller does not show Fleet {active!r} (version {_short(running)}) as active.")
    return (active, running, newest), ""


def _plan_types(outcome: CommandOutcome) -> list[str]:
    """The confirmation types ``fleet plan-activate`` says the plan needs (its note on the error stream), or [] when it did not say."""
    found = _FLEET_NOTE.search(outcome.stderr or "")
    return sorted({word.strip() for word in found.group(1).split(",") if word.strip()}) if found else []


def _plan(read: _Read, fleet_id: str, digest: str, ids: Sequence[str]) -> tuple[dict[str, object], list[str]]:
    outcome = read(["fleet", "plan-activate", "--fleet-id", fleet_id, "--manifest-digest", digest, *[word for item in ids for word in ("--confirm-id", item)]])
    plan = outcome.data if isinstance(outcome.data, dict) else None
    if (outcome.code != 0 or plan is None or plan.get("fleet_id") != fleet_id or plan.get("manifest_digest") != digest
            or not isinstance(plan.get("plan_digest"), str) or not _HEX64.fullmatch(str(plan.get("plan_digest")))):
        raise WizardError(_refusal_words(outcome, "`forgecommand fleet plan-activate` did not give a plan for this Fleet version, so nothing was activated."))
    types = _plan_types(outcome)
    unknown = [item for item in types if item not in _CONFIRMATION_WORDS]
    if not types or unknown:
        raise WizardError("The controller asked for a confirmation this wizard cannot explain "
                          f"({', '.join(unknown) or 'none was named'}), so nothing was activated. Use the `forgecommand fleet plan-activate` commands yourself.")
    return plan, types


def _manual_commands(fleet_id: str) -> tuple[str, ...]:
    """Activating by hand: the plan is saved with a new confirmation id, the id is confirmed against that file, and activate is given the file's digest.
    Only the digest is a stand-in (``the-plan-digest``): it does not exist until the person has planned."""
    token = uuid.uuid4().hex[:12]
    by = f"--actor {shlex.quote(_actor())} --reason {shlex.quote('Activated by hand after the setup wizard')}"
    expires = (datetime.now(UTC) + timedelta(hours=24)).isoformat(timespec="seconds")
    return (f"forgecommand fleet plan-activate --fleet-id {shlex.quote(fleet_id)} --confirm-id hand-{token} --json > activation-plan.json",
            f"forgecommand fleet confirm-activation --confirmation-id hand-{token} --confirmation-type FLEET_ACTIVATION --plan activation-plan.json --expires-at {expires} {by}",
            f"forgecommand fleet activate --event-id activate-hand-{token} --plan activation-plan.json --confirm the-plan-digest {by}")


def _write_private(directory: Path, name: str, body: object) -> Path:
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = directory / name
    descriptor, temporary = tempfile.mkstemp(prefix=".plan-", suffix=".tmp", dir=directory)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(body, sort_keys=True, indent=2) + "\n")
        os.replace(temporary, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise
    return target


def _activation_step() -> Step:
    def fleet_of(context: StepContext) -> str:
        servers, why = _fleet_servers(context)       # several servers declared in this run: the Fleet is named after the first, as the import named it
        if why:
            raise WizardError(why)
        if servers and _added_fleet(context):        # servers added to a set-up Fleet: the NEW Fleet is the one to activate (it supersedes the active one)
            return str(_added_fleet(context))
        endpoint_id = servers[0] if servers else _endpoint_default(context)[0]
        return _existing_fleet(context, endpoint_id) if endpoint_id else context.reused("fleet_id", DEFAULT_FLEET_ID)

    def check(context: StepContext) -> FactResult:
        fleet_id = fleet_of(context)
        found, why = _active_fleet(context.read_json, fleet_id)
        if found is None:
            return FactResult(False, why, plain=NEW_FLEET_NOT_ACTIVE in why)
        _fleet, running, newest = found
        if running != newest:
            return FactResult(False, f"Fleet {fleet_id!r} is active on an older version ({_short(running)}), not its newest ({_short(newest)}), which is not activated.")
        return FactResult(True, f"Fleet {fleet_id!r} is active on its newest version ({_short(newest)}).")

    def act(context: StepContext) -> None:
        fleet_id = fleet_of(context)
        if context.from_file:
            # D5/S1: an answers file never activates.  Nothing is planned, confirmed or activated here, not even a plan; the person does it.
            raise NeedsInteractive(f"Fleet {fleet_id!r} is qualified, not active. Activating lets the Fleet take work, so only a person at a terminal may do it; "
                                   f"an answers file never does. Nothing was planned, confirmed or activated. To activate it, run the resume command, which checks every step again "
                                   "and asks you before activating, or run the three fleet commands shown below by hand, in order and in the same folder. "
                                   "The first saves the plan in activation-plan.json and prints a note naming the confirmation types the plan needs. If the note names "
                                   "more than FLEET_ACTIVATION, run the first again with one more --confirm-id, each a new id, for each extra type, and run the second "
                                   "once for each extra id with its type. In the third, put the plan_digest value from activation-plan.json in place of the-plan-digest. "
                                   "The confirmation made by the second expires at the time it names, 24 hours from now; if that time has passed, give a later one. "
                                   "If the plan is refused, activation-plan.json holds the reason.", commands=_manual_commands(fleet_id))
        listed = context.read_json(["fleet", "list"])
        fleets = listed.data.get("fleets") if isinstance(listed.data, dict) else None
        row = next((item for item in fleets if isinstance(item, dict) and item.get("fleet_id") == fleet_id), None) if isinstance(fleets, list) else None
        digest = row.get("manifest_digest") if row is not None else None
        if listed.code != 0 or not isinstance(digest, str) or not _HEX64.fullmatch(digest):
            raise WizardError(f"Fleet {fleet_id!r} is not imported, so there is nothing to activate. Run the earlier steps first.")
        qualified = context.read_json(["qualification", "list", "--fleet-id", fleet_id, "--manifest-digest", digest])
        listing = qualified.data if isinstance(qualified.data, dict) else None
        endpoints = listing.get("endpoints") if listing is not None else None
        if qualified.code != 0 or listing is None or listing.get("manifest_digest") != digest or not isinstance(endpoints, list) or not endpoints:
            raise WizardError(_refusal_words(qualified, "`forgecommand qualification list` did not give a readable answer, so nothing was activated."))
        now = datetime.now(UTC)
        for entry in endpoints:
            result = _qualification_fact(listing, str(entry.get("endpoint_id")) if isinstance(entry, dict) else "", now)
            if not result.done:
                which = f"The model server {clean(entry.get('endpoint_id'))!r} is not qualified. " if len(endpoints) > 1 and isinstance(entry, dict) else ""
                raise WizardError(f"The Fleet is not fully qualified, so it will not be activated. {which}{result.reason} Go back to the qualification step.")
        _first, types = _plan(context.read_json, fleet_id, digest, ())
        token = uuid.uuid4().hex[:12]
        ids = {kind: f"wiz-{token}-{kind.lower().replace('_', '-')}" for kind in types}
        plan, again = _plan(context.read_json, fleet_id, digest, [ids[kind] for kind in types])
        if again != types or sorted(plan.get("confirmation_ids") or []) != sorted(ids.values()):
            raise WizardError("The controller's plan changed while it was being prepared, so nothing was activated. Choose retry to start again.")
        posture = plan.get("network_posture") if isinstance(plan.get("network_posture"), dict) else {}
        context.say("Nothing has been activated yet. Activating this Fleet records that it may take work. This is what will be activated:")
        context.say(f"  Fleet:            {clean(fleet_id)}")
        context.say(f"  Version:          {_short(digest)}")
        context.say("  Network:          " + posture_words(posture))
        for entry in endpoints:
            if isinstance(entry, dict):
                context.say(f"  Model server:     {clean(entry.get('endpoint_id'))}, roles {', '.join(map(clean, entry.get('roles') or []))}")
        context.say("  You are confirming:")
        for kind in types:
            context.say(f"    - {_CONFIRMATION_WORDS[kind]}")
        context.say(f"  {_switch_sentence(context)[0]} Each confirmation is valid for one hour and is used once.")
        if not context.confirm_plan(f"Activate Fleet {clean(fleet_id)}?", exact=True):
            raise NeedsInteractive("you did not say yes, so nothing was confirmed or activated.")
        path = _write_private(context.state_root, f"activation-plan-{fleet_id}.json", plan)
        actor = _actor()
        expires = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        for kind in types:
            done = context.run_confirmed(["fleet", "confirm-activation", "--confirmation-id", ids[kind], "--confirmation-type", kind, "--plan", str(path),
                                          "--expires-at", expires, "--actor", actor, "--reason", f"Confirmed {kind} in the setup wizard"])
            if done.code != 0:
                raise WizardError(_refusal_words(done, f"The controller did not record the {kind} confirmation, so the Fleet was not activated."))
        activated = context.apply_plan(["fleet", "activate", "--event-id", f"wiz-activate-{token}", "--plan", str(path), "--actor", actor, "--reason", _ACTIVATION_REASON],
                                       str(plan["plan_digest"]))
        if activated.code != 0:
            raise WizardError(_refusal_words(activated, "The controller did not activate the Fleet."))
        words, held = _switch_sentence(context)
        context.say(f"Activated. {words}" + (" The last screen names the command that lets work start." if held else ""))
        context.note_first_activation()

    return Step(name="activation", title="The qualified Fleet is activated", phase=FLEET_PHASE, check=check, act=act, needs_agent_program=True)


def final_check(read: _Read) -> FactResult:
    """D6: setup is complete only when ONE fresh controller read shows the active Fleet's version bound to a current, unexpired, valid qualification
    of that Fleet.  Not a command's exit code, not the wizard's record, not an earlier step's word."""
    try:
        return _final_check(read)
    except NeedsInteractive:
        return FactResult(False, "The final check could not read the controller without you. What is left: run the check at a terminal.")
    except WizardError as exc:
        return FactResult(False, f"The final check could not read the controller: {exc} What is left: fix that, then check again.")
    except Exception as exc:  # noqa: BLE001 - a check that breaks is "not complete", never "complete"
        return FactResult(False, f"The final check could not run ({type(exc).__name__}). What is left: check again.")


def _final_check(read: _Read) -> FactResult:
    found, why = _active_fleet(read, None)
    if found is None:
        return FactResult(False, f"{why} What is left: qualify the Fleet and activate it.")
    fleet_id, digest, newest = found
    outcome = read(["qualification", "list", "--fleet-id", fleet_id, "--manifest-digest", digest])
    listing = outcome.data if isinstance(outcome.data, dict) else None
    endpoints = listing.get("endpoints") if listing is not None else None
    if outcome.code != 0 or listing is None or not isinstance(endpoints, list) or not endpoints:
        return FactResult(False, _refusal_words(outcome, "`forgecommand qualification list` did not give a readable answer.") + " What is left: check again.")
    if listing.get("fleet_id") != fleet_id or listing.get("manifest_digest") != digest:
        return FactResult(False, f"The qualifications the controller listed are not for Fleet {fleet_id!r} version {_short(digest)}. What is left: qualify that version.")
    now = datetime.now(UTC)
    problems: list[str] = []
    for entry in endpoints:
        result = _qualification_fact(listing, str(entry.get("endpoint_id")) if isinstance(entry, dict) else "", now)
        if not result.done:
            problems.append(result.reason)
    if problems:
        return FactResult(False, f"Fleet {fleet_id!r} is active, but its qualification is not current. " + " ".join(problems) + " What is left: qualify again, then activate.")
    if newest != digest:
        return FactResult(False, f"Fleet {fleet_id!r} is active on version {_short(digest)}, but a newer version ({_short(newest)}) is imported and not active. "
                                 "What is left: qualify and activate the newest version, or confirm that you want to keep the active one.")
    if not _implementation_served(listing, now):
        return FactResult(False, f"Fleet {fleet_id!r} is active, but no available model server in it is qualified for the 'implementation' role, so no model does implementation work. "
                                 "What is left: add that role to a model server in a Fleet draft (forgecommand fleet draft), then qualify and activate it "
                                 "(forgecommand qualification requalify-fleet).")
    roles = "; ".join(f"{clean(item.get('endpoint_id'))}: {', '.join(map(clean, item.get('roles') or []))}" for item in endpoints if isinstance(item, dict))
    return FactResult(True, f"Fleet {fleet_id!r} (version {_short(digest)}) is active, and every role of its model servers ({roles}) has a current, passing qualification "
                            "bound to that version, as the controller reports it now. " + _unserved_jobs(read))


def _implementation_served(listing: dict, now: datetime) -> bool:
    """True when an endpoint of the listing names the implementation role and has a current PASS, AVAILABLE record for it bound to the listed version."""
    for entry in listing.get("endpoints", []):
        if isinstance(entry, dict) and isinstance(entry.get("roles"), list) and "implementation" in entry["roles"]:
            for record in listing.get("records", []):
                expires = _parse_time(record.get("expires_at")) if isinstance(record, dict) else None
                observed = _parse_time(record.get("observed_at")) if isinstance(record, dict) else None
                if (isinstance(record, dict) and record.get("endpoint_id") == entry.get("endpoint_id") and "implementation" in (record.get("roles") or [])
                        and record.get("manifest_digest") == listing.get("manifest_digest") and record.get("result") == "PASS" and record.get("availability") == "AVAILABLE"
                        and expires is not None and observed is not None and observed <= now < expires):
                    return True
    return False


def _unserved_jobs(read: _Read) -> str:
    """Plain words naming each optional job (planner, reviewer, approval_recommender, answerer) that `jobs show` does not report a usable route for, with the fix.

    A list entry alone is never a route: only the controller's own ``usable`` is.  An unreadable or unexpected answer is reported, never taken as served.  Reporting only:
    these jobs are optional (a person does them when no model can), so this never blocks."""
    try:
        outcome = read(["jobs", "show"])
        data = outcome.data if isinstance(outcome.data, dict) else None
        rows = data.get("jobs") if data is not None else None
    except Exception:  # noqa: BLE001 - an unreadable answer is "not known to be served"
        outcome, rows = None, None
    if outcome is None or outcome.code != 0 or not isinstance(rows, list):
        return ("Whether a model serves the planner, reviewer, approval_recommender and answerer jobs could not be read, so none is claimed as served. "
                "Check with: forgecommand jobs show.")
    by_job = {str(row.get("job")): row for row in rows if isinstance(row, dict)}
    lines: list[str] = []
    for job in JOB_NAMES:
        row = by_job.get(job)
        if row is not None and row.get("usable") is True:
            continue
        entries = row.get("entries") if row is not None else None
        if row is None or not isinstance(row.get("usable"), bool) or not isinstance(entries, list):
            lines.append(f"{job}: not readable, so not claimed as served (see: forgecommand jobs show).")
        elif not entries:
            lines.append(f"{job}: no model connection is assigned, so a person does this job. To fix: forgecommand jobs assign {job} followed by the connection id "
                         "(forgecommand models list shows them; the connection's server needs the matching role, qualified in a Fleet).")
        else:
            reasons = "; ".join(f"{clean(item.get('connection_id'))}: {clean(item.get('words'))}" for item in entries if isinstance(item, dict))
            first = next((clean(item.get("connection_id")) for item in entries if isinstance(item, dict) and clean(item.get("connection_id"))), "")
            qualify = f"forgecommand jobs qualify {first} {job}" if first else f"forgecommand jobs qualify followed by the connection id and {job}"
            lines.append(f"{job}: no assigned connection is usable now ({reasons}), so a person does this job. To fix: forgecommand qualification requalify-fleet "
                         f"(a local model) or {qualify} (a hosted API); see: forgecommand jobs show.")
    if not lines:
        return "Every optional job (planner, reviewer, approval_recommender, answerer) has a usable model route."
    return "Jobs no model serves (setup is still complete; a person does these): " + " ".join(lines)


# ----------------------------------------------------------------------------- the agent tool step (FC-48g3)

_AGENT_TOOL_REASON = "Qualify the configured agent tool from the setup wizard"
_AGENT_TOOL_ASK = "A different agent tool is configured than the one the Fleet is qualified with. Qualify it now?"
_AGENT_TOOL_QUALIFIED = "qualified"
_AGENT_TOOL_DECLINED = "declined"


def _agent_tool_candidate(context: StepContext) -> tuple[bool | None, str, str]:
    """``(True, reason, sha)`` the configured agent tool is an unqualified candidate, ``(False, reason, "")`` none, ``(None, reason, "")`` the answer was not readable."""
    data = context.read_json(["agent-tool", "status", "--json"]).data
    candidate = data.get("candidate") if isinstance(data, dict) else None
    status = candidate.get("status") if isinstance(candidate, dict) else None
    reason = candidate.get("reason") if isinstance(candidate, dict) else None
    if status not in ("HEALTHY", "DEGRADED", "BLOCKED") or not isinstance(reason, str) or not reason.strip():
        return None, ("`forgecommand agent-tool status` did not give a readable answer, so nothing is claimed about the agent tool. "
                      "Run `forgecommand agent-tool status` to see why."), ""
    evidence = candidate.get("evidence") if isinstance(candidate.get("evidence"), dict) else {}
    if status == "HEALTHY":
        return False, clean(reason), ""
    sha = evidence.get("source_sha256")
    if not isinstance(sha, str):
        return None, clean(reason) + " What to do: " + clean(candidate.get("remediation") or "run `forgecommand agent-tool status`."), ""
    return True, clean(reason), sha


def _with_agent_tool_question(context: StepContext, run: Callable[[], None]) -> None:
    """A Fleet qualification: `agent-tool status` first.  An unqualified candidate agent tool is said in one line before the run, and when the run fails (a worker
    role did not pass) the agent tool is named as the open question."""
    found, reason, _sha = _agent_tool_candidate(context)
    if found:
        context.say(f"The configured agent tool is an unqualified candidate ({reason}); the worker roles in this qualification run with it.")
    try:
        run()
    except WizardError as exc:
        if not found:
            raise
        raise WizardError(f"{exc} Open question: the agent tool. It is an unqualified candidate, so a worker role may have failed because of the agent tool rather than "
                          "the model server; `forgecommand agent-tool status` shows it.") from None


def _agent_tool_step() -> Step:
    """Offer to qualify a candidate agent tool through the existing ``agent-tool qualify`` job (the same job as the dashboard's), never a path of its own.

    The candidate never runs work until it is qualified and a person activates it, so declining leaves setup finished: the active qualified tool keeps working."""
    candidate_of = _agent_tool_candidate

    def check(context: StepContext) -> FactResult:
        found, reason, sha = candidate_of(context)
        if found is None:
            return FactResult(False, reason)
        if not found:
            return FactResult(True, reason)
        if context.explicit("agent_tool_outcome") == _AGENT_TOOL_QUALIFIED:
            return FactResult(True, "The candidate agent tool passed qualification, but nothing is switched: it never runs work until a person activates it "
                                    "with `forgecommand agent-tool activate JOB_ID` at a terminal, or on the dashboard (Admin, Fleet requalification, 'Activate').")
        if not context.from_file and context.declined_agent_tool and context.declined_agent_tool == sha:  # an answers file's explicit answer wins
            return FactResult(True, "You chose earlier not to qualify this candidate agent tool, so it stays unused and the Fleet keeps its qualified one. "
                                    "Nothing was changed. To qualify it later, run `forgecommand agent-tool qualify`.")
        if context.explicit("agent_tool_outcome") == _AGENT_TOOL_DECLINED or (
                context.from_file and not context.choice("agent_tool_qualify", _AGENT_TOOL_ASK, default=False)):
            return FactResult(True, "You chose not to qualify the candidate agent tool, so it stays unused and the Fleet keeps its qualified one. Nothing was changed. "
                                    "To qualify it later, run `forgecommand agent-tool qualify`.")
        return FactResult(False, "A candidate agent tool is available, not qualified; it never runs work until qualified and activated. " + reason)

    def act(context: StepContext) -> None:
        found, reason, sha = candidate_of(context)
        if found is None:
            raise WizardError(reason)
        if not found:
            return
        data = context.read_json(["agent-tool", "status", "--json"]).data     # 11m2c1: a server whose unit only starts a container client is fixed first, before a run that would fail its health rule
        problems = data.get("container_client_endpoints") if isinstance(data, dict) else None
        named = [item["endpoint_id"] for item in problems if isinstance(item, dict) and isinstance(item.get("endpoint_id"), str)] if isinstance(problems, list) else []
        for endpoint_id in named:
            context.say(f"The model server {clean(endpoint_id)!r} is recorded with a service unit but no container, and that unit only starts a container client, so a qualification would fail its health rule "
                        f"after every case had run. Its telemetry source is corrected first, the same as `forgecommand setup endpoint telemetry {clean(endpoint_id)} --local`.")
            _record_local(context, endpoint_id, f"@{endpoint_id}" if len(named) > 1 else "")
        context.say("Qualifying runs every model's qualification with the candidate, which pauses new work meanwhile, takes several minutes (each test request stops at its time limit; the run states its estimate after the first request), and changes nothing "
                    "else. If a model fails, it stops taking work until it passes again, even if its earlier qualification had time left. "
                    "It does not activate the candidate.")
        if not context.confirm_plan("Qualify the candidate agent tool now?"):
            context.set_name("agent_tool_outcome", _AGENT_TOOL_DECLINED)
            context.declined_agent_tool = sha
            context.say("Nothing was run. The candidate agent tool stays unused.")
            return
        done = context.run_confirmed(["agent-tool", "qualify", "--reason", _AGENT_TOOL_REASON])
        if done.code != 0:
            raise WizardError(_refusal_words(done, f"The qualification did not reach a state a person can activate (the command exited with {done.code}).")
                              + " Nothing was switched. Run `forgecommand agent-tool status`, fix what it names, then choose retry.")
        context.set_name("agent_tool_outcome", _AGENT_TOOL_QUALIFIED)
        context.declined_agent_tool = ""
        context.say("Every model passed with the candidate, but it is not switched yet. A person activates it, at a terminal with "
                    "`forgecommand agent-tool activate JOB_ID` or on the dashboard (Admin, Fleet requalification, 'Activate'); until then the active Fleet and its agent tool are unchanged. "
                    "After activating, run `forgecommand resume` and `forgecommand workers resume` if dispatch or workers were paused.")

    return Step(name="agent-tool", title="The agent tool that runs work is a qualified copy", phase=FLEET_PHASE, check=check, act=act, needs_agent_program=True)


# ----------------------------------------------------------------------------- the requalification step after an upgrade (issue 232 item 2b)

_REQUALIFY_REASON = "requalify after an upgrade"
_REQUALIFY_CAUSE = "BUILD_MISMATCH"
_REQUALIFY_READY = "READY_TO_ACTIVATE"
_REQUALIFY_RUNNING = frozenset({"PREPARING", "WAITING_FOR_WORK", "REQUALIFYING", "ACTIVATING"})
_REQUALIFY_BROKEN = frozenset({"FAILED", "NEEDS_PERSON", "INTERRUPTED"})
_REQUALIFY_OUTCOME = "requalify_outcome"
_REQUALIFY_DECLINED = "declined"
_REQUALIFY_WAITING = "waiting"
_REQUALIFY_POLL_SECONDS = 5.0
_REQUALIFY_HEARTBEAT_SECONDS = 30.0
_REQUALIFY_WATCH_LIMIT_SECONDS = 6 * 3600.0
_REQUALIFY_START_ARGS = ["qualification", "requalify-fleet", "--reason", _REQUALIFY_REASON, "--no-activate"]


def _requalify_read(context: StepContext) -> tuple[dict[str, Any] | None, str]:
    """The read-only requalification status (it sweeps nothing and writes nothing), or ``(None, why)`` when it was not readable."""
    outcome = context.read_json(["qualification", "requalify-status"])
    data = outcome.data
    if outcome.code != 0 or not isinstance(data, dict) or not isinstance(data.get("eligibility"), dict):
        return None, _refusal_words(outcome, "`forgecommand qualification requalify-status` did not give a readable answer, so nothing is confirmed about the requalification.")
    return data, ""


def _requalify_job(data: dict[str, Any]) -> dict[str, Any] | None:
    job = data.get("job")
    return job if isinstance(job, dict) and isinstance(job.get("job_id"), str) else None


def _requalify_needed(data: dict[str, Any]) -> bool:
    """True when the upgrade left the Fleet's qualifications void: the build changed since they were made."""
    eligibility = data["eligibility"]
    endpoints = eligibility.get("endpoints")
    return eligibility.get("code") == _REQUALIFY_CAUSE or (isinstance(endpoints, list) and any(isinstance(item, dict) and item.get("cause") == _REQUALIFY_CAUSE for item in endpoints))


def _requalify_expired(job: dict[str, Any]) -> bool:
    ready = job.get("ready") if isinstance(job.get("ready"), dict) else {}
    expires = _parse_time(ready.get("expires_at"))
    return expires is not None and expires <= datetime.now(UTC)


def _activate_words(job_id: str) -> str:
    return f"`forgecommand agent-tool activate {clean(job_id)}` at a terminal, or Activate on the Fleet and qualification card"


def _requalify_refused_line(job_id: str | None) -> str:
    if job_id:
        return f"Work stays refused until the new qualification is activated. To activate it, run {_activate_words(job_id)}."
    return ("Work stays refused until the Fleet is requalified and the new qualification is activated. To start that, run `forgecommand qualification requalify-fleet "
            "--actor NAME --reason TEXT --no-activate`; then activate it with `forgecommand agent-tool activate JOB_ID` at a terminal, or Activate on the Fleet and qualification card.")


def _requalify_endpoint_lines(context: StepContext, job: dict[str, Any], seen: dict[str, str]) -> bool:
    """One line for each model that started or ended since the last look; True when a line was said."""
    said = False
    endpoints = job.get("endpoints")
    for item in endpoints if isinstance(endpoints, list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("endpoint_id"), str):
            continue
        name, state = item["endpoint_id"], str(item.get("state"))
        before = seen.get(name)
        seen[name] = state
        if state == before or state == "WAITING":
            continue
        if state == "PASSED":
            context.say(f"Model {clean(name)!r} passed.")
        elif state == "FAILED":
            reason = clean(item.get("reason") or "")[:200]
            context.say(f"Model {clean(name)!r} failed" + (f": {reason}" if reason else "."))
        elif before in (None, "WAITING"):
            total = item.get("role_total")
            context.say(f"Model {clean(name)!r} started" + (f" ({total} role{'s' if total != 1 else ''} to test)." if isinstance(total, int) and total > 0 else "."))
        else:
            continue
        said = True
    return said


def _requalify_watch(context: StepContext, data: dict[str, Any], clock: Callable[[], float], sleep: Callable[[float], None]) -> dict[str, Any]:
    """Follow the running job: a line when a model starts or ends and at least one every 30 seconds, until it waits for a person or reaches a final state.  Reads only."""
    seen: dict[str, str] = {}
    began = last_said = clock()
    while True:
        job = _requalify_job(data)
        if job is None:
            raise WizardError("The requalification job is no longer listed, so the wizard cannot tell how it ended. Run `forgecommand qualification requalify-status`, then choose retry.")
        if _requalify_endpoint_lines(context, job, seen):
            last_said = clock()
        state = str(job.get("state"))
        if state not in _REQUALIFY_RUNNING:
            return data
        if clock() - last_said >= _REQUALIFY_HEARTBEAT_SECONDS:
            minutes = job.get("elapsed_seconds")
            context.say(f"Still requalifying: {clean(job.get('state_words') or state)}. {clean(job.get('message') or '')[:200]}".rstrip()
                        + (f" ({int(minutes // 60)} min so far)" if isinstance(minutes, (int, float)) else ""))
            last_said = clock()
        if clock() - began > _REQUALIFY_WATCH_LIMIT_SECONDS:
            raise WizardError("The requalification is still running after six hours, so the wizard stopped watching it. It keeps running. Run `forgecommand qualification requalify-status` "
                              "to see where it is, then choose retry.")
        sleep(_REQUALIFY_POLL_SECONDS)
        data, why = _requalify_read(context)
        if data is None:
            raise WizardError(why)


def _requalify_broken(job: dict[str, Any]) -> WizardError:
    state = str(job.get("state"))
    message = clean(job.get("message") or "")[:500]
    what = "needs a person" if state == "NEEDS_PERSON" else "was interrupted" if state == "INTERRUPTED" else "failed"
    return WizardError(f"The requalification {what}: {message or 'no reason was recorded.'} Nothing was activated and the Fleet's old qualification is unchanged. "
                       "Run `forgecommand qualification requalify-status` to see each model, fix what it names, then choose retry.")


def _requalify_ready(context: StepContext, job: dict[str, Any], *, may_restart: bool) -> str | None:
    """A requalification that waits for a person: say what changed, then (at a terminal only) let ``agent-tool activate`` ask.
    Returns ``"asked"`` (activate ran: read the job again), ``"started"`` (an expired job was replaced: read again) or None when nothing more is to be done."""
    job_id = str(job["job_id"])
    ready = job.get("ready") if isinstance(job.get("ready"), dict) else {}
    if _requalify_expired(job):
        context.say(f"Requalification {clean(job_id)} passed, but it expired at {clean(time_words.words(ready.get('expires_at')))} without being activated, so it can no longer be used.")
        if not may_restart:
            raise WizardError("The new requalification expired as well. Run `forgecommand qualification requalify-status`, then choose retry.")
        return "started" if _requalify_start(context, "Start a new requalification now?") else None
    context.say(f"Every model passed requalification {clean(job_id)}. Nothing is switched yet. These are the new qualifications:")
    for model in ready.get("models") or []:
        qualification = model.get("qualification") if isinstance(model, dict) and isinstance(model.get("qualification"), dict) else {}
        roles = ", ".join(map(clean, qualification.get("roles") or []))
        context.say(f"  Model {clean(model.get('endpoint_id') if isinstance(model, dict) else '')!r}: roles {roles or 'none listed'}; valid until {clean(time_words.words(qualification.get('expires_at', 'unknown')))}.")
    context.say(f"It can be activated until {clean(time_words.words(ready.get('expires_at', 'unknown')))}. Until then the active Fleet is unchanged.")
    if context.from_file:
        # D5/S1: an answers file never activates; the person does it.
        raise NeedsInteractive(f"The new qualification is ready, but activating it lets the Fleet take work again, so only a person at a terminal may do it; an answers file never does. {_requalify_refused_line(job_id)} "
                               "Run the resume command to be asked here.", commands=[f"forgecommand agent-tool activate {job_id}"])
    if ready.get("needs_workstation"):
        context.say(f"Activating needs the workstation: {clean(ready['needs_workstation'])}")
        context.set_name(_REQUALIFY_OUTCOME, _REQUALIFY_WAITING)
        context.say(_requalify_refused_line(job_id))
        return None
    context.passthrough(["agent-tool", "activate", job_id])     # its own question is the person's yes or no; this wizard does not ask twice
    return "asked"


def _requalify_start(context: StepContext, question: str) -> bool:
    """Ask once, then run ``requalify-fleet --no-activate`` (its own progress lines show).  True when it ran to the end, False when the person said no."""
    context.say("Requalifying runs every model of the Fleet through its qualification again, one at a time. New work is paused meanwhile and running work is never stopped. "
                "It takes several minutes for each model. It does not activate anything: when every model has passed, the new qualification waits for your yes.")
    if not context.confirm_plan(question, verb="start it"):
        context.set_name(_REQUALIFY_OUTCOME, _REQUALIFY_DECLINED)
        context.say("Nothing was started. " + _requalify_refused_line(None))
        return False
    done = context.passthrough([*_REQUALIFY_START_ARGS[:2], "--actor", _actor(), *_REQUALIFY_START_ARGS[2:]])
    if done.code != 0:
        data, _why = _requalify_read(context)
        job = _requalify_job(data) if data is not None else None
        if job is not None and str(job.get("state")) in _REQUALIFY_BROKEN:
            raise _requalify_broken(job)
        raise WizardError(_refusal_words(done, f"The requalification did not reach a state a person can activate (the command exited with {done.code}).")
                          + " Nothing was activated. Run `forgecommand qualification requalify-status` to see why, then choose retry.")
    return True


def _requalify_conclude(context: StepContext, data: dict[str, Any], clock: Callable[[], float], sleep: Callable[[float], None], *, may_restart: bool = True) -> None:
    job = _requalify_job(data)
    if job is not None and str(job.get("state")) in _REQUALIFY_RUNNING:
        data = _requalify_watch(context, data, clock, sleep)
        job = _requalify_job(data)
    state = str(job.get("state")) if job is not None else ""
    if job is not None and state == _REQUALIFY_READY:
        step = _requalify_ready(context, job, may_restart=may_restart)
        if step is None:
            return
        data, why = _requalify_read(context)
        if data is None:
            raise WizardError(why)
        if step == "started":                  # an expired job was replaced: show and offer the new one, once
            _requalify_conclude(context, data, clock, sleep, may_restart=False)
            return
        job = _requalify_job(data)
        state = str(job.get("state")) if job is not None else ""
        if job is not None and state == _REQUALIFY_READY:      # the person answered no to the command's own question
            context.set_name(_REQUALIFY_OUTCOME, _REQUALIFY_WAITING)
            context.say(_requalify_refused_line(str(job["job_id"])))
            return
    if job is not None and state == "ACTIVATED":
        context.say(f"The Fleet is active on the new qualification (requalification {clean(job['job_id'])}).")
    elif job is not None and state in _REQUALIFY_BROKEN:
        raise _requalify_broken(job)
    elif job is not None and state in ("DECLINED", "CANCELED"):
        context.set_name(_REQUALIFY_OUTCOME, _REQUALIFY_DECLINED)
        context.say(("The requalification was canceled. " if state == "CANCELED" else "The new qualification was not activated. ") + _requalify_refused_line(None))
    elif _requalify_needed(data):
        raise WizardError("The Fleet still needs a requalification and none is running. Run `forgecommand qualification requalify-status`, then choose retry.")


def _requalify_step(clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep) -> Step:
    """After an upgrade the Fleet's qualifications are void and all work is refused until a person activates the new one.  This step watches the requalification (or offers to
    start it) and offers to activate it through the existing ``agent-tool activate``, which asks the person itself.  An answers file never activates."""

    def check(context: StepContext) -> FactResult:
        data, why = _requalify_read(context)
        if data is None:
            return FactResult(False, why)
        job = _requalify_job(data)
        state = str(job.get("state")) if job is not None else ""
        remembered = context.explicit(_REQUALIFY_OUTCOME)
        if job is not None and state in _REQUALIFY_RUNNING:
            return FactResult(False, f"A requalification is running for Fleet {clean(job.get('fleet_id'))!r} ({clean(job.get('state_words') or state)}).", plain=True)
        if job is not None and state == _REQUALIFY_READY:
            if _requalify_expired(job):
                return FactResult(False, f"Requalification {clean(job['job_id'])} passed, but it expired before it was activated. Work stays refused until a new one is activated.", plain=True)
            if remembered in (_REQUALIFY_WAITING, _REQUALIFY_DECLINED):
                return FactResult(True, _requalify_refused_line(str(job["job_id"])))
            return FactResult(False, f"Requalification {clean(job['job_id'])} passed and waits for a person to activate it. Work stays refused until then.", plain=True)
        if _requalify_needed(data):
            if remembered in (_REQUALIFY_WAITING, _REQUALIFY_DECLINED):
                return FactResult(True, _requalify_refused_line(None))
            last = f" The last requalification ended with: {clean(job.get('message') or '')[:200]}" if job is not None and state in _REQUALIFY_BROKEN else ""
            return FactResult(False, "This upgrade changed the build, so the Fleet's qualifications no longer count and all work is refused until the Fleet is requalified and the new "
                                     "qualification is activated." + last, plain=True)
        return FactResult(True, "No requalification is needed: the Fleet's qualification matches this build and none is running or waiting.")

    def act(context: StepContext) -> None:
        data, why = _requalify_read(context)
        if data is None:
            raise WizardError(why)
        job = _requalify_job(data)
        state = str(job.get("state")) if job is not None else ""
        if job is None or state not in (*_REQUALIFY_RUNNING, _REQUALIFY_READY):
            if not _requalify_needed(data):
                return
            eligibility = data["eligibility"]
            if eligibility.get("eligible") is False:
                raise WizardError(f"The Fleet cannot be requalified now: {clean(eligibility.get('reason') or 'no reason was given.')[:400]} Run `forgecommand qualification requalify-status`, then choose retry.")
            if job is not None and state in _REQUALIFY_BROKEN:
                context.say(f"The last requalification did not finish: {clean(job.get('message') or '')[:300]}")
            if not _requalify_start(context, "Requalify the Fleet for this release now?"):
                return
            data, why = _requalify_read(context)
            if data is None:
                raise WizardError(why)
        _requalify_conclude(context, data, clock, sleep)

    return Step(name="requalify-activate", title="The upgraded Fleet is requalified and its new qualification activated", phase=FLEET_PHASE, check=check, act=act, needs_agent_program=True)


def fleet_steps(*, clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                restart_seams: tuple[Callable[..., tuple[int, str]], Callable[[str, int], bool]] | None = None) -> tuple[Step, ...]:
    """The Fleet steps, after the model steps: import, qualification, activation (never from an answers file), the requalification after an upgrade (activated only by a person at a terminal), the agent tool (an offer only), then ``model-jobs``, which assigns the server to the jobs it declares."""
    return (_fleet_import_step(), _qualification_step(clock, sleep, restart_seams), _activation_step(), _requalify_step(clock, sleep), _agent_tool_step(), _jobs_step())


# ----------------------------------------------------------------------------- install and configure, and the service (FC-41.2a)

INSTALL_PHASE = "install and configure"
SERVICE_PHASE = "service and readiness"
UNIT_NAME = "forgecommand-workstation.service"
SERVICE_WAIT_SECONDS = 30
_PROGRAM_KEY = "omp_executable"      # answer keys of the agent tool's program and configuration folder
_CONFIG_KEY = "omp_configuration_root"
_OMP_PROGRAM_PROMPT = "Full path of the agent command-line tool the workers will launch (the program's path, not its configuration)"
_OWN_CONFIG_NAME = "agent-tool-config"
_OMP_CONFIG_EXPLAINED = "ForgeCommand writes each run's configuration itself, so you are not asked for a configuration folder."
_CONFIRMATION_ID = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_EXISTING_INSTALL = ("ForgeCommand is already configured here, so the wizard will not write its configuration again (nothing is ever overwritten). "
                     "To change an existing install, use `forgecommand setup setting list` to see the controller settings and `forgecommand setup setting KEY --set VALUE` to change one, "
                     "and `forgecommand setup endpoint add` or `forgecommand setup endpoint list` for model servers. Each shows the change first and keeps a backup.")


def _controller_config(context: StepContext) -> Path:
    """Where ``controller.json`` is: under ``$FORGECOMMAND_ROOT`` when that is set, else the installed default.  Only ever read."""
    try:
        from .workstation_setup import xdg_paths
        return xdg_paths(context.environment)[0] / "controller.json"
    except Exception:  # noqa: BLE001 - a bad FORGECOMMAND_ROOT or HOME is a plain refusal, never a guess
        raise WizardError("The controller's folder could not be worked out. If FORGECOMMAND_ROOT is set it must be an absolute path.") from None


def _service_files(context: StepContext) -> tuple[Path, Path]:
    """Where setup writes the launcher and the user unit (the same source ``setup apply`` uses: HOME and XDG_CONFIG_HOME).  Only ever read."""
    try:
        from .workstation_setup import service_artifact_paths
        return service_artifact_paths(context.environment)
    except Exception:  # noqa: BLE001 - a bad HOME or XDG_CONFIG_HOME is a plain refusal, never a guess
        raise WizardError("The folders for the launcher and the service unit could not be worked out. If HOME or XDG_CONFIG_HOME is set it must be an absolute path.") from None


_FILE_READ_LIMIT = 65536


def _read_small(path: Path) -> str | None:
    """The text of a small regular file, or None when it cannot be read (never followed through a link to something large)."""
    try:
        with open(path, "rb") as handle:
            data = handle.read(_FILE_READ_LIMIT + 1)
    except OSError:
        return None
    return data.decode("utf-8", "replace") if len(data) <= _FILE_READ_LIMIT else None


def _launcher_target(text: str | None) -> str | None:
    """The program a launcher runs (the word after ``exec``), or None when the file is unreadable or not in the form setup writes."""
    for line in (text or "").splitlines():
        if line.startswith("exec "):
            try:
                words = shlex.split(line[5:])
            except ValueError:
                return None
            return words[0] if words else None
    return None


def _unit_target(text: str | None) -> str | None:
    """The program a unit's ExecStart runs, or None when the file is unreadable or has no usable ExecStart."""
    for line in (text or "").splitlines():
        if line.startswith("ExecStart="):
            try:
                words = shlex.split(line[len("ExecStart="):])
            except ValueError:
                return None
            return words[0].replace("%%", "%").replace("$$", "$") if words else None
    return None


def _service_files_needing_repair(context: StepContext) -> list[tuple[str, Path, str, str]]:
    """The launcher and the unit that are missing or that point at some other release: ``(name, path, now, after)``.

    A file is fine only when the launcher runs this install's own Python and the unit starts the launcher this install writes. A file that
    cannot be read or understood counts as needing repair (unknown fails closed). Only ever reads.
    """
    launcher, unit = _service_files(context)
    try:
        from .workstation_setup import launcher_script as render_launcher
        after_launcher = _launcher_target(render_launcher()) or ""
    except Exception:  # noqa: BLE001 - no usable interpreter path: the launcher cannot be judged, so it is reported as needing repair
        after_launcher = "this install's Python"
    found: list[tuple[str, Path, str, str]] = []
    for name, path, target, after in (("the launcher", launcher, _launcher_target, after_launcher), ("the service unit", unit, _unit_target, str(launcher))):
        if not os.path.lexists(path):
            found.append((name, path, "missing", after))
            continue
        text = _read_small(path)
        now = target(text)
        if now is None:
            found.append((name, path, "unreadable or not in the form setup writes", after))
        elif now != after or not os.path.exists(now):
            found.append((name, path, now + ("" if os.path.exists(now) else " (not found)"), after))
        elif target is _unit_target and not unit_has_path_line(text):
            found.append((name, path, "has no PATH line, so the service would run with systemd's bare default PATH", after))
        elif target is _unit_target and not unit_has_control_socket(text):
            found.append((name, path, "starts the controller without a control socket, so `repo add` cannot reach the running service", after))
    return found


def unit_has_control_socket(text: str | None) -> bool:
    """Whether the unit's ExecStart passes ``--control-socket`` (FC-REPO-ADD-LIVE b7).  A unit an older setup wrote has none and is repaired."""
    return any(line.startswith("ExecStart=") and " --control-socket " in line for line in (text or "").splitlines())  # either the path or the %t form


def unit_has_path_line(text: str | None) -> bool:
    """Whether an ``Environment=`` line of the unit assigns PATH, alone or beside other pairs, quoted or not.  An older unit has none and is repaired."""
    return any(re.match(r'Environment=(?:.*\s)?"?PATH=', line) for line in (text or "").splitlines())


def _repair_change_lines(found: list[tuple[str, Path, str, str]]) -> list[str]:
    """What changes, said once: each file's path on its own line, then its ``now`` and ``after`` (the unit's after says what the new unit does)."""
    lines = ["  What changes (each file once):"]
    for name, path, now, after in found:
        unit = name == "the service unit"
        now_words = "missing" if now == "missing" else "starts " + now if unit and now.startswith("/") else now
        after_words = "starts the controller through this release's `forgecommand` command, with a control socket" if unit else after
        lines += [f"    {name.capitalize()}: {clean(path)}", f"      now: {clean(now_words)}", f"      after: {clean(after_words)}"]
    return lines


def _repair_lead(found: list[tuple[str, Path, str, str]]) -> str:
    """One plain sentence on what is wrong; the reset sentence only when a file is really missing."""
    missing = [name for name, _path, now, _after in found if now == "missing"]
    stale = [name for name, _path, now, _after in found if now != "missing"]

    def group(names: list[str], single: str, plural: str) -> str:
        return " and ".join(names) + (" " + (single if len(names) == 1 else plural))
    parts = []
    if missing:
        parts.append(group(missing, "is missing", "are missing"))
    if stale:
        parts.append(group(stale, "needs to be written again to match this release", "need to be written again to match this release"))
    sentence = " and ".join(parts) + "."
    if missing:
        sentence += " A missing file is usual after `forgecommand setup reset`, which keeps your configuration and data."
    return sentence


def _absolute_path(text: object, label: str) -> Path:
    if not isinstance(text, str) or not text.strip():
        raise WizardError(f"{label} must be written as a full path.")
    path = Path(text.strip())
    if not path.is_absolute():
        raise WizardError(f"{label} must be a full path starting with /, not a name or a relative path ({clean(text)[:80]!r}).")
    return Path(os.path.normpath(str(path)))


def _suggested_program(context: StepContext) -> str | None:
    """The agent-program answer as an absolute path, when it resolves to a runnable file; else no suggestion (never a guess)."""
    given = context.offered("agent_program") or context.given_in_file("agent-program", "agent_program")
    if not isinstance(given, str) or not given.strip():
        return None
    found = str(Path(given).expanduser()) if "/" in given else shutil.which(given.strip(), path=context.environment.get("PATH"))
    if not found or not Path(found).is_absolute():
        return None
    return found if os.path.isfile(found) and os.access(found, os.X_OK) else None


_FULL_PATH_LINE = "Please type the full path, starting with /."


def _program_problem(text: str) -> str | None:
    """The line to say when an agent program answer is not the full path of a runnable file; None when it is.  It names the wrong part."""
    path = text.strip()
    if not path.startswith("/"):
        return _FULL_PATH_LINE
    if os.path.isfile(path) and os.access(path, os.X_OK):
        return None
    shown = repr(clean(path)[:80])
    return f"There is no file at {shown}." if not os.path.exists(path) else f"{shown} is not a program that can be run."


def _agent_answer_problem(search_path: str | None, suggested: str | None) -> Callable[[str], str | None]:
    """``_program_problem`` for the agent tool prompt, which also takes a bare name: that is looked for on ``search_path``.  The suggestion is never refused."""
    def problem(text: str) -> str | None:
        answer = text.strip()
        if answer == suggested:
            return None
        if "/" in answer:
            if os.path.isfile(answer) and os.access(answer, os.X_OK):
                return None
            return _program_problem(answer)
        if shutil.which(answer, path=search_path):
            return None
        return f"{clean(answer)[:80]!r} was not found on your PATH. {_FULL_PATH_LINE}"
    return problem


def _configure_inputs(context: StepContext) -> tuple[Path, Path, Path]:
    suggestion = _suggested_program(context)
    if _PROGRAM_KEY not in context.given:
        context.say_once(_BACK_HINT)
    reply = context.checked_value(_PROGRAM_KEY, _OMP_PROGRAM_PROMPT, _program_problem, default=suggestion)
    program = _absolute_path(reply, "The agent tool")
    if not (program.is_file() and os.access(program, os.X_OK)):
        raise WizardError(f"The agent tool {clean(program)} is not a program that can be run. Give the full path of the installed tool, then choose retry or change the answer.")
    git = shutil.which("git", path=context.environment.get("PATH"))
    if not git or not Path(git).is_absolute() or not (os.path.isfile(git) and os.access(git, os.X_OK)):
        raise WizardError("Git was not found on your PATH. The controller runs git for every repository, and its service does not inherit your PATH, "
                          "so it cannot work without a known git program. Install Git, or put it on PATH, then choose retry.")
    return program, _configuration_folder(context), Path(git)


def _own_config_folder(context: StepContext) -> Path:
    """The empty folder ForgeCommand names as ``omp_configuration_root`` when nothing else was given: inside the controller's folder.  Only worked out here."""
    return _controller_config(context).parent.parent / _OWN_CONFIG_NAME


def _configuration_folder(context: StepContext) -> Path:
    """The agent tool's configuration folder, never asked for: the one an answers file, this attempt or an earlier run gave (checked, and offered to be
    created, as before), else ForgeCommand's own folder, which is made only after the yes."""
    given = context.given.get(_CONFIG_KEY)
    if given is None:
        given = context.given_in_file("configure", _CONFIG_KEY)
    recorded = given is None
    if recorded:
        given = context.previous.get(_CONFIG_KEY) or None
    if given is None:
        context.say_once(_OMP_CONFIG_EXPLAINED)
        return _own_config_folder(context)
    context.given[_CONFIG_KEY] = given
    try:
        folder = _absolute_path(given, "The configuration folder")
        if folder != _own_config_folder(context) and not folder.is_dir():
            _create_folder(context, folder)
    except WizardError as exc:
        if not recorded:
            raise
        context.forget(_CONFIG_KEY)       # nobody is asked for this folder any more, so a recorded one that cannot be used must not hold the step
        raise WizardError(f"{exc} If you retry, ForgeCommand uses a folder of its own instead.") from None
    return folder


def _make_own_config_folder(folder: Path) -> None:
    """Make ForgeCommand's own configuration folder, private (0700), with any missing folder above it made the same way.  A link or a file in its place is refused."""
    try:
        missing: list[Path] = []
        current = folder
        while not os.path.lexists(current):
            missing.append(current)
            current = current.parent
        for item in reversed(missing):
            os.mkdir(item, 0o700)
        status = os.lstat(folder)
        if not stat.S_ISDIR(status.st_mode) or status.st_uid != os.getuid():
            raise WizardError(f"{clean(folder)} is not a folder of your own (it may be a link or a file), so nothing was written. Move it away, then choose retry.")
        os.chmod(folder, 0o700)
    except OSError as exc:
        raise WizardError(f"The folder {clean(folder)} could not be created ({exc.strerror or type(exc).__name__}), so nothing was written. "
                          "Check that you can write there, then choose retry.") from None


def _inside_home(context: StepContext, folder: Path) -> bool:
    """True when ``folder`` would be made strictly inside the user's home, following links on the part that already exists."""
    home_text = context.environment.get("HOME") or ""
    if not home_text.startswith("/"):
        return False
    home = Path(os.path.realpath(home_text))
    existing = folder
    while not os.path.lexists(existing) and existing != existing.parent:
        existing = existing.parent
    real = Path(os.path.realpath(existing)) / folder.relative_to(existing)
    return real != home and home in real.parents


def _create_folder(context: StepContext, folder: Path) -> None:
    """The configuration folder is absent: offer to make it (private, inside the user's home only); without a yes, fall to the retry path."""
    if os.path.lexists(folder) and not folder.is_dir():
        raise WizardError(f"{clean(folder)} exists but is not a folder. Give the folder your agent tool uses, then choose retry or change the answer.")
    if not _inside_home(context, folder):
        raise WizardError(f"The configuration folder {clean(folder)} does not exist, and the wizard only creates folders inside your home folder. "
                          "Create it yourself (or give the folder your agent tool already uses), then choose retry or change the answer.")
    if not context.choice("create_configuration_folder", f"The folder {clean(folder)} does not exist. It is where your agent tool keeps its settings and saved sign-in. "
                          "If the tool never ran, run it once so it makes its own, or let this step create it. Create it now (readable only by you)?"):
        raise WizardError(f"The configuration folder {clean(folder)} does not exist and you chose not to create it. It is where your agent tool keeps its settings and saved sign-in. "
                          "Run the agent tool once so it makes its own, or give the folder it already uses, then choose retry or change the answer.")
    try:
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as exc:
        raise WizardError(f"The folder {clean(folder)} could not be created ({exc.strerror or type(exc).__name__}). Check that you can write there, then choose retry.") from None
    context.say(f"Created the folder {clean(folder)}.")


def _need(outcome: CommandOutcome, what: str) -> dict[str, object]:
    data = outcome.data
    if outcome.code != 0 or not isinstance(data, dict) or "error" in data:
        raise WizardError(_refusal_words(outcome, f"`forgecommand {what}` did not give a readable answer, so nothing was changed."))
    return data


def _show_install_plan(context: StepContext, plan: dict[str, object], confirmations: list[str], *, headline: str | None = None,
                       writes_configuration: bool = True, empty_folder: Path | None = None) -> None:
    context.say(headline or "Nothing has been written yet. Applying this plan creates these files (and starts nothing):")
    payload = plan.get("payload")
    mutations = payload.get("mutations") if isinstance(payload, dict) else None
    for item in (mutations if isinstance(mutations, list) else [])[:20]:
        if isinstance(item, dict):
            context.say(f"  {clean(str(item.get('action', 'WRITE_FILE')).lower().replace('_', ' '))}: {clean(item.get('path'))}")
    if empty_folder is not None:
        context.say(f"  create folder: {clean(empty_folder)} (empty, readable only by you)")
    plain = {"PLAN_DIGEST": "the plan as shown", "CONFIGURATION_WRITE": "writing the configuration", "USER_LAUNCHER": "the launcher command",
             "USER_SYSTEMD_UNIT": "the user service"}
    # The list is of what this plan writes: a service-only repair never writes the configuration, so that approval is not named (the apply still carries every id).
    shown = [name for name in confirmations if writes_configuration or name != "CONFIGURATION_WRITE"]
    approved = ", ".join(plain.get(name, name.lower().replace("_", " ")) for name in shown)
    context.say("  Your yes approves exactly this plan: " + approved + ".")
    context.say(f"  The plan, the inspection and the profile are kept in {clean(context.state_root)} (readable only by you).")


def _plan_parts(plan: dict[str, object]) -> tuple[str, list[str], list[dict[str, object]]]:
    """The digest, the confirmation ids and the mutations of a plan, or a refusal when it is not in the expected form."""
    digest = plan.get("payload_sha256")
    body = plan.get("payload")
    ids = body.get("confirmations") if isinstance(body, dict) else None
    mutations = body.get("mutations") if isinstance(body, dict) else None
    if (not isinstance(digest, str) or not isinstance(ids, list) or not ids or len(ids) > 8
            or not all(isinstance(item, str) and _CONFIRMATION_ID.fullmatch(item) for item in ids)
            or not isinstance(mutations, list) or not all(isinstance(item, dict) for item in mutations)):
        raise WizardError("The setup plan was not in the expected form, so nothing was changed.")
    return digest, [str(item) for item in ids], mutations


def _repair_service_files(context: StepContext, missing: list[tuple[str, Path, str, str]]) -> None:
    """Configuration exists but the launcher or the unit does not (for example after ``setup reset``): a service-only REPAIR after the person's yes.

    The plan is checked to list only the launcher and the unit before it is shown; the configuration files are never planned or written here.
    """
    from . import setup_worker_listener as swl
    launcher, unit = _service_files(context)
    profile = _need(context.read_json(["setup", "profile"]), "setup profile")
    profile_file = _write_private(context.state_root, "setup-profile.json", profile)

    def repair_plan(*more: str) -> tuple[dict[str, object], str, list[str], dict[str, object]]:
        try:
            # The agent tool's paths are only needed to write controller.json, which this plan never does, so the person is not asked for them again.  ``setup inspect``
            # takes the program's folder for the service PATH from that file, and what it cannot take is said below, before the yes.
            inspection = _need(context.read_json(["setup", "inspect", "--profile", str(profile_file), *more]), "setup inspect")
            inspection_file = _write_private(context.state_root, "setup-inspection.json", inspection)
            plan = _need(context.read_json(["setup", "plan", "--inspection", str(inspection_file), "--mode", "REPAIR", "--only", "service"]), "setup plan")
        except WizardError as exc:
            unreadable = swl.unreadable_unit_words(unit)
            if unreadable is None:
                raise
            raise WizardError(f"{str(exc).rstrip('.')}. {unreadable}") from None
        digest, ids, mutations = _plan_parts(plan)
        body = plan.get("payload")
        paths = {str(item.get("path")) for item in mutations}
        if (not isinstance(body, dict) or body.get("scope") != "SERVICE" or body.get("mode") != "REPAIR" or not mutations
                or paths - {str(launcher), str(unit)} or any(item.get("action") != "WRITE_FILE" for item in mutations)
                or not {str(item[1]) for item in missing} <= paths):
            raise WizardError("The repair plan does not list exactly the launcher and the service unit (or lists something else), so nothing was changed. "
                              "Your configuration files are never written by this step.")
        return plan, digest, ids, body

    plan, digest, ids, body = repair_plan()
    for line in _repair_change_lines(missing):
        context.say(line)
    # ECO-D-249: a missing unit whose last setup record (never a rolled-back one) turned listeners on.  Carrying them over is its own question, default no.
    recorded = swl.recorded_listeners(context.environment, unit)
    named = swl.recorded_listener_names(recorded)
    if named and context.choice("carry_recorded_listeners", f"The service unit is missing. Setup's last record of it had {named}. Carry these listeners over into "
                                "the repaired unit? A yes opens network listeners on those addresses once the service starts.", default=False, fresh=True):
        plan, digest, ids, body = repair_plan("--carry-recorded-listeners")
        kept = swl.recorded_listener_names(swl.planned_listeners(unit, body))
        if not kept:
            raise WizardError("Setup could not carry the recorded listeners into the repair plan, so nothing was changed. Choose retry, and answer no to repair "
                              "the unit without them.")
        context.say(f"The repair keeps the recorded listeners: {kept}.")
    plan_file = _write_private(context.state_root, "setup-service-plan.json", plan)
    names = {name for name, _path, _now, _after in missing}
    steps = (["Write the launcher command, so it runs this release."] if "the launcher" in names else []) + \
            (["Write the user service, so it starts the controller through that command, with a control socket."] if "the service unit" in names else [])
    context.show_consent("Nothing has been written yet. This writes the files above again so that they run this release.", steps,
                         safety=("A file that already exists is backed up first.", "Nothing is started, and your configuration files are not touched."), kept_plan=plan_file)
    from . import setup_agent_path
    missing_program = setup_agent_path.plan_note(context.environment, body)
    if missing_program is not None:
        context.say(missing_program[0])
        context.say_commands(*missing_program[1])
    dropped = swl.dropped_by_repair(context.environment, unit, body)
    if dropped:
        context.say(swl.DROPPED_HEADER)
        for words, commands in dropped:
            context.say(words)
            if commands:
                context.say_commands(*commands)
    if not context.confirm_plan("Write the launcher and the service unit?", answer_key="repair_service", verb="write them",
                                yes_does="write only the files listed under \"What changes\"", no_does="stop here; nothing is written"):
        raise WizardError("You did not say yes, so nothing was changed.")
    args = ["setup", "apply", "--plan", str(plan_file)]      # no --actor: the setup record keeps the signed-in account (ECO-D-286)
    for item in ids:
        args += ["--confirm-id", item]
    applied = context.apply_plan(args, digest)
    if applied.code != 0:
        raise WizardError(_refusal_words(applied, "The command did not write the files, so nothing was changed."))
    context.offer("service_files_written", str(plan_file))


_SEED_LIMIT = 1_000_000


def _seeded_configuration(context: StepContext) -> tuple[Path, Path | None, str]:
    """Container mode (D4): ``(controller.json, the agent tool's configuration folder, "")`` read from the seeded file, or ``(path, None, why)`` in plain words.  Read only."""
    path = _controller_config(context)
    volume = path.parent.parent
    try:
        status = os.lstat(path)
    except FileNotFoundError:
        return path, None, (f"There is no controller.json at {clean(path)}. The container's start-up script (forgecommand-entrypoint) copies the image's seed configuration "
                            f"into the state volume ({clean(volume)}) the first time the container starts, and this wizard never writes it. The volume mounted here is not one "
                            "the container started with. Mount the volume the container was started with at that folder, or restart the container so the start-up script seeds it, then choose retry.")
    except OSError:
        return path, None, f"The controller's configuration at {clean(path)} could not be read, so nothing was changed. Check the state volume's permissions, then choose retry."
    if not stat.S_ISREG(status.st_mode) or status.st_size > _SEED_LIMIT:
        return path, None, f"{clean(path)} is not a regular file of a usual size, so it was not read and nothing was changed."
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return path, None, f"{clean(path)} could not be read as JSON, so nothing was changed. The wizard never rewrites it; to repair it run `forgecommand setup setting repair`, or to put back a saved copy run `forgecommand setup restore controller`, then choose retry."
    folder = body.get(_CONFIG_KEY) if isinstance(body, dict) else None
    if not isinstance(folder, str) or not folder.startswith("/") or "\0" in folder or "\n" in folder:
        return path, None, f"{clean(path)} does not name the agent tool's configuration folder ({_CONFIG_KEY}) as a full path, so nothing was changed. The wizard never rewrites it."
    return path, Path(folder), ""


def _beta_policy_state(config_dir: Path) -> tuple[str, Path, str]:
    """FC-41.3d9: ``("ok" | "missing" | "bad", the policy file, why)``.  Read only.  The file is the execution policy task routing needs; only `setup apply`
    writes it on a workstation, and setup never runs in the container, so the image seeds it and this step restores a missing one."""
    from .beta_execution_policy import BetaExecutionPolicy
    from .errors import ConfigurationError
    from .workstation_setup import BETA_POLICY_RELATIVE
    path = config_dir / BETA_POLICY_RELATIVE
    try:
        if stat.S_ISLNK(os.lstat(path.parent).st_mode):
            return "bad", path, f"{clean(path.parent)} is a link, so it was not followed and nothing was changed. Replace the link with a real folder (or remove it), then choose retry."
    except FileNotFoundError:
        return "missing", path, f"The execution policy is missing ({clean(path)}), so task routing cannot work and qualification would fail."
    except OSError:
        return "bad", path, f"{clean(path.parent)} could not be read, so nothing was changed. Check the state volume's permissions, then choose retry."
    try:
        status = os.lstat(path)
    except FileNotFoundError:
        return "missing", path, f"The execution policy is missing ({clean(path)}), so task routing cannot work and qualification would fail."
    except OSError:
        return "bad", path, f"The execution policy at {clean(path)} could not be read, so nothing was changed. Check the state volume's permissions, then choose retry."
    if not stat.S_ISREG(status.st_mode):
        return "bad", path, (f"{clean(path)} is not a regular file (it may be a link), so it was not read and nothing was changed. "
                             "Remove it so the wizard can write the shipped policy, or replace it with a regular file, then choose retry.")
    try:
        BetaExecutionPolicy.from_root(config_dir.parent)
    except ConfigurationError:
        return "bad", path, (f"The execution policy at {clean(path)} is unreadable or malformed, so task routing cannot work. The wizard never overwrites it. "
                             "Restore it from a copy, or remove the file and choose retry so the wizard writes the shipped policy.")
    return "ok", path, ""


def _write_beta_policy(path: Path) -> None:
    """Write the shipped policy to a file that does not exist yet: a private temporary file in the same folder, then a link that fails if anything is already there."""
    from .workstation_setup import beta_execution_policy_text
    try:
        os.mkdir(path.parent, 0o700)
    except FileExistsError:
        pass
    os.chmod(path.parent, 0o700)
    temporary = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(beta_execution_policy_text())
        os.link(temporary, path)
    finally:
        with contextlib.suppress(OSError):
            os.unlink(temporary)


def _container_configure_check(context: StepContext) -> FactResult:
    path, folder, why = _seeded_configuration(context)
    if folder is None:
        return FactResult(False, why)
    state, policy, policy_why = _beta_policy_state(path.parent)
    if folder.is_dir() and state == "ok":
        # nothing_found: the seed is the image's own, not a value of the person's, so there is no keep-or-change question (which would also point at a systemd upgrade path).
        return FactResult(True, f"The container's seeded configuration at {clean(path)} is the install, the agent tool's configuration folder it names ({clean(folder)}) exists, "
                                f"and the execution policy ({clean(policy)}) is in place. Setup never rewrites the seed or starts a service in the container.", nothing_found=True)
    parts = []
    if not folder.is_dir():
        parts.append(f"The container's seeded configuration at {clean(path)} names the agent tool's configuration folder {clean(folder)}, which does not exist yet.")
    if state != "ok":
        parts.append(policy_why)
    return FactResult(False, " ".join(parts))


def _container_configure_act(context: StepContext) -> None:
    """D4: the one act creates the folder the seed names, private (0700), and writes a missing execution policy (0600), after a yes.  No ``setup apply``, no rewrite of the seed or of an existing policy."""
    path, folder, why = _seeded_configuration(context)
    if folder is None:
        raise WizardError(why)
    state, policy, policy_why = _beta_policy_state(path.parent)
    if state == "bad":
        raise WizardError(policy_why)
    need_folder = not folder.is_dir()
    if need_folder:
        context.say(f"Nothing has been created yet. This would create one empty folder, private to the container's user (mode 0700): {clean(folder)}")
    if state == "missing":
        context.say(f"Nothing has been written yet. This would write the shipped execution policy (routing rules only, no endpoint or secret), private to the container's user (mode 0600): {clean(policy)}")
    context.say("Nothing else is written: the seeded configuration and any file already there are kept exactly as they are.")
    if not context.confirm_plan("Create this folder and write this file?" if need_folder and state == "missing" else "Create this folder?" if need_folder else "Write this file?",
                                answer_key="create_agent_config_folder", verb="do it"):
        raise WizardError("You did not say yes, so nothing was changed.")
    if state == "missing":
        try:
            _write_beta_policy(policy)
        except FileExistsError:
            raise WizardError(f"{clean(policy)} appeared while this ran, so it was not replaced and nothing more was written. Choose retry to check it.") from None
        except OSError as error:
            raise WizardError(f"The execution policy at {clean(policy)} could not be written ({type(error).__name__}), so nothing was changed. "
                              "Check that the container's user may write there, then choose retry.") from None
    if not need_folder:
        return
    if not folder.parent.is_dir():
        raise WizardError(f"The folder {clean(folder.parent)} does not exist, so {clean(folder)} was not created and nothing was changed. Fix {_CONFIG_KEY} in the state volume's "
                          "controller.json, or mount the folder, then choose retry.")
    try:
        os.mkdir(folder, 0o700)
        os.chmod(folder, 0o700)
    except FileExistsError:
        if not folder.is_dir():
            raise WizardError(f"{clean(folder)} exists and is not a folder, so nothing was changed.") from None
    except OSError as error:
        raise WizardError(f"The folder {clean(folder)} could not be created ({type(error).__name__}), so nothing was changed. "
                          "Check that the container's user may write there, then choose retry.") from None


def _keep_configuration(context: StepContext) -> bool:
    """An existing configuration is never overwritten (a backup is kept of every file an upgrade replaces), so Change keeps it, and says why."""
    context.say("The existing configuration is kept as it is: setup never overwrites one, so there is nothing to change here. The steps that follow add model servers and locations without replacing it.")
    return False


_keep_configuration.keep_only = True  # type: ignore[attr-defined]  # Change only says why it is kept (setup_wizard._keep_or_change)


def _configure_step() -> Step:
    def check(context: StepContext) -> FactResult:
        path = _controller_config(context)
        written = context.offered("configure_written")
        if written and os.path.lexists(path):
            return FactResult(True, f"The controller's configuration was written to {clean(path)}. The plan is kept at {clean(written)}. "
                                    "Setup never starts a service; the last step of the wizard does that after your yes.")
        if os.path.lexists(path):
            missing = _service_files_needing_repair(context)
            repaired = context.offered("service_files_written")
            if missing:
                return FactResult(False, f"The controller's configuration exists at {clean(path)}, but " + _repair_lead(missing))
            if repaired:
                return FactResult(True, f"The launcher and the service unit were written again; the configuration at {clean(path)} was not touched. The plan is kept at {clean(repaired)}. "
                                        "Setup never starts a service; the last step of the wizard does that after your yes.")
            return FactResult(True, f"The controller's configuration exists at {clean(path)}. " + _EXISTING_INSTALL)
        return FactResult(False, f"No controller configuration exists at {clean(path)} yet.")

    def act(context: StepContext) -> None:
        path = _controller_config(context)
        if os.path.lexists(path):
            missing = _service_files_needing_repair(context)
            if not missing:
                raise WizardError(_EXISTING_INSTALL)
            _repair_service_files(context, missing)
            return
        program, folder, git = _configure_inputs(context)
        profile = _need(context.read_json(["setup", "profile"]), "setup profile")
        profile_file = _write_private(context.state_root, "setup-profile.json", profile)
        port_args: list[str] = []
        chosen_port = context.given_in_file("configure", "dashboard_port")   # an answers file may name the service's dashboard port; a run with a person asks nothing new
        if chosen_port is not None:
            port_args = ["--dashboard-port", str(chosen_port)]
        inspection = _need(context.read_json(["setup", "inspect", "--profile", str(profile_file), "--omp-executable", str(program),
                                              "--omp-configuration-root", str(folder), "--git-executable", str(git), *port_args]), "setup inspect")
        inspection_file = _write_private(context.state_root, "setup-inspection.json", inspection)
        planned = context.read_json(["setup", "plan", "--inspection", str(inspection_file), "--mode", "CLEAN"])
        words = _refusal_words(planned, "")
        if planned.code != 0 and "absent" in words:
            raise WizardError(_EXISTING_INSTALL)
        plan = _need(planned, "setup plan")
        digest, ids, _mutations = _plan_parts(plan)
        plan_file = _write_private(context.state_root, "setup-plan.json", plan)
        own = folder == _own_config_folder(context)
        _show_install_plan(context, plan, ids, empty_folder=folder if own else None)
        if not context.confirm_plan("Write these files?", answer_key="apply_setup", verb="write them"):
            raise WizardError("You did not say yes, so nothing was changed.")
        if own:
            _make_own_config_folder(folder)
        args = ["setup", "apply", "--plan", str(plan_file)]      # no --actor: the setup record keeps the signed-in account (ECO-D-286)
        for item in ids:
            args += ["--confirm-id", str(item)]
        applied = context.apply_plan(args, digest)
        if applied.code != 0:
            raise WizardError(_refusal_words(applied, "The command did not write the files, so nothing was changed."))
        context.offer("configure_written", str(plan_file))      # the check that follows reports this one true statement

    def chosen_check(context: StepContext) -> FactResult:
        return _container_configure_check(context) if _in_container(context) else check(context)

    def chosen_act(context: StepContext) -> None:
        if _in_container(context):
            _container_configure_act(context)
        else:
            act(context)

    return Step(name="configure", title="Configuration, command and service are in place", phase=INSTALL_PHASE, check=chosen_check, act=chosen_act, keep_or_change=(_PROGRAM_KEY, _CONFIG_KEY),
                change=_keep_configuration)


_REGISTRY_LIMIT = 1_000_000
_VISIBILITY_CHOICES = ("public", "private", "internal")


def _repository_visibility(context: StepContext) -> str:
    """Who can see the repository: asked again at a terminal after a wrong word; a wrong word from an answers file is refused (it is never guessed)."""
    visibility = context.typed_word("repository_visibility", "Who can see this repository: public, private or internal", _VISIBILITY_CHOICES.__contains__,
                                    "public, private or internal").strip().lower()
    if visibility not in _VISIBILITY_CHOICES:
        raise WizardError("The visibility must be public, private or internal. It is not guessed, because publication checks rely on it, so nothing was changed.")
    return visibility


def _registered_ids(context: StepContext) -> tuple[list[str] | None, str]:
    """The ids in the controller's repository registry, read live: ``(ids, "")``, or ``(None, why)`` when it is absent, unreadable or empty."""
    path = _controller_config(context).parent / "repositories.json"
    try:
        status = os.lstat(path)
    except FileNotFoundError:
        return None, f"No repository is registered yet ({clean(path)} does not exist)."
    except OSError:
        return None, f"The repository registry at {clean(path)} could not be read."
    if not stat.S_ISREG(status.st_mode) or status.st_size > _REGISTRY_LIMIT:
        return None, f"The repository registry at {clean(path)} is not a regular file of a usual size, so it was not read."
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, f"The repository registry at {clean(path)} could not be read as JSON."
    entries = body.get("repositories") if isinstance(body, dict) else None
    if not isinstance(entries, dict):
        return None, f"The repository registry at {clean(path)} is not in the expected form."
    ids = sorted(str(key) for key in entries)
    if not ids:
        return None, f"The repository registry at {clean(path)} lists no repository yet."
    return ids, ""


def _error_code(outcome: object) -> str:
    data = getattr(outcome, "data", None)
    error = data.get("error") if isinstance(data, dict) else None
    code = error.get("code") if isinstance(error, dict) else None
    return code if isinstance(code, str) else ""


_POD_REPOSITORY_WHY = ("No repository is registered yet. In this install a repository is brought in from your machine, as a clean copy made there, never fetched from inside the pod. "
                      "The controller is this pod's main process, and it reads the repository registry only when it starts, so the registry is changed while it is stopped, "
                      "which the wizard cannot do from inside the pod. Nothing was changed.")


def _repository_step(run: ServiceRunner, probe: ServiceRunner, clock: Callable[[], float], sleep: Callable[[float], None], wait_seconds: int) -> Step:
    # True while the repository is registered but the service stopped for it has not been seen answering again; then the step is not done, so the failure
    # is shown (not hidden by the registry check) and a retry only starts the service again and waits.
    unfinished = {"restart": False}

    def check(context: StepContext) -> FactResult:
        if unfinished["restart"]:
            return FactResult(False, f"The repository is registered, but the controller service {UNIT_NAME} was not seen answering again.")
        ids, why = _registered_ids(context)
        if ids is None:
            return FactResult(False, why)
        shown = ", ".join(clean(item)[:80] for item in ids[:5]) + (f" and {len(ids) - 5} more" if len(ids) > 5 else "")
        return FactResult(True, f"{len(ids)} {'repository is' if len(ids) == 1 else 'repositories are'} registered: {shown}.", several=len(ids) != 1)

    def bring_back(context: StepContext, found: str, refusal: str) -> None:
        """Start the stopped service again and wait for it to answer; a failure names what failed, with the log lines, and the registration outcome."""
        outcome = f"The repository was NOT registered: {refusal} " if refusal else "The repository was registered, "
        unfinished["restart"] = not refusal
        code, text = run([found, "--user", "start", UNIT_NAME], context.environment)
        if code != 0:
            raise WizardError(outcome + f"but the service did not start again, so the controller is not running. The system said: {clean(text.strip())[:300]}.\n"
                              f"{_recent_log(run, context)}\nStart it with `systemctl --user start {UNIT_NAME}` once the cause is fixed, then choose retry.")
        fact = _wait_until_answers(context, probe, clock, sleep, wait_seconds)
        if not fact.done:
            raise WizardError(outcome + f"but the controller did not answer within {wait_seconds} seconds after it was started again. {fact.reason}\n"
                              f"{_recent_log(run, context)}\nThen choose retry.")
        unfinished["restart"] = False

    def act(context: StepContext) -> None:
        if unfinished["restart"]:
            found = shutil.which("systemctl", path=context.environment.get("PATH"))
            if found is None:
                raise WizardError("systemctl is not installed here, so the service cannot be started. Start it yourself, then choose retry.")
            context.say(f"The repository is already registered. Starting {UNIT_NAME} again.")
            bring_back(context, found, "")
            context.say("The controller is running again.")
            return
        context.say("A repository is the Git checkout ForgeCommand works in. Registering it is needed before any work or qualification; "
                    "it is best done now, before the service first starts.")
        if _in_kubernetes(context):
            raise _hand_off(context, "", action="import-repository", pod_why=_POD_REPOSITORY_WHY)
        context.say("A test repository is fine for setup, and you can add more later with `forgecommand repo add`. It needs at least one commit (pushed, if it has a remote). "
                    "A checkout without a remote is registered as local only. A remote, if there is one, must be named origin. Publishing needs a remote.")
        if _in_container(context):
            # P4-06: inside the container only its own folders are visible, so say where the checkout goes and how to put it there before asking for the path.
            from .config import CONTAINER_WORKSPACE_ROOT
            context.say(f"In this container a checkout must be in the projects volume, under {CONTAINER_WORKSPACE_ROOT}. If it is not there yet, "
                        f"{_HOST_FOLDER[0].lower() + _HOST_FOLDER[1:]} clone it into that volume (the image has Git), then answer with the full path, "
                        f"for example {CONTAINER_WORKSPACE_ROOT}/project:")
            context.say_commands(f"{_compose(context)} exec forgecommand git clone ADDRESS {CONTAINER_WORKSPACE_ROOT}/project")
            context.say("ADDRESS is the address you clone from, and project is a folder name you choose.")
        path = str(context.value("repository_path", "Full path of the Git checkout")).strip()
        if not path.startswith("/") or "\0" in path or "\n" in path:
            raise WizardError("The repository path must be a full path that starts with /, for example /home/example/project, so nothing was changed.")
        visibility = _repository_visibility(context)
        base = ["repo", "add", path, "--visibility", visibility]
        planned = context.read_json([*base, "--plan"])
        data = planned.data
        if planned.code != 4 or not isinstance(data, dict) or data.get("status") != "PLAN":
            raise WizardError(_refusal_words(planned, "The repository could not be planned, so nothing was changed."))
        digest = data.get("digest")
        entry = data.get("entry") if isinstance(data.get("entry"), dict) else {}
        before = data.get("before") if isinstance(data.get("before"), dict) else {}
        after = data.get("after") if isinstance(data.get("after"), dict) else {}
        if not isinstance(digest, str):
            raise WizardError("The repository plan was not in the expected form, so nothing was changed.")
        context.say("Nothing has been written yet. This entry would be added to the repository registry:")
        for key in ("local_checkout", "remote_url", "default_branch", "visibility", "provider"):
            if key in entry:
                context.say(f"  {key.replace('_', ' ')}: {clean(entry[key])}")
        context.say(f"  registered before: {clean(', '.join(map(str, before.get('repository_ids') or [])) or 'none')}")
        context.say(f"  registered after: {clean(', '.join(map(str, after.get('repository_ids') or [])) or 'none')}")
        if not context.confirm_plan("Register this repository?", answer_key="register_repository", verb="register it"):
            raise WizardError("You did not say yes, so nothing was changed.")
        applied = context.apply_plan(base, digest)
        if applied.code == 0:
            return
        if _error_code(applied) not in {"CONTROLLER_RUNNING", "NO_CONTROL_SOCKET"}:      # (a controller that serves with a control socket never gets here: the command registers through it and succeeds, so no stop or start is shown)
            raise WizardError(_refusal_words(applied, "The command did not register the repository, so nothing was changed."))
        prefix = "forgecommand repo add " + shlex.quote(path) + " --visibility " + visibility
        refused = _refusal_words(applied, "The controller is running.")
        if _in_container(context):
            # P4-06 (after P2-06): the wizard runs inside the controller's own container, where a controller that serves its control socket registers the repository live,
            # so reaching here means it serves none (it started before the upgrade that added the socket, or FORGECOMMAND_CONTROL_SOCKET=off), or another command holds the lock.
            # Recreating the container starts the controller with the socket; the resumed wizard then plans and confirms itself, so no digest is copied by hand.
            raise _hand_off(context, refused + " The controller is this container's main process. It registers a repository while it runs only through its control socket, "
                                               "and this one does not take the change that way: either it started without a control socket (it started before the upgrade that "
                                               "added one, or FORGECOMMAND_CONTROL_SOCKET=off is set: remove that setting first), or another command holds its lock (then wait "
                                               "for it to end and only continue the wizard). The wizard cannot restart the container it runs in, so nothing was changed. "
                                               "Recreating the container keeps its volumes and briefly interrupts running work; the continued wizard then registers the "
                                               "repository with no stop and no digest to copy.",
                            f"{_compose(context)} up -d --force-recreate forgecommand",
                            action="import-repository",
                            pod_why=_POD_REPOSITORY_WHY)
        by_hand = (refused + " The wizard did not stop the service. Run these, then choose retry:\n"
                   f"  systemctl --user stop {UNIT_NAME}\n  {prefix} --plan\n  {prefix} --confirm DIGEST   (DIGEST is the digest the plan prints)\n"
                   f"  systemctl --user start {UNIT_NAME}")
        found = shutil.which("systemctl", path=context.environment.get("PATH"))
        if found is None or probe([found, "--user", "is-active", UNIT_NAME], context.environment)[0] != 0:
            raise WizardError(by_hand)       # the lock is held by something other than the wizard's own service (or there is no service manager)
        context.say(f"The controller service {UNIT_NAME} is running and holds the lock, so the registry cannot change while it runs. If you say yes, the wizard will: "
                    f"stop {UNIT_NAME}, register the repository, start {UNIT_NAME} again, and wait up to {wait_seconds} seconds for it to answer. "
                    "While it is stopped, running work is interrupted and the controller does not answer.")
        if not context.choice("stop_controller_for_change", "Stop the controller service, register the repository, and start it again?", default=False):
            raise WizardError(by_hand)
        code, text = run([found, "--user", "stop", UNIT_NAME], context.environment)
        if code != 0:
            raise WizardError(f"The service did not stop, so the repository was not registered and nothing else was changed. The system said: {clean(text.strip())[:300]}. "
                              f"Stop {UNIT_NAME} yourself or fix the cause, then choose retry.")
        refusal = ""
        try:
            retried = context.apply_plan(base, digest)
        except WizardError as error:       # the service was stopped for this change, so it is started again whatever the apply did
            refusal = str(error)
        else:
            if retried.code != 0:
                refusal = _refusal_words(retried, "The command did not register the repository.")
        bring_back(context, found, refusal)
        if refusal:
            raise WizardError(f"{refusal} The service was started again and the controller answers, so it is running as before. Nothing was registered; fix the cause, then choose retry.")
        context.say("The repository was registered and the controller is running again.")

    def change_repository(context: StepContext) -> bool:
        """A registered entry is not edited in place, so Change registers another checkout through the same plan, yes and apply as the first one."""
        context.say("A registered repository is not edited in place, so Change registers another checkout, with the repository's own plan first. The ones already registered stay.")
        context.clear_inputs()
        try:
            act(context)
        except WizardError as error:
            context.say(f"{clean(str(error))} The registered repositories are kept as they were.")
            return False
        return True

    return Step(name="repository", title="A repository is registered", phase=INSTALL_PHASE, check=check, act=act, keep_or_change=("repository_path", "repository_visibility"),
                change=change_repository)


# A runner of the one service command: argument list in, (exit code, text) out.  Tests pass their own; nothing else ever starts a service.
ServiceRunner = Callable[[list[str], dict[str, str]], tuple[int, str]]
_NO_MANAGER = re.compile(r"Failed to connect to (?:user scope )?bus|XDG_RUNTIME_DIR|has not been booted|Host is down|No medium found|Connection refused", re.I)
_NO_UNIT = re.compile(r"Unit .* does not exist|Unit .* not found|could not be found|not-found", re.I)
JSON_ANSWER_LIMIT = 1024 * 1024     # a JSON answer is read whole up to this; the 4000-byte cut is only for the system's own words shown in messages


def run_systemctl(argv: list[str], env: dict[str, str]) -> tuple[int, str]:
    """The default service runner: the one argument list, run directly (never through a shell), bounded by a timeout.  Returns (exit code, the system's own words)."""
    try:
        done = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, capture_output=True, check=False, timeout=60)
    except subprocess.TimeoutExpired:
        raise WizardError("The service manager did not answer in time, so the wizard stopped waiting for it.") from None
    if done.stdout.lstrip().startswith(b"{"):   # a command that answers in JSON (an older release's `status --json`) puts guidance on stderr: the answer is the standard output
        if len(done.stdout) > JSON_ANSWER_LIMIT:    # never hand back cut JSON: it would parse as nothing
            return done.returncode, f"The answer was larger than {JSON_ANSWER_LIMIT} bytes, so it was not read."
        return done.returncode, done.stdout.decode("utf-8", "replace")
    return done.returncode, (done.stderr or done.stdout)[:4000].decode("utf-8", "replace")


def _no_manager_words(detail: str = "") -> str:
    return ("ForgeCommand could not reach a systemd user service manager, so the service was not started and nothing was changed. "
            + (f"The system said: {clean(detail.strip())[:300]}. " if detail.strip() else "")
            + "This usually means this terminal is not in a normal login session (for example it was opened with `su` or `sudo -u`). To fix it, log in through "
              "a normal session (a desktop login, or `ssh` to this machine) and run `loginctl enable-linger $USER` so your user manager stays up, then choose retry.")


_JOURNAL_LINES = 20


def _recent_log(run: ServiceRunner, context: StepContext) -> str:
    """The last service log lines (read only, through the same runner), cleaned and bounded; or one line saying why they could not be read."""
    look = f"Look further with `journalctl --user -u {UNIT_NAME}`"
    found = shutil.which("journalctl", path=context.environment.get("PATH"))
    if found is None:
        return f"The service log could not be shown because journalctl is not installed here. {look}."
    try:
        code, text = run([found, "--user", "-u", UNIT_NAME, "-n", str(_JOURNAL_LINES), "--no-pager"], context.environment)
    except WizardError:
        return f"The service log could not be read in time. {look}."
    lines = [clean(line.rstrip())[:300] for line in text.splitlines() if line.strip()][-_JOURNAL_LINES:]
    if code != 0 or not lines:
        return f"The service log could not be read (journalctl gave no lines). {look}."
    return f"The last {len(lines)} service log lines:\n" + "\n".join("  " + line for line in lines) + f"\n{look}."


def _controller_answers(context: StepContext, probe: ServiceRunner) -> FactResult:
    """Read only: the service manager calls the wizard's unit active, and `forgecommand status` gives a readable answer."""
    # `status` reads the database directly, so on its own it says nothing about a running controller: the service manager must also call the unit active.
    found = shutil.which("systemctl", path=context.environment.get("PATH"))
    if found is None:
        return FactResult(False, "systemctl is not installed here, so the service cannot be checked or started.")
    code, text = probe([found, "--user", "is-active", UNIT_NAME], context.environment)
    if code != 0:
        return FactResult(False, f"The service {UNIT_NAME} is not running (the service manager said: {clean(text.strip())[:120] or 'not active'}).")
    outcome = context.read_json(["status"])
    data = outcome.data
    if outcome.code == 0 and isinstance(data, dict) and "error" not in data and "controller_version" in data:
        return FactResult(True, f"The controller answers (version {clean(data.get('controller_version'))}, mode {clean(data.get('rollout_mode'))}).")
    error = data.get("error") if isinstance(data, dict) else None
    if isinstance(error, dict) and error.get("code") == "SCHEMA_MISMATCH":
        return FactResult(False, "The running service is an earlier release, and its database is at an older schema than this release expects; the upgrade below brings both to this release.")
    return FactResult(False, "The controller does not answer yet: " + _refusal_words(outcome, "`forgecommand status` did not give a readable answer."))


def _wait_until_answers(context: StepContext, probe: ServiceRunner, clock: Callable[[], float], sleep: Callable[[float], None], wait_seconds: int) -> FactResult:
    """Poll once a second, up to ``wait_seconds``, until the controller answers; returns the last result (done when it answered)."""
    context.say(f"Waiting up to {wait_seconds} seconds for the controller to answer.")
    deadline = clock() + wait_seconds
    for _attempt in range(wait_seconds + 1):
        fact = _controller_answers(context, probe)
        if fact.done or clock() >= deadline:
            return fact
        sleep(1)
    return fact


def _container_controller_answers(context: StepContext) -> FactResult:
    """D5: in the container the controller answers when the image's own health probe says so (``forgecommand health --probe --require-controller``: the database reads and a
    live controller holds the lock), run through the same command seam as every other read.  Read only.  Anything but a clean yes is not done."""
    outcome = context.read_json(["health", "--probe", "--require-controller"])
    said = clean(" ".join(outcome.stdout.split()))[:200] or "no answer"
    if outcome.code == 0 and not outcome.withheld:
        return FactResult(True, f"The controller answers ({said}).")
    return FactResult(False, f"The controller does not answer: {said}.")


def _container_service_act(context: StepContext) -> None:
    """D5: nothing here starts anything.  The controller is the container's main process; if it does not answer, the person at the host looks at its log and starts the container."""
    if _in_kubernetes(context):
        # FC-41.4 (D3, r1-S2): no command is printed.  The host half re-checks the install's pods and shows what it finds; there is no allowlisted host action for this, so none is recorded.
        raise WizardError("The controller is the pod's main process, so the wizard cannot start it from inside and does not try. It is not answering. To see why, "
                          f"{_host_resume(context)}; it checks the install and shows what it finds. Nothing was started or changed. Then choose retry.")
    context.say("The controller is the container's main process, so the wizard cannot start it from inside and does not try. It is not answering. "
                f"To see why, and to start the container if it is stopped, {_HOST_FOLDER} run:")
    context.say_commands(f"{_compose(context)} logs forgecommand", f"{_compose(context)} up -d")
    raise WizardError("The controller is not answering, and starting it is done from the host with the commands above. Nothing was started or changed. Then choose retry.")


def _own_interpreter() -> str:
    """The interpreter this program runs under (a seam: tests name a release folder here)."""
    return sys.executable


class _RunningRelease(NamedTuple):
    """Which release the running service's main process comes from: ``name`` and ``python`` when known, else ``why`` says what could not be learned."""

    name: str | None = None
    python: str | None = None
    why: str = ""


def _releases_base(context: StepContext) -> Path | None:
    try:
        from . import setup_reset
        return setup_reset.setup_roots(context.environment)["releases"]
    except Exception:  # noqa: BLE001 - no usable home folder: no release identity can be worked out
        return None


def _own_release(context: StepContext) -> str | None:
    """The release folder name this program runs from, or None when it does not run from a release folder (then there is nothing to compare with)."""
    base = _releases_base(context)
    if base is None:
        return None
    from . import setup_existing
    return setup_existing._release_of(_own_interpreter(), base)


def _running_release(context: StepContext, probe: ServiceRunner) -> _RunningRelease:
    """Read only, through the service runner: the release folder the service's main process runs from (its pid from the service manager, its program from /proc).
    Anything that cannot be read, or a program that is not in a release folder, is unknown, and unknown is never taken for this release."""
    base = _releases_base(context)
    if base is None:
        return _RunningRelease(why="the folders of the installed releases could not be worked out")
    systemctl = shutil.which("systemctl", path=context.environment.get("PATH"))
    if systemctl is None:
        return _RunningRelease(why="systemctl is not installed here, so the running program could not be identified")
    code, text = probe([systemctl, "--user", "show", "-p", "MainPID", "--value", UNIT_NAME], context.environment)
    pid = text.strip()
    if code != 0 or not pid.isdigit() or int(pid) <= 1:
        return _RunningRelease(why="the service manager did not name a main process for the service")
    reader = shutil.which("cat", path=context.environment.get("PATH"))
    if reader is None:
        return _RunningRelease(why="the running program could not be read because `cat` is not installed here")
    code, text = probe([reader, f"/proc/{int(pid)}/cmdline"], context.environment)
    program = text.split("\0")[0] if code == 0 else ""
    if not program:
        return _RunningRelease(why=f"the program of the service's main process (process {int(pid)}) could not be read")
    from . import setup_existing
    name = setup_existing._release_of(program, base)
    if name is None:
        return _RunningRelease(why=f"the service's main process runs {clean(program)[:200]}, which is not in a ForgeCommand release folder")
    return _RunningRelease(name=name, python=program)


def _release_mismatch(context: StepContext, probe: ServiceRunner) -> tuple[str, _RunningRelease] | None:
    """None when the running service is this release, or when this program is not in a release folder (nothing to compare with); else (why, what is running)."""
    own = _own_release(context)
    if own is None:
        return None
    running = _running_release(context, probe)
    if running.name is None:
        return f"It could not be shown that the running service is this release: {running.why}.", running
    if running.name != own:
        return f"The service is running release {clean(running.name)}, not this release ({clean(own)}).", running
    return None


def _quiet_old_release(context: StepContext, run: ServiceRunner, python: str) -> None:
    """Pause new work and stop handing out work, with the running release's OWN program (this release refuses both on an older database)."""
    # Each switch has the spelling this release uses first and, for a release from before the rename, the older one-word spelling (`workers-drain`).  The
    # older spelling is tried only when the program refused the first as a usage error (exit code 2), never after a refusal by the controller itself.
    for forms in ((["pause"],), (["workers", "drain"], ["workers-drain"])):
        words = forms[0]
        shown = "forgecommand " + " ".join(words)
        for words in forms:
            code, text = run([python, "-B", "-P", "-m", "forgecommand.cli", *words], context.environment)
            if code != 2:
                break
        if code != 0:
            raise WizardError(f"The running release would not run `{shown}`, so the controller was not made quiet and nothing was stopped or changed. The system said: "
                              f"{clean(text.strip())[:300]}. The upgrade needs the controller paused and drained first. Fix the cause (is the controller answering?), then choose retry.")


def _read_running_work(context: StepContext, run: ServiceRunner, python: str) -> tuple[int | None, str]:
    """(the count, "") or (None, the short reason it could not be learned)."""
    code, text = run([python, "-B", "-P", "-m", "forgecommand.cli", "status", "--json"], context.environment)
    if code != 0:
        return None, f"the command failed with exit {code}"
    try:
        data = json.loads(text)
    except ValueError:
        return None, "the answer was not JSON"
    count = data.get("active_worker_count") if isinstance(data, dict) else None
    if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
        return count, ""
    return None, "the answer had no count of running workers"


def _running_work(context: StepContext, run: ServiceRunner, python: str) -> int | None:
    """How many workers are doing work right now, asked of the running release's OWN read-only ``status`` (the database it already understands).
    None when that cannot be learned (the command failed, or its answer has no usable count): unknown is never taken for none."""
    return _read_running_work(context, run, python)[0]


def _refuse_running_work(context: StepContext, run: ServiceRunner, python: str) -> None:
    """After the pause and drain, before any stop: work that is still running is never interrupted."""
    busy, why = _read_running_work(context, run, python)
    kept = "The controller stays paused and drained, so nothing new starts."
    if busy is None:
        raise WizardError(f"It could not be learned whether any work is still running (the running release's `forgecommand status` did not give a readable count: {why}), so nothing was stopped. "
                          f"{kept} Look at `forgecommand status` yourself; when nothing is running, choose retry.")
    if busy:
        raise WizardError(f"{busy} worker{' is' if busy == 1 else 's are'} still running work, and stopping the service now would interrupt {'it' if busy == 1 else 'them'}, so nothing was stopped. "
                          f"{kept} Choose retry once the running work has finished.")


def _explicit_plan_checks(data: dict[str, Any]) -> str:
    """The digest of an explicit-mode plan, after the checks that must pass before anything is stopped or applied."""
    digest = data.get("plan_digest")
    if not isinstance(digest, str) or not _DIGEST_TEXT.fullmatch(digest):
        raise WizardError("The upgrade plan did not carry a digest in the expected form, so nothing was stopped or changed.")
    if data.get("disk_space_sufficient") is False:
        raise WizardError(f"There is not enough free space for the backup the upgrade writes first ({data.get('free_bytes')} bytes free, about "
                          f"{data.get('required_bytes_estimate')} needed). Nothing was stopped or changed. Free some space, then choose retry.")
    return digest


def _verify_this_release(context: StepContext, probe: ServiceRunner) -> None:
    """After a start that was answered: the running main process must be this release, else a plain error naming what still runs."""
    mismatch = _release_mismatch(context, probe)
    if mismatch is not None:
        raise WizardError(f"The service was started and the controller answers, but it is not this release. {mismatch[0]} The service still runs the old program. "
                          f"Check that the launcher and unit name this release (choose retry to repair them), run `systemctl --user daemon-reload`, then `systemctl --user restart {UNIT_NAME}`.")


def _service_command(context: StepContext, run: ServiceRunner, found: str, verb: str, why: Callable[[], str]) -> None:
    code, text = run([found, "--user", verb, *([UNIT_NAME] if verb != "daemon-reload" else [])], context.environment)
    if code == 0:
        return
    if _NO_MANAGER.search(text) or "Failed to connect to" in text:
        raise WizardError(_no_manager_words(text))
    raise WizardError(f"{why()} The system said: {clean(text.strip())[:300]}.")


def _note_refused_checks(context: StepContext) -> None:
    """After the service runs this release, a note (never a failure) naming the stored catalog checks the run rules refuse, from the controller's own doctor report (P8-04 b2b)."""
    outcome = context.read_json(["doctor"])
    checks = outcome.data.get("checks") if isinstance(outcome.data, dict) else None
    found = next((item for item in checks if isinstance(item, dict) and item.get("check_id") == "policy.check_programs"), None) if isinstance(checks, list) else None
    if not isinstance(found, dict):
        context.say("Could not read the controller's checks report just now. Run `forgecommand doctor` to see whether any check in the check catalog will not run.")
        return
    if found.get("status") != "DEGRADED":
        return
    evidence = found.get("evidence")
    refused = evidence.get("refused") if isinstance(evidence, dict) else None
    ids = [clean(item) for item in refused if isinstance(item, str)] if isinstance(refused, list) else []
    if not ids:
        context.say("Note: some checks in the check catalog will not run. Run `forgecommand doctor` to see which.")
        return
    context.say("Note: these catalog checks will not run, because their program is not owned by root under /usr: " + ", ".join(ids) + ". Full verification that needs them fails closed until each is fixed. "
                "Fix each with the command line (shown next), or on the Admin page choose Policies > Checks, then Change or Remove.")
    for check_id in ids:
        context.say(f"  {check_id}: `forgecommand policy set check {check_id} -- PROGRAM [ARG ...]`, or `forgecommand policy set check {check_id} --remove`")


_UNIT_LINE = "Rewrite the scheduled backup units that run another release's program, so the next backup runs this release."


def _unit_rewrites(data: dict[str, Any]) -> list[dict[str, Any]]:
    """The scheduled-backup units the upgrade plan would rewrite (it lists them only when they run another release's program)."""
    listed = data.get("backup_units")
    return [item for item in listed if isinstance(item, dict) and item.get("action") == "REWRITE"] if isinstance(listed, list) else []


def _unit_digest(data: dict[str, Any]) -> str:
    """The plan digest for a current database whose only change is the backup units; it must be a 64-character hexadecimal value."""
    digest = data.get("plan_digest")
    if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise WizardError("The upgrade plan did not give a usable digest, so nothing was changed. Run `forgecommand upgrade plan` to see why, then choose retry.")
    return digest


def _say_units_done(context: StepContext, result: dict[str, Any]) -> None:
    done = result.get("backup_units_rewritten")
    context.say(f"{len(done) if isinstance(done, list) else 0} scheduled backup unit(s) rewritten to run this release.")
    problems = result.get("backup_unit_problems")
    for problem in problems if isinstance(problems, list) else []:
        context.say(f"Not rewritten: {clean(problem)[:300]}")


def _upgrade_service(context: StepContext, run: ServiceRunner, probe: ServiceRunner, clock: Callable[[], float], sleep: Callable[[float], None], wait_seconds: int,
                     running: _RunningRelease, own: str) -> None:
    """The service runs an older release.  Show one plan, ask once, then: pause and drain (old release), stop, upgrade the database (explicit mode), reload, start, verify.
    Never ``--force-quiesce``; nothing is stopped without the yes; every refusal before the stop changes nothing."""
    if running.python is None or running.name is None:
        raise WizardError(f"The service is running, but it could not be shown which release it runs: {running.why}. Because that is unknown, nothing was stopped or changed. "
                          f"To go on, stop it yourself with `systemctl --user stop {UNIT_NAME}`, then choose retry.")
    if not os.path.isfile(running.python):
        raise WizardError(f"The service is running release {clean(running.name)}, but that release's folder is gone ({clean(running.python)[:200]}). Its own program is what pauses the "
                          "controller and stops it handing out work, which must be done before the database is upgraded, and this release refuses to do it for an older database. "
                          "So nothing was stopped or changed. Restore that release folder (from a backup, or by installing that release again), then choose retry.")
    try:
        loaded = json.loads(_controller_config(context).read_text(encoding="utf-8"))
        mode = loaded.get("schema_upgrade", "implicit") if isinstance(loaded, dict) else None
    except (OSError, ValueError):
        mode = None
    if mode not in ("implicit", "explicit"):
        raise WizardError("The controller's configuration could not be read, or its schema_upgrade is not \"implicit\" or \"explicit\", so it is not known how the database is upgraded. "
                          "Nothing was stopped or changed. Run `forgecommand doctor` to see what in the configuration is wrong, then choose retry.")
    planned = context.read_json(["upgrade", "plan"])
    data = planned.data if isinstance(planned.data, dict) else {}
    status = data.get("status")
    if planned.code != 0 or status not in ("UPGRADE_REQUIRED", "UP_TO_DATE", "FRESH_INSTALL"):
        raise WizardError("The database could not be checked against this release, so nothing was stopped or changed. "
                          + _refusal_words(planned, "`forgecommand upgrade plan` did not give a readable answer.") + " Fix the cause, then choose retry.")
    behind = status == "UPGRADE_REQUIRED"
    digest = data.get("plan_digest")
    units = status == "UP_TO_DATE" and bool(_unit_rewrites(data))
    applying = (behind and mode == "explicit") or units
    if behind and mode == "explicit":
        digest = _explicit_plan_checks(data)
    elif units:
        digest = _unit_digest(data)
    schema = f"schema {clean(data.get('current_schema'))} to {clean(data.get('target_schema'))}"
    pending_count = 0
    if behind and mode == "explicit":
        listed = data.get("pending_migrations")
        pending_count = len(listed) if isinstance(listed, list) else 0
        database = f"Upgrade the database ({schema}, {pending_count} step{'s' if pending_count != 1 else ''}) with this release."
        safety = ("Work is never interrupted: if any is running, the wizard stops before the service and you choose retry later.", "A verified backup is written first.")
    elif behind:
        database = f"Nothing to run for the database ({schema}): the controller migrates it itself when it starts, after a backup of its own."
        safety = ("Work is never interrupted: if any is running, the wizard stops before the service and you choose retry later.",)
    else:
        database = "Nothing to run for the database: it is already at this release's schema."
        safety = ("Work is never interrupted: if any is running, the wizard stops before the service and you choose retry later.",)
    plan_file = _write_private(context.state_root, "setup-upgrade-plan.json", {
        "running_release": clean(running.name), "this_release": clean(own), "running_program": clean(running.python)[:200], "database": schema, "plan_digest": digest,
        "backup_destination": clean(data.get("backup_destination")) if behind and mode == "explicit" else None,
        "commands": ["forgecommand pause", "forgecommand workers drain", f"systemctl --user stop {UNIT_NAME}"]
                    + (["forgecommand upgrade plan", f"forgecommand upgrade apply --confirm {digest}"] if applying else [])
                    + ["systemctl --user daemon-reload", f"systemctl --user start {UNIT_NAME}"]})
    context.show_consent(
        f"Nothing has been changed yet. The service is running an earlier release ({clean(running.name)}), not this one ({clean(own)}).",
        ["Pause the controller and stop it handing out work.", "Stop the service.", database, *([_UNIT_LINE] if units else []), "Start the service again.",
         f"Wait up to {wait_seconds} seconds for it to answer, then check that it runs this release."],
        safety=safety, kept_plan=plan_file)
    if not context.confirm_plan("Upgrade the running service to this release?", answer_key="upgrade_service", verb="upgrade it",
                                yes_does="run the steps above, in order; if any fails, it stops there and says what is stopped",
                                no_does="stop here; nothing is stopped or changed"):
        raise WizardError("You did not say yes, so nothing was stopped or changed.")
    if not context.person_confirmed:
        raise WizardError("The wizard will not stop a service until you have said yes.")
    found = shutil.which("systemctl", path=context.environment.get("PATH"))
    if found is None:
        raise WizardError(_no_manager_words("systemctl is not installed here"))
    _quiet_old_release(context, run, running.python)
    context.say("The controller is paused and handing out no work.")
    _refuse_running_work(context, run, running.python)
    context.say("No work is running.")
    if applying:
        # The plan the person saw is the plan that is applied: it must not have changed, and the controller must really be quiet, before anything is stopped.
        again = context.read_json(["upgrade", "plan"])
        later = again.data if isinstance(again.data, dict) else {}
        if again.code != 0 or later.get("plan_digest") != digest:
            raise WizardError("The database or a backup unit changed after the plan was shown, so nothing was stopped. The controller is paused and handing out no work. Choose retry to see the plan again.")
        if behind and later.get("quiesced") is not True:
            raise WizardError("The controller is not shown as paused and drained after the running release was asked to do both, so nothing was stopped. "
                              "Look at `forgecommand status`, then choose retry.")
    _service_command(context, run, found, "stop",
                     lambda: f"The service did not stop, so nothing was upgraded. The controller is paused. Stop {UNIT_NAME} yourself or fix the cause, then choose retry.")
    context.say("The service is stopped.")
    if applying:
        applied = context.apply_plan(["upgrade", "apply"], str(digest))
        result = applied.data if isinstance(applied.data, dict) else {}
        if applied.code != 0 or result.get("status") not in ("APPLIED", "UP_TO_DATE"):
            raise WizardError(_refusal_words(applied, "The database upgrade did not finish.") + f" The service is STOPPED and the controller is paused; do not start it until this is fixed. "
                              f"If the database was not changed, run `forgecommand upgrade plan`, then `forgecommand upgrade apply --confirm` followed by the digest that plan prints "
                              f"yourself; then run `systemctl --user daemon-reload` and `systemctl --user start {UNIT_NAME}`, then choose retry.")
        if behind:
            context.say(f"The database was upgraded ({schema}); its backup is {clean(result.get('backup'))}.")
        if units or result.get("backup_units_rewritten") is not None:
            _say_units_done(context, result)
    _service_command(context, run, found, "daemon-reload",
                     lambda: f"The service manager could not reload its unit files. The service is STOPPED and the controller is paused. Fix the cause, then start it with `systemctl --user start {UNIT_NAME}` and choose retry.")
    _service_command(context, run, found, "start",
                     lambda: f"The service did not start. The service is STOPPED and the controller is paused. {_recent_log(run, context)}\nFix the cause, then start it with `systemctl --user start {UNIT_NAME}` and choose retry.")
    context.say("Started.")
    fact = _wait_until_answers(context, probe, clock, sleep, wait_seconds)
    if not fact.done:
        raise WizardError(f"The service was started but the controller did not answer within {wait_seconds} seconds. {fact.reason}\n{_recent_log(run, context)}\nThen choose retry.")
    _verify_this_release(context, probe)
    _note_refused_checks(context)
    context.say("The service now runs this release. The controller stays paused and hands out no work. Work resumes after requalification: "
                "the machines are qualified again with this release, and the steps after this one lead there.")



def _enable_and_verify(context: StepContext, run: ServiceRunner, probe: ServiceRunner, clock: Callable[[], float], sleep: Callable[[float], None], wait_seconds: int) -> None:
    """The plain start: reload the unit files, enable and start, wait until the controller answers, then check that the running program is this release."""
    found = shutil.which("systemctl", path=context.environment.get("PATH"))
    if found is None:
        raise WizardError(_no_manager_words("systemctl is not installed here"))
    # Always reload first, not only after the wizard's own repair: the unit file may have been written by an earlier run, by hand or by a manual
    # `setup apply`, and a reload of the user manager is harmless when nothing changed.
    code, text = run([found, "--user", "daemon-reload"], context.environment)
    if code != 0:
        if _NO_MANAGER.search(text) or "Failed to connect to" in text:
            raise WizardError(_no_manager_words(text))
        raise WizardError(f"The service manager could not reload its unit files, so nothing was started. The system said: {clean(text.strip())[:300]}. Fix the cause, then choose retry.")
    code, text = run([found, "--user", "enable", "--now", UNIT_NAME], context.environment)
    if code != 0:
        if _NO_MANAGER.search(text) or "Failed to connect to" in text:
            raise WizardError(_no_manager_words(text))
        if _NO_UNIT.search(text):
            raise WizardError(f"The service manager does not know {UNIT_NAME}, so its unit file is missing (it is written by the install and configure step, which also "
                              "repairs a launcher or unit that is gone, for example after `forgecommand setup reset`). Choose exit, then run the installer again: "
                              f"that step notices what is missing and offers to write it. The system said: {clean(text.strip())[:300]}")
        raise WizardError(f"The service did not start. The system said: {clean(text.strip())[:300]}.\n{_recent_log(run, context)}\nFix the cause, then choose retry.")
    context.say("Started.")
    fact = _wait_until_answers(context, probe, clock, sleep, wait_seconds)
    if not fact.done:
        raise WizardError(f"The service was started but the controller did not answer within {wait_seconds} seconds. {fact.reason}\n"
                          f"{_recent_log(run, context)}\nThen choose retry.")
    _verify_this_release(context, probe)
    _note_refused_checks(context)


def _rewrite_units_stopped(context: StepContext, run: ServiceRunner, probe: ServiceRunner, clock: Callable[[], float], sleep: Callable[[float], None], wait_seconds: int,
                           data: dict[str, Any]) -> bool:
    """The service is not running, the database is current, and a backup unit runs another release's program: the same confirmed change as `upgrade apply`, then the start."""
    digest = _unit_digest(data)
    plan_file = _write_private(context.state_root, "setup-upgrade-plan.json", {
        "database": "current", "plan_digest": digest,
        "commands": [f"forgecommand upgrade apply --confirm {digest}", "systemctl --user daemon-reload", f"systemctl --user enable --now {UNIT_NAME}"]})
    context.show_consent(
        "Nothing has been changed yet. The service is not running. Its database is current, but a scheduled backup unit still runs another release's program.",
        [_UNIT_LINE, "Start the service.", f"Wait up to {wait_seconds} seconds for it to answer, then check that it runs this release."],
        safety=("The database is not changed.", "A unit is rewritten only if it is still exactly as the plan shows."), kept_plan=plan_file)
    if not context.confirm_plan("Rewrite the backup units and start the service?", answer_key="upgrade_service", verb="rewrite and start it",
                                yes_does="run the steps above, in order", no_does="stop here; nothing is changed or started"):
        raise WizardError("You did not say yes, so nothing was changed or started.")
    if not context.person_confirmed:
        raise WizardError("The wizard will not change a backup unit until you have said yes.")
    applied = context.apply_plan(["upgrade", "apply"], digest)
    result = applied.data if isinstance(applied.data, dict) else {}
    if applied.code != 0 or result.get("status") not in ("APPLIED", "UP_TO_DATE"):
        raise WizardError(_refusal_words(applied, "The backup units were not rewritten.") + " The service is not running and nothing was started. "
                          "Run `forgecommand upgrade plan`, then `forgecommand upgrade apply --confirm` followed by the digest that plan prints yourself, then choose retry.")
    _say_units_done(context, result)
    _enable_and_verify(context, run, probe, clock, sleep, wait_seconds)
    context.say("The service now runs this release.")
    return True


def _upgrade_stopped_service(context: StepContext, run: ServiceRunner, probe: ServiceRunner, clock: Callable[[], float], sleep: Callable[[float], None], wait_seconds: int) -> bool:
    """The service is NOT running (a retry after an earlier stop, or stopped by hand) and the installation upgrades its database explicitly.  If the database is behind, this release
    refuses to start on it, so the upgrade is applied first, by the plan's digest, and only when the controller is shown quiet; never ``--force-quiesce``.
    True when this handled the start (or refused with its reason); False when the database needs nothing here and the plain start applies."""
    try:
        loaded = json.loads(_controller_config(context).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(loaded, dict):
        return False
    explicit = loaded.get("schema_upgrade") == "explicit"   # implicit: the controller migrates the database itself when it starts
    planned = context.read_json(["upgrade", "plan"])
    data = planned.data if isinstance(planned.data, dict) else {}
    if planned.code == 0 and data.get("status") == "UP_TO_DATE" and _unit_rewrites(data):
        return _rewrite_units_stopped(context, run, probe, clock, sleep, wait_seconds, data)
    if not explicit or planned.code != 0 or data.get("status") != "UPGRADE_REQUIRED":
        return False
    digest = _explicit_plan_checks(data)
    schema = f"schema {clean(data.get('current_schema'))} to {clean(data.get('target_schema'))}"
    if data.get("quiesced") is not True:
        raise WizardError(f"The service is not running and the database is behind this release ({schema}), but the controller is not shown as paused and drained, and the upgrade is refused until it is "
                          "(the wizard never forces it). Which release ran it last is no longer recorded, so the wizard cannot run that release's own pause and drain for you. Nothing was changed. "
                          "To go on, run `forgecommand pause` and then `forgecommand workers drain` with the program of the release that ran it last (it is in a folder of the installed releases), "
                          "then choose retry.")
    listed = data.get("pending_migrations")
    pending = listed if isinstance(listed, list) else []
    plan_file = _write_private(context.state_root, "setup-upgrade-plan.json", {
        "database": schema, "plan_digest": digest, "backup_destination": clean(data.get("backup_destination")),
        "commands": [f"forgecommand upgrade apply --confirm {digest}", "systemctl --user daemon-reload", f"systemctl --user enable --now {UNIT_NAME}"]})
    context.show_consent(
        f"Nothing has been changed yet. The service is not running, and its database is at an older schema than this release ({schema}). The controller is already paused and drained.",
        [f"Upgrade the database ({len(pending)} step{'s' if len(pending) != 1 else ''}) with this release.", "Start the service.",
         f"Wait up to {wait_seconds} seconds for it to answer, then check that it runs this release."],
        safety=("A verified backup is written first.", "The controller stays paused and hands out no work."), kept_plan=plan_file)
    if not context.confirm_plan("Upgrade the database and start the service?", answer_key="upgrade_service", verb="upgrade and start it",
                                yes_does="run the steps above, in order", no_does="stop here; nothing is changed or started"):
        raise WizardError("You did not say yes, so nothing was changed or started.")
    if not context.person_confirmed:
        raise WizardError("The wizard will not change a database until you have said yes.")
    applied = context.apply_plan(["upgrade", "apply"], digest)
    result = applied.data if isinstance(applied.data, dict) else {}
    if applied.code != 0 or result.get("status") not in ("APPLIED", "UP_TO_DATE"):
        raise WizardError(_refusal_words(applied, "The database upgrade did not finish.") + " The service is not running and nothing was started; do not start it until this is fixed. "
                          "If the database was not changed, run `forgecommand upgrade plan`, then `forgecommand upgrade apply --confirm` followed by the digest that plan prints "
                          "yourself, then choose retry.")
    context.say(f"The database was upgraded ({schema}); its backup is {clean(result.get('backup'))}.")
    _enable_and_verify(context, run, probe, clock, sleep, wait_seconds)
    context.say("The service now runs this release. The controller stays paused and hands out no work. Work resumes after requalification: "
                "the machines are qualified again with this release, and the steps after this one lead there.")
    return True


def _service_step(run: ServiceRunner, probe: ServiceRunner, clock: Callable[[], float], sleep: Callable[[float], None], wait_seconds: int) -> Step:
    def check(context: StepContext) -> FactResult:
        if _in_container(context):
            return _container_controller_answers(context)
        fact = _controller_answers(context, probe)
        if not fact.done:
            return fact
        # An answering controller is not enough: a service that was already running when the launcher and unit were replaced still runs the OLD program.
        mismatch = _release_mismatch(context, probe)
        if mismatch is not None:
            return FactResult(False, f"{fact.reason} But {mismatch[0][0].lower()}{mismatch[0][1:]} The service must be restarted on this release.")
        return fact

    def act(context: StepContext) -> None:
        if _in_container(context):
            _container_service_act(context)
            return
        if not _controller_config(context).exists():
            raise WizardError("ForgeCommand is not configured yet, so there is nothing to start. Finish the earlier step, then choose retry.")
        found_manager = shutil.which("systemctl", path=context.environment.get("PATH"))
        if found_manager is not None:
            state_code, state_text = probe([found_manager, "--user", "is-active", UNIT_NAME], context.environment)
            if state_code == 0:
                stale = _release_mismatch(context, probe)
                if stale is not None:
                    own = _own_release(context)
                    if own is not None:
                        _upgrade_service(context, run, probe, clock, sleep, wait_seconds, stale[1], own)
                        return
            elif not (_NO_MANAGER.search(state_text) or "Failed to connect to" in state_text):
                if _upgrade_stopped_service(context, run, probe, clock, sleep, wait_seconds):
                    return
        context.say("Nothing has been started yet. This will run, in this order:")
        context.say("  systemctl --user daemon-reload")
        context.say(f"  systemctl --user enable --now {UNIT_NAME}")
        context.say("The first makes the service manager read the unit file again, so a unit written just now (or by hand) is seen; it changes no unit and starts nothing.")
        context.say("That starts the controller as a background service for your user and starts it again at each login. It runs no work by itself and does not resume a paused controller.")
        if not context.confirm_plan("Start the service?", answer_key="start_service", verb="start it"):
            raise WizardError("You did not say yes, so nothing was started.")
        if not context.person_confirmed:
            raise WizardError("The wizard will not start a service until you have said yes.")
        _enable_and_verify(context, run, probe, clock, sleep, wait_seconds)

    return Step(name="service", title="The controller service is running", phase=SERVICE_PHASE, check=check, act=act)


# ----------------------------------------------------------------------------- PX-1h: approved locations for adding projects from the app (optional)

_PROJECT_ROOTS_SKIPPED = "Skipped by your choice: no approved location is being set (people cannot add projects from the app until an administrator sets one on Admin > Settings)."
_EVERYONE_WARNING = "anyone allowed here can add any folder in it as their own project"


def _project_roots_now(context: StepContext) -> list[object] | None:
    """The approved locations already set, read without a write; ``None`` when the settings cannot be read."""
    outcome = context.read_json(["setup", "setting", "list"])
    data = outcome.data
    rows = data.get("settings") if isinstance(data, dict) else None
    if outcome.code != 0 or not isinstance(rows, list):
        return None
    for row in rows:
        if isinstance(row, dict) and row.get("key") == "project_roots":
            return row.get("current") if isinstance(row.get("current"), list) else []
    return None


_LOCATIONS_SHOWN = 5


def _location_lines(roots: list[object]) -> str:
    """One line per approved location: its path and who may add projects from it; the first few, then ``and N more``."""
    lines = []
    for item in roots[:_LOCATIONS_SHOWN]:
        path = item.get("path") if isinstance(item, dict) else item
        allowed = item.get("allowed") if isinstance(item, dict) else None
        if allowed == "everyone":
            lines.append(f"  {clean(path)}: everyone may add projects from it")
        elif isinstance(allowed, list) and allowed:
            lines.append(f"  {clean(path)}: only {', '.join(clean(a) for a in allowed)} may add projects from it")
        else:
            lines.append(f"  {clean(path)}")
    if len(roots) > _LOCATIONS_SHOWN:
        lines.append(f"  and {len(roots) - _LOCATIONS_SHOWN} more (see Admin > Settings)")
    return "\n".join(lines)


def _account_count(context: StepContext) -> int | None:
    """How many accounts exist (read only); a controller database that does not exist yet means none; any other unreadable answer is ``None`` (the step then asks)."""
    outcome = context.read_json(["account", "list"])
    data = outcome.data
    if _error_code(outcome) == "DATABASE_MISSING":
        return 0
    accounts = data.get("accounts") if isinstance(data, dict) else None
    if outcome.code != 0 or not isinstance(accounts, list):
        return None
    return sum(1 for item in accounts if isinstance(item, dict) and not item.get("removed"))


def _plan_root_change(context: StepContext, base: list[str], lines: list[str], heading: str, question: str, answer_key: str, verb: str, no_change: str, what: str) -> None:
    """One change to the approved locations, as the command plans it: show the plan, ask yes, apply it.  Raises WizardError (nothing changed) when it is refused or not confirmed."""
    planned = context.read_json([*base, "--plan"])
    data = planned.data
    if planned.code == 0 and isinstance(data, dict) and data.get("status") == "NO_CHANGE":
        context.say(no_change)
        return
    if planned.code != 4 or not isinstance(data, dict) or data.get("status") != "PLAN" or not isinstance(data.get("digest"), str):
        raise WizardError(_refusal_words(planned, "The approved location could not be planned, so nothing was changed."))
    context.say(f"Nothing has been written yet. {heading}")
    for line in lines:
        context.say(line)
    if isinstance(data.get("takes_effect"), str):
        context.say(f"  takes effect: {clean(data['takes_effect'])}")
    if not context.confirm_plan(question, answer_key=answer_key, verb=verb):
        raise WizardError("You did not say yes, so nothing was changed.")
    applied = context.apply_plan(base, data["digest"])
    if applied.code != 0:
        raise WizardError(_refusal_words(applied, f"The command did not {what}, so nothing was changed."))


def _project_roots_step() -> Step:
    def wanted_path(context: StepContext) -> str:
        found = context.explicit("project_root_path")
        if found is None and context.at_terminal:
            if not context.choice("project_roots_wanted", "Set an approved folder people may add projects from, in the app?", default=False):
                return ""
            found = str(context.value("project_root_path", "Full path of the folder (each project is a folder inside it)"))
        path = (found or "").strip()
        context.given["project_root_path"] = path
        return path

    def check(context: StepContext) -> FactResult:
        if _in_kubernetes(context):
            return FactResult(True, "In this install the approved locations are set on Admin > Settings; nothing is set here.", nothing_found=True)
        roots = _project_roots_now(context)
        if roots:
            return FactResult(True, f"{len(roots)} approved {'location is' if len(roots) == 1 else 'locations are'} already set for adding projects from the app:\n"
                                    + _location_lines(roots), several=len(roots) != 1)
        if not wanted_path(context):
            return FactResult(True, _PROJECT_ROOTS_SKIPPED, nothing_found=True)
        return FactResult(False, "No approved location is set for adding projects from the app yet.")

    def act(context: StepContext) -> None:
        path = wanted_path(context)
        if not path:
            return
        if not path.startswith("/") or "\0" in path or "\n" in path:
            raise WizardError("The approved folder must be a full path that starts with /, for example /srv/projects, so nothing was changed.")
        count = _account_count(context)
        if count is not None and count <= 1:
            allowed = "everyone"
            context.say("This install has one account at most, so whoever has an account here may add projects from this folder; no question about who is needed. "
                        f"Note: {_EVERYONE_WARNING}. If you add more accounts later, you can name who may add from it on Admin > Settings.")
        else:
            if count is None:
                context.say("The accounts could not be read here, so who may add projects from this folder is asked, never assumed.")
            allowed = str(context.value("project_root_allowed", "Who may add projects from it: everyone, or account ids separated by commas")).strip()
            if allowed.lower() == "everyone":
                allowed = "everyone"
                context.say(f"Everyone chosen: {_EVERYONE_WARNING}.")
        base = ["setup", "setting", "project_roots", "--add", path, "--allowed", allowed]
        _plan_root_change(context, base, [f"  folder: {clean(path)}", f"  who may add projects from it: {clean(allowed)}"],
                          "This folder would be approved for adding projects from the app:", "Approve this folder?", "approve_project_root", "approve it",
                          "That folder is already approved with that choice; nothing was changed.", "approve the folder")

    return Step(name="project-locations", title="Approved locations for adding projects from the app (optional)", phase=INSTALL_PHASE, check=check, act=act,
                keep_or_change=("project_root_path", "project_root_allowed"),
                change=_change_project_roots)


def _change_project_roots(context: StepContext) -> bool:
    """Change the approved locations inside setup: add one or remove one, each with the command's own plan and the person's yes.  True when the step should look again."""
    roots = _project_roots_now(context)
    shown = [clean(str(item.get("path"))) for item in roots or [] if isinstance(item, dict)]
    context.say("The approved locations now: " + (", ".join(shown) if shown else "none") + ".")
    context.clear_inputs()
    while True:
        action = str(context.value("project_root_action", "Add a location or remove one? (add, remove or nothing)", default="nothing")).strip().lower()
        if action in ("add", "remove", "nothing"):
            break
        context.say("Please type add, remove or nothing.")
        context.forget("project_root_action")

    def finished(result: bool) -> bool:
        for key in ("project_root_action", "project_root_path", "project_root_remove"):
            context.given.pop(key, None)
        return result

    if action == "nothing":
        context.say("Nothing was changed: the approved locations are kept as they are.")
        return finished(False)
    try:
        if action == "add":
            path = str(context.value("project_root_path", "Full path of the folder to add (each project is a folder inside it)")).strip()
            if not path.startswith("/") or "\0" in path or "\n" in path:
                raise WizardError("The approved folder must be a full path that starts with /, for example /srv/projects, so nothing was changed.")
            allowed = "everyone"
            count = _account_count(context)
            if count is None or count > 1:
                allowed = str(context.value("project_root_allowed", "Who may add projects from it: everyone, or account ids separated by commas")).strip() or "everyone"
            _plan_root_change(context, ["setup", "setting", "project_roots", "--add", path, "--allowed", allowed],
                              [f"  folder: {clean(path)}", f"  who may add projects from it: {clean(allowed)}"],
                              "This folder would be approved for adding projects from the app:", "Approve this folder?", "approve_project_root", "approve it",
                              "That folder is already approved with that choice; nothing was changed.", "approve the folder")
        else:
            if not shown:
                context.say("No location is approved, so there is nothing to remove. It is kept as it is.")
                return finished(False)
            path = str(context.value("project_root_remove", "Which approved folder to remove (type its full path)", default=shown[0] if len(shown) == 1 else None,
                                     remembered=_one_of(shown))).strip()
            _plan_root_change(context, ["setup", "setting", "project_roots", "--remove", path], [f"  folder to remove: {clean(path)}"],
                              "This folder would no longer be approved; the other folders stay:", "Remove this folder?", "remove_project_root", "remove it",
                              "That folder is not approved; nothing was changed.", "remove the folder")
    except WizardError as error:
        context.say(f"{clean(str(error))} The approved locations are kept as they were.")
        return finished(False)
    return finished(True)


# ----------------------------------------------------------------------------- R22: the dashboard from other machines (optional)

REMOTE_DASHBOARD_STEP = "remote-dashboard"
_REMOTE_KEY = "remote_dashboard"
_API_ADDRESS_KEY = "api_listen_address"
_ORIGINS_KEY = "dashboard_origins"
_FIRST_ADMIN_KEY = "first_admin_name"
_API_CONSENT = "turn_on_api_listener"
_API_LISTEN = re.compile(r"--api-listen[ =](\S+)")
_CONTAINER_API_LISTEN = "0.0.0.0:8766"
_REMOTE_SKIPPED = ("Skipped by your choice: the dashboard opens on this machine only. To let other machines reach it later, run this wizard again and answer yes, "
                   "or run: forgecommand setup api-listener --plan")
# ECO-D-289: only a workstation install has ``setup api-listener``; a container and a Kubernetes install are told the wizard's hand-off instead.
_REMOTE_SKIPPED_HOSTED = ("Skipped by your choice: the dashboard opens on this machine only. To let other machines reach it later, run this wizard again and answer yes.")
ApiSeams = dict[str, Callable[..., Any]]


def _api_listen_now(context: StepContext) -> str | None:
    """Where the sign-in listener is turned on now, or None when it is off.  The wizard's own unit says it (its start line has --api-listen); in the container the
    FORGECOMMAND_API_LISTEN setting does.  Read only."""
    if _in_container(context):
        return context.environment.get("FORGECOMMAND_API_LISTEN", "").strip() or None
    from . import setup_reset, setup_worker_listener
    from .errors import ConductorError
    try:
        text = Path(setup_reset.setup_roots(context.environment)["unit"]).read_text(encoding="utf-8")
    except (ConductorError, OSError, ValueError):
        return None
    found = _API_LISTEN.search(setup_worker_listener.exec_line(text))
    return found.group(1) if found else None


def _saved_origins(context: StepContext) -> list[str]:
    """The dashboard addresses saved in the controller settings (``api_allow_origins``), read through ``setup setting list``; empty when none or unreadable."""
    outcome = context.read_json(["setup", "setting", "list"])
    rows = outcome.data.get("settings") if outcome.code == 0 and isinstance(outcome.data, dict) else None
    row = next((item for item in rows if isinstance(item, dict) and item.get("key") == "api_allow_origins"), None) if isinstance(rows, list) else None
    current = row.get("current") if row is not None else None
    return [str(item) for item in current if isinstance(item, str)] if isinstance(current, list) else []


def _origin_words(text: str) -> list[str]:
    words = [word for word in re.split(r"[\s,]+", text.strip()) if word]
    return [] if [word.lower() for word in words] == ["none"] else words


def remembered_listen_address(before: str) -> str | None:
    """A remembered listener address is offered again only while it is still a loopback address with a port."""
    from . import workstation_setup as ws
    from .errors import ConfigurationError
    try:
        ws.validate_api_listen(before, web_tls=None)
    except ConfigurationError:
        return None
    return before


def remembered_dashboard_addresses(before: str) -> str | None:
    """Remembered dashboard addresses are offered again only while every one is still a well-formed browser address."""
    from . import workstation_setup as ws
    from .errors import ConfigurationError
    try:
        ws.validate_api_allow_origins(_origin_words(before))
    except ConfigurationError:
        return None
    return before


def _remote_inputs(context: StepContext) -> tuple[str, list[str]]:
    """The listener address and the dashboard addresses: from the answers file (both optional), else asked, with none as the default (issues row 151: the start line carries only what the person gave; saved addresses stay allowed through the settings)."""
    from .setup_api_listener import DEFAULT_ADDRESS
    if context.from_file:
        address = str(context.given_in_file(context.step.name, _API_ADDRESS_KEY) or DEFAULT_ADDRESS).strip()
        given = context.given_in_file(context.step.name, _ORIGINS_KEY)
        origins = [] if given is None else _typed_origins(context, _origin_words(str(given)))[0]      # issues row 151: the start line carries only what the answers file names
        context.given.update({_API_ADDRESS_KEY: address, _ORIGINS_KEY: " ".join(origins) or "none"})
        return address, origins
    context.say_once("The dashboard addresses are the addresses people type in their browser to reach the dashboard through your proxy or tunnel. "
                     "The listener answers a browser only from these addresses.")
    address = str(context.value(_API_ADDRESS_KEY, "Where the sign-in listener answers on this machine (127.0.0.1:PORT; your proxy forwards to it)",
                                default=DEFAULT_ADDRESS, remembered=remembered_listen_address)).strip()
    while True:
        typed = _origin_words(str(context.value(_ORIGINS_KEY, "Dashboard addresses, as scheme://host[:port], separated by spaces (type none for none)",
                                                default="none", remembered=remembered_dashboard_addresses)))
        origins, refused = _typed_origins(context, typed)
        if not refused:
            context.given[_ORIGINS_KEY] = " ".join(origins) or "none"
            return address, origins
        context.say(refused)
        context.forget(_ORIGINS_KEY)


def _typed_origins(context: StepContext, typed: list[str]) -> tuple[list[str], str | None]:
    """Each typed dashboard address in the form a browser sends it: one trailing / is taken off with a line that says so.  The second value is the plain line for an
    address that cannot be used (a path, query or fragment names the part to remove and the form to type); None when every address was usable."""
    from . import workstation_setup as ws
    from .errors import ConfigurationError
    origins: list[str] = []
    for word in typed:
        try:
            origin, slash = ws.typed_origin(word)
        except ConfigurationError as exc:
            if not context.at_terminal:
                origins.append(word)       # an answers file: the plan refuses it as before, and the run stops there
                continue
            return origins, clean(str(exc).removeprefix("setup: "))
        if slash:
            context.say(f"Using {clean(origin)} (the trailing / is not part of a dashboard address).")
        origins.append(origin)
    return origins, None


def _remote_hand_off(context: StepContext) -> NeedsInteractive:
    return _hand_off(context, "In the container install the sign-in listener is a start option of the controller container, so it is turned on from the host. The settings step "
                              "writes it to the .env file in the repository root, and the controller container is made again; your settings and data stay on the state volume. "
                              "Plan it, apply the plan with the digest the plan prints, then start the controller:",
                     f"sh deploy/compose/settings.sh plan --listen {_CONTAINER_API_LISTEN}",
                     f"sh deploy/compose/settings.sh apply --confirm <digest from the plan> --listen {_CONTAINER_API_LISTEN}",
                     f"{_compose(context)} up -d",
                     action="reconfigure",
                     pod_why="In the Kubernetes install the sign-in listener is a setting of the install. It is chosen on your machine, where the install was set up, so it is "
                             "changed there, not from inside this pod. Your settings and data stay on the state volume.")


def _refusal_text(refusal: Exception) -> str:
    return clean(str(refusal))[:1200]


def _remote_dashboard_step(run: ServiceRunner, clock: Callable[[], float], sleep: Callable[[float], None], seams: ApiSeams | None = None) -> Step:
    """Asks whether the dashboard must be reached from other machines (default no).  On yes it turns the sign-in listener on through ``setup api-listener``'s own
    functions (plan, the person's yes, the digest checked again, apply), then offers the first administrator account when none exists.  ``seams`` (tests only):
    ``connector``, ``facts``, ``listener_status``."""
    given = seams or {}
    answered: list[str] = []        # set when the person was asked for the first account and skipped it or said no (an interruption never sets it)

    def listener_plan(context: StepContext, listen: str) -> dict[str, Any] | None:
        """The read-only plan for the listener that is on now (its sign-in facts), or None when the unit or the database cannot be read (then nothing says an account is missing)."""
        from . import setup_api_listener as sal
        from .errors import ConductorError
        try:
            return sal.running_listener_state(context.environment, facts=given.get("facts"))
        except (ConductorError, OSError, ValueError, KeyError, TypeError):
            return None

    def single_machine(context: StepContext) -> bool:
        """A workstation install that no other machine is attached to: its service unit has no worker listener."""
        return not _in_container(context) and _listener_address(context) is None

    def check(context: StepContext) -> FactResult:
        listen = _api_listen_now(context)
        if listen is not None:
            plan = listener_plan(context, listen)
            if plan is not None and not plan["ready"] and not plan["accounts"] and not answered:        # USE-07: the listener is on, but nobody can sign in yet, so the first account is still to do
                return FactResult(False, f"The sign-in listener is on ({clean(listen)}), but no account exists yet, so nobody can sign in.")
            return FactResult(True, f"Other machines can already reach the dashboard: the sign-in listener is on ({clean(listen)}).", nothing_found=True)
        from .setup_api_listener import DEFAULT_ADDRESS
        alone = single_machine(context)
        question = (f"Open the sign-in page on this machine, at {DEFAULT_ADDRESS}, and then make the first administrator account?" if alone
                    else "Must people reach the dashboard from other machines?")
        if not context.choice(_REMOTE_KEY, question, default=alone and not context.from_file):     # an answers file turns it on only with its own true
            return FactResult(True, _REMOTE_SKIPPED_HOSTED if _in_container(context) else _REMOTE_SKIPPED, nothing_found=True)
        return FactResult(False, "The sign-in listener is off, so the dashboard opens on this machine only.")

    def act(context: StepContext) -> None:
        if _in_container(context):
            raise _remote_hand_off(context)
        from . import model_change as mc
        from . import setup_api_listener as sal
        from . import setup_worker_listener as swl
        environment = context.environment
        facts = given.get("facts")
        connector = given.get("connector") or swl.tcp_accepts
        already = _api_listen_now(context)
        if already is not None:
            existing = listener_plan(context, already)
            if existing is not None:
                offer_account(context, existing, sal, connector, facts)
            return
        address, origins = _remote_inputs(context)
        try:
            plan = sal.make_plan(environment, address=address, origins=origins, facts=facts)
        except mc.ModelChangeRefusal as refusal:
            if getattr(refusal, "code", "").endswith(("_ORIGIN", "_ADDRESS")):      # an answer just typed was refused: retry would refuse it again
                raise AnswerRefused(_refusal_text(refusal)) from None
            raise WizardError(_refusal_text(refusal)) from None
        shown = sal.describe(plan)
        context.say("Nothing has been changed yet. This is exactly what would change:")
        for label, key in (("service unit", "unit"), ("listens on", "listen"), ("start line before", "exec_before"), ("start line after", "exec_after"),
                           ("signing in", "sign_in"), ("restart", "restart"), ("health check", "health_check"), ("if it fails", "rollback")):
            context.say(f"  {label}: {clean(shown[key])}")
        context.say(f"  dashboard addresses: {', '.join(clean(item) for item in plan['origins']) or 'none'}")
        saved_now = _saved_origins(context)
        copied = [item for item in plan["origins"] if item in saved_now]
        if copied:
            context.say(f"  These dashboard addresses were already saved in the settings: {', '.join(clean(item) for item in copied)}. The wizard copies them onto the "
                        "controller's start line as well, so they now sit in the settings and on the start line.")
        kept = [item for item in saved_now if item not in plan["origins"]]
        if kept:
            context.say(f"  saved in the settings, and still allowed: {', '.join(clean(item) for item in kept)}. This step does not remove them. To remove one, run "
                        "`forgecommand setup setting api_allow_origins --remove ADDRESS`, which shows the change first.")
        if not plan["accounts"]:
            context.say("  first account: there is no account yet. After the change the wizard offers to create the first administrator account and give it a "
                        "one-time setup code, shown only on this screen." if context.at_terminal else
                        "  first account: there is no account yet. The wizard prints the commands that make one, to run at a terminal.")
        if not context.confirm_plan("Turn the sign-in listener on and restart the controller service?", answer_key=_API_CONSENT, verb="turn it on"):
            raise WizardError("You did not say yes, so nothing was changed.")
        if not context.person_confirmed:
            raise WizardError("The wizard will not restart the controller service until you have said yes.")
        try:
            fresh = sal.make_plan(environment, address=address, origins=origins, facts=facts)
        except mc.ModelChangeRefusal as refusal:
            raise WizardError(_refusal_text(refusal)) from None
        if sal.describe(fresh)["digest"] != shown["digest"]:
            raise WizardError("Something changed after the plan was shown (the service unit, the setup or the ways to sign in), so nothing was changed. "
                              "Choose retry to see the new plan.")
        status = given.get("listener_status") or (lambda: sal.listener_record(Path(fresh["controller_root"])))
        try:
            result = sal.apply_plan(environment, fresh, runner=run, connector=connector, listener_status=status, clock=clock, sleep=sleep)
        except mc.ModelChangeRefusal as refusal:
            raise WizardError(_refusal_text(refusal)) from None
        finally:
            context.withdraw_confirmation()
        if result["status"] not in ("LISTENING", "WAITING_FOR_SIGN_IN"):
            raise WizardError(" ".join(clean(line) for line in [*result.get("next", []), *result.get("problems", [])])[:1500])
        if isinstance(result.get("rollback_command"), str):
            context.say("To undo this change and bring the old service settings back exactly, run: " + clean(result["rollback_command"]))
        if result["status"] == "LISTENING":
            context.say(f"The sign-in listener is on at {clean(fresh['address'])}. Point your proxy or tunnel at it.")
            return
        if fresh["accounts"] or not context.at_terminal:
            for line in result["next"][1:] if isinstance(result.get("rollback_command"), str) else result["next"]:
                context.say(clean(line))
            return
        context.say(f"The controller restarted with the sign-in listener turned on. It waits on {clean(fresh['address'])} until someone has a way to sign in.")
        offer_account(context, fresh, sal, connector, facts)

    def offer_account(context: StepContext, plan: dict[str, Any], sal: Any, connector: Any, facts: Any) -> None:
        """Ask for the first administrator account and make it through the account commands.  Ctrl-C or the end of input here stops the wizard before the step is Done."""
        if plan["accounts"]:
            return
        if not context.at_terminal:
            from . import operator_commands as oc
            context.say(f"No account exists yet, so nobody can sign in. To make one, run: {oc.account_create_command()}, then {oc.account_setup_code_command()}.")
            return

        def ask_name(_question: str) -> str:
            answer = str(context.value(_FIRST_ADMIN_KEY, "No account exists yet. Name of the first administrator account (type none to skip)", default="none")).strip()
            return "" if answer.lower() == "none" else answer

        def run_account(namespace: Any) -> int:
            words = ["account", namespace.account_command, namespace.name, *(["--role", namespace.role] if namespace.account_command == "create" else [])]
            return context.passthrough(words).code     # the command asks its own yes or no, and prints the setup code on the terminal only
        offered = sal.offer_first_account(plan, ask=ask_name, account_runner=run_account, connector=connector, clock=clock, sleep=sleep, facts=facts)
        for line in offered["next"]:
            context.say(clean(line))
        if offered["status"] in ("NO_ACCOUNT_MADE", "ACCOUNT_WITHOUT_CODE"):
            answered.append(offered["status"])      # the person answered, skipped or said no: the step is done and the lines above name the command to run later

    return Step(name=REMOTE_DASHBOARD_STEP, title="The sign-in page (optional)", phase=SERVICE_PHASE, check=check, act=act)


def api_listener_steps(*, run: ServiceRunner | None = None, clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                       seams: ApiSeams | None = None) -> tuple[Step, ...]:
    """The optional step that lets other machines reach the dashboard.  The keyword arguments exist for tests; the command line never sets them."""
    return (_remote_dashboard_step(run or run_systemctl, clock, sleep, seams),)


def install_steps(*, run: ServiceRunner | None = None, clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                  wait_seconds: int = SERVICE_WAIT_SECONDS, probe: ServiceRunner | None = None) -> tuple[Step, ...]:
    """The install-and-configure step, the repository step, the optional approved-locations step and the service step.  The keyword arguments exist for tests; the command line never sets them."""
    runner, prober = run or run_systemctl, probe or run_systemctl
    return (_configure_step(), _repository_step(runner, prober, clock, sleep, wait_seconds), _project_roots_step(), _service_step(runner, prober, clock, sleep, wait_seconds))
