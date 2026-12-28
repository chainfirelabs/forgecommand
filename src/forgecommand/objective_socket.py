"""M12 (HO-RUN-03): ``forgecommand run`` and ``objective submit`` beside a running controller.

Both commands run controller logic, so they must own the controller lock (FR-04c).  When ``serve`` holds it and has a control socket, the command line sends the same
call to that controller as one ``objective.run`` / ``objective.submit`` intent instead: the controller plans and commits in its own process, and the command line prints
the same body and exits with the same code as when it runs the call itself.  The command line holds no lock while it does this (it never got one), so the two locks are
never held together.  Without a control socket the plain CONTROLLER_BUSY refusal stays.
"""
from __future__ import annotations

import argparse
import json
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable

from .errors import ConductorError

LIFETIME_SECONDS = 600          # the longest an intent may live (MAX_INTENT_LIFETIME_SECONDS): planning that takes longer is refused by the controller and nothing is started
SOCKET_TIMEOUT_SECONDS = LIFETIME_SECONDS + 60
UNKNOWN_WORDS = ("The reply from the running controller did not arrive or could not be understood, so it is not known whether the work was planned. "
                 "outcome unknown: run `forgecommand status` to see whether it is there before you run this again.")


class SocketRefusal(ConductorError):
    """A refusal on the way to or from the running controller, already in plain words, with its stable error code."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def routed(args: argparse.Namespace, refusal: BaseException) -> bool:
    """True when this refused command can go to the running controller instead: ``run`` or ``objective submit``, refused because ``serve`` holds the lock."""
    if getattr(refusal, "holder_purpose", None) != "serve":
        return False
    return args.command == "run" or (args.command == "objective" and getattr(args, "objective_command", None) == "submit")


def socket_path(root: Path) -> str | None:
    from .config import Settings
    from .service import read_control_socket_record
    return read_control_socket_record(Path(Settings.from_root(root).database).parent)


def _call(path: str, method: str, url: str, payload: dict[str, Any] | None = None) -> tuple[int, Any]:
    import http.client
    import socket as _socket

    class Connection(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
            self.sock.settimeout(SOCKET_TIMEOUT_SECONDS)
            self.sock.connect(path)
    connection = Connection("localhost", timeout=SOCKET_TIMEOUT_SECONDS)
    try:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        connection.request(method, url, body=body, headers={"Content-Type": "application/json", "Content-Length": str(len(body))} if body is not None else {})
        response = connection.getresponse()
        return response.status, json.loads(response.read().decode("utf-8"))
    finally:
        connection.close()


def send(path: str, intent_type: str, params: dict[str, Any]) -> dict[str, Any]:
    """Send one intent as the workstation and return the controller's result, or raise a refusal in the controller's own words."""
    from .intents import digest_of
    from .repo_register import _refusal_text
    now = datetime.now(UTC)
    envelope = {"schema_version": "1.0", "intent_type": intent_type, "target": "objective", "params": params, "idempotency_key": "cli-" + intent_type + "-" + uuid.uuid4().hex,
                "issued_at": now.isoformat(timespec="seconds"), "expires_at": (now + timedelta(seconds=LIFETIME_SECONDS)).isoformat(timespec="seconds"),
                "precondition_digest": digest_of({"intent_type": intent_type, "request": "objective"})}
    try:
        status, answer = _call(path, "POST", "/api/v1/intents", envelope)
    except (OSError, ValueError) as exc:
        if isinstance(exc, ConnectionRefusedError | FileNotFoundError):     # nothing reached the controller
            raise SocketRefusal("CONTROLLER_UNREACHABLE", "The running controller's control socket did not answer, so nothing was sent. Check that the controller is running, "
                                  "then run this again.") from None
        raise SocketRefusal("OUTCOME_UNKNOWN", UNKNOWN_WORDS) from None
    except Exception:  # noqa: BLE001 - http.client's own errors after the request was sent
        raise SocketRefusal("OUTCOME_UNKNOWN", UNKNOWN_WORDS) from None
    if not isinstance(answer, dict):
        raise SocketRefusal("OUTCOME_UNKNOWN", UNKNOWN_WORDS)
    if status == 200 and answer.get("outcome") == "SUCCEEDED" and isinstance(answer.get("result"), dict):
        return answer["result"]
    if (status == 200 and answer.get("outcome") == "FAILED") or (400 <= status < 500 and status not in (408, 409)):
        code, words = _refusal_text(answer)
        raise SocketRefusal(code, words)
    raise SocketRefusal("OUTCOME_UNKNOWN", UNKNOWN_WORDS + f" (status {status})")


def run(args: argparse.Namespace, path: str, *, root: Path, watch: Callable[..., Any]) -> int:
    """``run`` or ``objective submit`` through the running controller: the same body and exit code as the command run here."""
    from . import cli
    if args.command == "objective":
        from .contracts import TaskBrief
        from .orchestration import PlanSpec
        params: dict[str, Any] = {"brief": TaskBrief.from_path(args.brief).to_object(), "risk": args.risk, "documentation_policy": args.documentation_policy,
                                  "priority": args.priority, "attempt_limit": args.attempt_limit}
        if args.plan:
            params["plan"] = PlanSpec.from_path(args.plan).to_object()
        cli.emit(send(path, "objective.submit", params))
        return cli.EXIT_OK
    params = {"prompt": args.prompt, "cwd": str(Path.cwd()), "scopes": list(args.scope), "checks": list(args.check), "risk": args.risk, "local_only": bool(args.local_only)}
    if args.repo:
        params["repository"] = args.repo
    outcome = send(path, "objective.run", params)
    if outcome.get("status") == "NEEDS_CLARIFICATION" and sys.stdin.isatty():
        from .qualification_run import _default_ask  # discards input queued before each question, reads from the terminal
        answers = [_default_ask(str(question)).strip() for question in outcome["body"]["questions"]]
        outcome = send(path, "objective.run", {**params, "clarification_answers": answers})
    body = outcome.get("body") if isinstance(outcome.get("body"), dict) else {}
    if args.watch and outcome.get("status") == "PLANNED":
        from .controller import Controller
        body = {**body, "watch": watch(Controller.from_root(root), str(body["plan_id"]), seconds=getattr(args, "watch_seconds", None))}   # (reads only)
    cli.emit(body)
    return 0 if outcome.get("status") in {"PLANNED", "NEEDS_CLARIFICATION"} else 1
