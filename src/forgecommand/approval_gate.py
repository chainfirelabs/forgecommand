"""Controller-owned, fail-closed decisions for ACP tool approval requests.

The gate deliberately knows nothing about a terminal pane.  An ACP client calls
it with the exact request emitted by OMP, and it records the resulting one-time
decision before returning it to the runtime.  Shell execution is denied until a
controller-owned terminal mediator is selected; a pattern match alone is not a
containment boundary.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import uuid
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Mapping

from . import __version__
from .database import Database, utc_now
from .scope import scope_matches


APPROVAL_SCHEMA_VERSION = "1.0"
_WRITE_KINDS = frozenset({"edit", "delete", "move", "write"})
_READ_KINDS = frozenset({"read", "search"})


def _canonical(value: dict[str, Any]) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _digest(value: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _paths(value: Any) -> tuple[str, ...]:
    """Extract only explicit ACP path fields; unknown payload shapes fail closed."""
    if not isinstance(value, dict):
        return ()
    paths: list[str] = []
    for key in ("path", "sourcePath", "destinationPath"):
        item = value.get(key)
        if isinstance(item, str):
            paths.append(item)
    locations = value.get("locations")
    if isinstance(locations, list):
        for item in locations:
            if isinstance(item, dict) and isinstance(item.get("path"), str):
                paths.append(item["path"])
    return tuple(dict.fromkeys(paths))


@dataclass(frozen=True)
class ApprovalContext:
    task_id: str
    attempt_id: str
    dispatch_id: str
    worktree_path: Path
    allowed_write_scope: tuple[str, ...]
    read_scope: tuple[str, ...] = ("**",)
    runner_id: str | None = None
    session_id: str | None = None
    result_path: Path | None = None
    agent_workspace_root: str | None = None
    agent_result_path: str | None = None
    # FC-32.2: the read-only mount points (``/grants/<n>``) of the directories shared with this attempt.  Reads under them are allowed; every write under /grants is denied.
    grant_mounts: tuple[str, ...] = ()

    def policy_digest(self) -> str:
        return _digest({
            **({"grant_mounts": list(self.grant_mounts)} if self.grant_mounts else {}),
            "schema_version": APPROVAL_SCHEMA_VERSION,
            "task_id": self.task_id,
            "attempt_id": self.attempt_id,
            "dispatch_id": self.dispatch_id,
            "worktree_path": str(self.worktree_path.resolve()),
            "allowed_write_scope": self.allowed_write_scope,
            "read_scope": self.read_scope,
            "terminal_execution": "DENY_UNTIL_MEDIATED",
            "runner_id": self.runner_id,
            "session_id": self.session_id,
            "result_path": str(self.result_path.resolve()) if self.result_path else None,
            "agent_workspace_root": self.agent_workspace_root,
            "agent_result_path": self.agent_result_path,
        })


@dataclass(frozen=True)
class ApprovalDecision:
    approval_id: str
    operation_digest: str
    decision: str
    reason: str
    option_id: str | None
    # RC-RUNNER-EXIT: the request's own one-time refusal choice.  A refusal is answered with it, so the agent sees one refused tool call and goes on.
    # ``cancelled`` tells an agent that its whole turn was cancelled, and agents end the session on it; it stays only for a request that offers no clear refusal.
    reject_option_id: str | None = None

    def acp_response(self) -> dict[str, Any]:
        if self.option_id is not None:
            return {"outcome": {"outcome": "selected", "optionId": self.option_id}}
        if self.decision == "DENY" and self.reject_option_id is not None:
            return {"outcome": {"outcome": "selected", "optionId": self.reject_option_id}}
        return {"outcome": {"outcome": "cancelled"}}


class OperationApprovalGate:
    """Persisted, idempotent ACP approval gate.

    Only ``allow_once`` may be selected.  The caller must provide a request
    whose session and tool identifiers are retained in the audit record; the
    protocol request's untrusted title is never used as authorization input.
    """

    def __init__(self, database: Database, context: ApprovalContext, *, policy_version: str):
        self.database = database
        self.context = context
        self.policy_version = policy_version

    def decide(self, request: dict[str, Any]) -> ApprovalDecision:
        return self._record(request, terminal_operation_id=None)

    def decide_terminal(self, request: dict[str, Any], *, terminal_operation_id: str) -> ApprovalDecision:
        """Approve only a durable command-policy record bound to this ACP session.

        A terminal ID is insufficient by itself: the record must already have
        been created from a parsed direct argv by the controller's command
        policy, and its request hash, runner, session, tool call, attempt, and
        dispatch identities must match the received ACP permission request.
        """
        if not isinstance(terminal_operation_id, str) or not terminal_operation_id:
            raise TypeError("terminal operation id is required")
        return self._record(request, terminal_operation_id=terminal_operation_id)

    def deny(self, request: dict[str, Any], *, reason: str) -> ApprovalDecision:
        """Record a controller-originated fail-closed terminal denial."""
        if not isinstance(reason, str) or not reason:
            raise TypeError("denial reason is required")
        return self._record(request, terminal_operation_id=None, denial_reason=reason)

    def prior_terminal_denial(self, request: dict[str, Any]) -> ApprovalDecision | None:
        """Return an exact durable terminal denial before any new mediation.

        A tool-call ID is immutable for an ACP session. Replaying a request the
        controller has denied must return that denial, rather than acquiring a
        later approval because another command's pending slot has cleared.
        """
        operation = self._operation(request)
        if operation["tool_kind"] not in {"execute", "terminal", "bash"}:
            return None
        rows = self.database.query(
            """SELECT approval_id,operation_digest,decision,reason,selected_option_id
               FROM operation_approvals WHERE task_id=? AND attempt_id=? AND dispatch_id=?
               AND runner_id=? AND acp_session_id=? AND tool_call_id=? AND request_digest=?
               AND decision='DENY' ORDER BY decided_at LIMIT 1""",
            (
                self.context.task_id, self.context.attempt_id, self.context.dispatch_id,
                self.context.runner_id, operation["session_id"], operation["tool_call_id"],
                operation["request_digest"],
            ),
        )
        if not rows:
            return None
        prior = rows[0]
        return ApprovalDecision(
            prior["approval_id"], prior["operation_digest"], prior["decision"],
            prior["reason"], prior["selected_option_id"], self.reject_option_id(request),
        )

    def has_conflicting_operation_identity(self, request: dict[str, Any]) -> bool:
        """Return whether an immutable ACP operation identity changed shape.

        Direct ACP filesystem callbacks have a JSON-RPC request ID but no OMP
        tool-call ID.  The controller derives a stable tool-call identity from
        that callback ID.  A later callback with that identity may be an exact
        replay, but it cannot change path, content, session, or any other
        request-bound detail.
        """
        operation = self._operation(request)
        tool_call_id = operation.get("tool_call_id")
        session_id = operation.get("session_id")
        if (
            not operation["valid"]
            or self.context.runner_id is None
            or not isinstance(tool_call_id, str)
            or not isinstance(session_id, str)
        ):
            return False
        rows = self.database.query(
            """SELECT request_digest FROM operation_approvals
               WHERE task_id=? AND attempt_id=? AND dispatch_id=? AND runner_id=?
                 AND acp_session_id=? AND tool_call_id=?""",
            (
                self.context.task_id, self.context.attempt_id, self.context.dispatch_id,
                self.context.runner_id, session_id, tool_call_id,
            ),
        )
        return any(row["request_digest"] != operation["request_digest"] for row in rows)

    @staticmethod
    def has_unambiguous_allow_once(request: Mapping[str, Any]) -> bool:
        """Return whether ACP presents one safe, one-time choice.

        ACP commonly offers a reject option and may offer an `allow_always`
        option next to the one-time choice.  The controller accepts that
        presentation only when every option is recognized and exactly one
        unique `allow_once` option can be selected.
        """
        if not isinstance(request, Mapping):
            return False
        options = request.get("options")
        if not isinstance(options, list) or not options:
            return False
        supported = {"allow_once", "allow_always", "reject_once", "reject_always"}
        seen_ids: set[str] = set()
        once_ids: list[str] = []
        for option in options:
            if not isinstance(option, Mapping):
                return False
            option_id = option.get("optionId")
            kind = option.get("kind")
            if not isinstance(option_id, str) or not option_id or not isinstance(kind, str):
                return False
            if option_id in seen_ids or kind not in supported:
                return False
            seen_ids.add(option_id)
            if kind == "allow_once":
                once_ids.append(option_id)
        return len(once_ids) == 1

    @staticmethod
    def reject_option_id(request: Any) -> str | None:
        """The id of the one ``reject_once`` choice of a well-formed request, or ``None``.  Every option must be a recognized kind with its own id, and exactly one must be ``reject_once``;
        anything else is answered as before (``cancelled``)."""
        options = request.get("options") if isinstance(request, Mapping) else None
        if not isinstance(options, list) or not options:
            return None
        seen: set[str] = set()
        rejects: list[str] = []
        for option in options:
            if not isinstance(option, Mapping):
                return None
            option_id, kind = option.get("optionId"), option.get("kind")
            if not isinstance(option_id, str) or not option_id or option_id in seen or kind not in {"allow_once", "allow_always", "reject_once", "reject_always"}:
                return None
            seen.add(option_id)
            if kind == "reject_once":
                rejects.append(option_id)
        return rejects[0] if len(rejects) == 1 else None

    def _record(
        self, request: dict[str, Any], *, terminal_operation_id: str | None,
        denial_reason: str | None = None,
    ) -> ApprovalDecision:
        decision = self._record_decision(request, terminal_operation_id=terminal_operation_id, denial_reason=denial_reason)
        if decision.decision == "DENY":
            refusal = self.reject_option_id(request)
            if refusal is not None:
                return dataclasses.replace(decision, reject_option_id=refusal)
        return decision

    def _record_decision(
        self, request: dict[str, Any], *, terminal_operation_id: str | None,
        denial_reason: str | None = None,
    ) -> ApprovalDecision:
        operation = self._operation(request)
        if terminal_operation_id is not None:
            operation["terminal_operation_id"] = terminal_operation_id
        operation_digest = _digest(operation)
        with self.database.transaction() as connection:
            prior = connection.execute(
                "SELECT approval_id,decision,reason,selected_option_id FROM operation_approvals "
                "WHERE attempt_id=? AND operation_digest=?",
                (self.context.attempt_id, operation_digest),
            ).fetchone()
            if prior is not None:
                return ApprovalDecision(
                    prior["approval_id"], operation_digest, prior["decision"], prior["reason"],
                    prior["selected_option_id"],
                )
            if denial_reason is None:
                decision, reason, option_id = self._decide(
                    connection, operation, terminal_operation_id=terminal_operation_id,
                )
            else:
                decision, reason, option_id = "DENY", denial_reason, None
            approval_id = f"approval-{uuid.uuid4()}"
            now = utc_now()
            connection.execute(
                """INSERT INTO operation_approvals
                   (approval_id,schema_version,task_id,attempt_id,dispatch_id,worktree_path,
                    policy_digest,operation_digest,operation_json,decision,reason,
                    selected_option_id,requested_at,decided_at,runner_id,acp_session_id,tool_call_id,
                    request_digest,operation_class,terminal_operation_id)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    approval_id, APPROVAL_SCHEMA_VERSION, self.context.task_id,
                    self.context.attempt_id, self.context.dispatch_id,
                    str(self.context.worktree_path.resolve()), self.context.policy_digest(),
                    operation_digest, _canonical(operation), decision, reason, option_id, now, now,
                    self.context.runner_id, operation.get("session_id"), operation.get("tool_call_id"),
                    operation["request_digest"], operation["tool_kind"], terminal_operation_id,
                ),
            )
            if terminal_operation_id is not None and decision == "ALLOW_ONCE":
                updated = connection.execute(
                    """UPDATE terminal_operations SET decision='ALLOW_ONCE',approval_id=?
                       WHERE terminal_operation_id=? AND decision='POLICY_VALIDATED' AND state='PREPARED'""",
                    (approval_id, terminal_operation_id),
                )
                if updated.rowcount != 1:
                    raise RuntimeError("prepared terminal operation changed during approval")
            self.database.audit(
                connection, actor="controller", event_type="OPERATION_APPROVAL_DECIDED",
                reason=reason, controller_version=__version__, policy_version=self.policy_version,
                task_id=self.context.task_id, attempt_id=self.context.attempt_id,
                details={
                    "approval_id": approval_id, "operation_digest": operation_digest,
                    "decision": decision, "tool_kind": operation["tool_kind"],
                    "paths": operation["paths"], "terminal_mediated": terminal_operation_id is not None,
                },
            )
        return ApprovalDecision(approval_id, operation_digest, decision, reason, option_id)

    def _operation(self, request: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(request, dict):
            return {"tool_kind": "unknown", "paths": [], "options": [], "valid": False, "request_digest": _digest({"invalid": True})}
        tool = request.get("toolCall")
        if not isinstance(tool, dict):
            return {"tool_kind": "unknown", "paths": [], "options": [], "valid": False, "request_digest": _digest(request)}
        raw_input = tool.get("rawInput")
        if raw_input is not None and not isinstance(raw_input, dict):
            return {"tool_kind": "unknown", "paths": [], "options": [], "valid": False, "request_digest": _digest(request)}
        tool_kind = str(tool.get("kind", "unknown")).lower()
        paths = tuple(sorted(set(_paths(tool) + _paths(raw_input))))
        options = request.get("options")
        option_ids = (
            tuple(str(option["optionId"]) for option in options if option["kind"] == "allow_once")
            if self.has_unambiguous_allow_once(request) and isinstance(options, list)
            else ()
        )
        return {
            "tool_kind": tool_kind,
            "paths": list(paths),
            "options": list(option_ids),
            "session_id": request.get("sessionId") if isinstance(request.get("sessionId"), str) else None,
            "tool_call_id": tool.get("toolCallId") if isinstance(tool.get("toolCallId"), str) else None,
            "request_digest": _digest(request),
            "valid": bool(option_ids and request.get("sessionId") and tool.get("toolCallId")),
        }

    def _decide(self, connection: Any, operation: dict[str, Any], *, terminal_operation_id: str | None) -> tuple[str, str, str | None]:
        if not operation["valid"]:
            return "DENY", "malformed ACP approval request", None
        kind = operation["tool_kind"]
        if kind in {"execute", "terminal", "bash"}:
            if terminal_operation_id is None or self.context.runner_id is None or self.context.session_id is None:
                return "DENY", "terminal execution requires the controller terminal mediator", None
            terminal = connection.execute(
                """SELECT terminal_operation_id FROM terminal_operations WHERE terminal_operation_id=?
                   AND runner_id=? AND attempt_id=? AND dispatch_id=? AND session_id=? AND tool_call_id=?
                   AND request_digest=? AND decision='POLICY_VALIDATED' AND state='PREPARED'""",
                (terminal_operation_id, self.context.runner_id, self.context.attempt_id,
                 self.context.dispatch_id, self.context.session_id, operation["tool_call_id"],
                 operation["request_digest"]),
            ).fetchone()
            if terminal is None:
                return "DENY", "terminal request is not bound to a prepared controller command", None
            return "ALLOW_ONCE", "terminal argv accepted by controller command policy", operation["options"][0]
        if kind not in _WRITE_KINDS | _READ_KINDS:
            return "DENY", f"unsupported ACP tool kind: {kind}", None
        paths = operation["paths"]
        if not paths:
            return "DENY", "approval request did not declare an absolute path", None
        if kind in _WRITE_KINDS and self.context.result_path is not None:
            result_path = str(self.context.result_path.resolve())
            if all(path == result_path for path in paths) or (
                self.context.agent_result_path is not None
                and all(path == self.context.agent_result_path for path in paths)
            ):
                return "ALLOW_ONCE", "ResultPacket endpoint is controller-bound and separately validated", operation["options"][0]
        if any(path == "/grants" or path.startswith("/grants/") for path in paths):
            # FC-32.2: a shared directory is read-only and only a granted /grants/<n> exists; a write kind, a mount point that was not granted, or a path with . or .. is denied.
            if kind in _WRITE_KINDS:
                return "DENY", "shared directories are read-only", None
            if not all(self._in_grant(path) for path in paths):
                return "DENY", "requested path is not inside a shared directory of this attempt", None
            return "ALLOW_ONCE", "path is inside a read-only shared directory of this attempt", operation["options"][0]
        scopes = self.context.allowed_write_scope if kind in _WRITE_KINDS else self.context.read_scope
        if not all(self._in_scope(path, scopes) for path in paths):
            return "DENY", "requested path is outside the immutable task scope", None
        return "ALLOW_ONCE", "path operation is inside the immutable task scope", operation["options"][0]

    def _in_grant(self, raw_path: str) -> bool:
        """Whether ``raw_path`` is a plain path under one of this attempt's granted mount points (no ``.`` or ``..``, no doubled slash)."""
        parts = raw_path.split("/")
        if len(parts) < 4 or parts[0] != "" or parts[1] != "grants" or any(part in {"", ".", ".."} for part in parts[2:]):
            return False
        return f"/grants/{parts[2]}" in self.context.grant_mounts

    def _in_scope(self, raw_path: str, scopes: tuple[str, ...]) -> bool:
        try:
            root = self.context.worktree_path.resolve()
            if self.context.agent_workspace_root is None:
                path = Path(raw_path).resolve(strict=False)
                relative = path.relative_to(root).as_posix()
            else:
                agent_path = PurePosixPath(raw_path)
                agent_root = PurePosixPath(self.context.agent_workspace_root)
                relative = agent_path.relative_to(agent_root).as_posix()
                if any(part in {"", ".", ".."} for part in PurePosixPath(relative).parts):
                    return False
        except (TypeError, ValueError):
            return False
        if relative == ".git" or relative.startswith(".git/"):
            return False
        return any(scope_matches(relative, scope) for scope in scopes)
