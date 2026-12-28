"""Start the tool gateway for one attempt (FC-20.4b3b, contract FC-20.4b rules 4, 10 and 11).

The ACP supervisor (``runtime/acp_supervisor``) calls ``start_tool_gateway`` once, before the agent starts, for an attempt whose frozen packet has tool-server connections with callable
tools, and stops the gateway after the agent is gone.  The module lives outside ``runtime/`` on purpose: it builds ``ToolGatewayAuthority`` (which resolves authority from durable state),
and runtime modules must not import that (FC-20.3).  The supervisor imports this module lazily, only when its configuration names a gateway socket.

What it builds, per frozen connection: a ``SQLiteAdmission`` for this attempt (task, attempt, runner and that one connection id) whose ``authority`` is a ``ToolGatewayAuthority`` over the frozen
connections, the contexts and ``account_unknown`` the packet was frozen with, the task's own repository as its project, a late-bound ``session_alive``, the upstream's pinned
classification and the caller's ``sink_is_local``; and an upstream, from one seam, ``upstream_binding``.

A started program binds ``StdioUpstream`` (FC-20.4b4c1).  No upstream that reaches a network exists yet (b2h), so only ``UnavailableUpstream`` raises on every list and call: an address-reached connection binds it,
and so does a started program whose entry is gone, disabled or changed.  The ``UpstreamError`` it raises is shown to the agent by the gateway as a plain tool error and kept by the record as a row (rule 11: a server that cannot be reached is a tool error, not a block).  Tests replace the seam.

Nothing here is given a key value or an address: the packet holds digests only (rule 10), and so the binding is given digests only.
"""
from __future__ import annotations

import threading
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from .database import Database
from .errors import ValidationFailure
from .runtime.tool_gateway import ToolGateway, Upstream, UpstreamError
from .runtime.tool_program import FAIL_NOT_STARTED, StdioUpstream, ToolProgramRefused, program_argv
from .settings_store import SettingsStore
from .skill_loading import target_digest
from .runtime.tool_gateway_record import SQLiteAdmission
from .tool_gateway_authority import FrozenConnection, ToolGatewayAuthority, frozen_contexts, frozen_from_capabilities

_MISSING = "the task packet does not name its {name}, so the tool gateway was not started"


class UnavailableUpstream:
    """The upstream while none that reaches a server exists: every request fails, and the gateway turns that into a plain tool error (the call is recorded; nothing raises)."""

    def list_tools(self) -> list[dict[str, Any]]:
        raise UpstreamError("no tool server can be reached from here yet")

    def call(self, name: str, arguments: dict[str, Any], *, timeout: float) -> dict[str, Any]:     # noqa: ARG002 - the Upstream shape
        raise UpstreamError("no tool server can be reached from here yet")


class StartFailedUpstream:
    """A started program that could not be started (its command is refused now): every request fails as a tool error with a row, and nothing is started."""

    def list_tools(self) -> list[dict[str, Any]]:
        raise UpstreamError("the tool program cannot be started", FAIL_NOT_STARTED)

    def call(self, name: str, arguments: dict[str, Any], *, timeout: float) -> dict[str, Any]:     # noqa: ARG002 - the Upstream shape
        raise UpstreamError("the tool program cannot be started", FAIL_NOT_STARTED)


def _current_entry(database: Database, connection_id: str) -> Mapping[str, Any] | None:
    """The connection's entry in the settings as they are now (``None`` when the settings cannot be read or the connection is gone)."""
    record = SettingsStore(database).current()
    if not record.readable:
        return None
    return next((entry for entry in record.mcp_connections if entry.get("id") == connection_id), None)


def upstream_binding(frozen: FrozenConnection, connection_id: str | None = None, database: Database | None = None) -> tuple[Upstream, bool, Sequence[str]]:
    """The one seam: ``(upstream, is_local, secret_values)`` for one frozen connection.

    An address-reached connection can reach nothing yet (b2h): ``UnavailableUpstream``, not local (so a cloud decision would apply), no secret.  A started program (``managed-stdio``) is bound only
    when the settings, read now, still hold that connection enabled with the very command that was frozen (``target_digest``); then it is a ``StdioUpstream`` in the sandbox (local, no secret, its
    command held here and nowhere else).  A missing, disabled or changed entry, an unreadable setting or a command that is refused now gives ``UnavailableUpstream`` / ``StartFailedUpstream``."""
    if frozen.kind != "managed-stdio" or connection_id is None or database is None:
        return UnavailableUpstream(), False, ()
    entry = _current_entry(database, connection_id)
    if entry is None or entry.get("kind") != "managed-stdio" or entry.get("status") != "enabled" or target_digest(entry) != frozen.url_digest:
        return UnavailableUpstream(), False, ()
    command = [str(part) for part in entry.get("command") or []]
    try:
        program_argv(command)
    except ToolProgramRefused:
        return StartFailedUpstream(), True, ()
    return StdioUpstream(command), True, ()


class LateSession:
    """``session_alive`` for the authority, bound after the mediator exists.  Until then, and after a failure, the session is not alive (fail closed)."""

    def __init__(self) -> None:
        self._alive: Callable[[], bool] | None = None
        self._lock = threading.Lock()

    def bind(self, alive: Callable[[], bool]) -> None:
        with self._lock:
            self._alive = alive

    def __call__(self) -> bool:
        with self._lock:
            alive = self._alive
        return alive is not None and alive() is True


def frozen_for(task_packet: Mapping[str, Any]) -> dict[str, FrozenConnection]:
    """The connections with callable tools that a packet froze (empty when there are none; ``ValidationFailure`` when the block cannot be read)."""
    return frozen_from_capabilities(task_packet.get("capabilities"))


def _identity(task_packet: Mapping[str, Any], key: str) -> str:
    value = task_packet.get(key)
    if not isinstance(value, str) or not value:
        raise ValidationFailure(_MISSING.format(name=key.replace("_", " ")))
    return value


_LOOPBACK = "127.0.0.1"      # (the one host ``OMPACPLaunch.inference_bridge`` writes for a loopback endpoint)


def local_sink() -> bool:
    """A sink that is always local.  It is only the default of ``start_tool_gateway``, for a caller that already knows its model endpoint is on this machine."""
    return True


def model_sink(forward: Any) -> Callable[[], bool]:
    """The sink of a step whose model is reached through the inference bridge ``forward`` (the launch's ``inference_forward``).

    The answer is ``True`` only for a bridge to the loopback host: a mapping whose ``upstream_host`` is exactly ``"127.0.0.1"`` and that carries no ``network_policy`` and
    no ``tls``.  Anything else answers ``False``: no bridge (the model endpoint is not known here), a declared private target on another machine, a TLS target, a host that
    is missing or is not a string, and a bridge that cannot be read.  The answer is taken once, when the gateway starts, so a later change to the mapping changes nothing."""
    try:
        local = (isinstance(forward, Mapping) and type(forward.get("upstream_host")) is str and forward.get("upstream_host") == _LOOPBACK
                 and "network_policy" not in forward and "tls" not in forward)
    except Exception:       # noqa: BLE001 - a bridge that cannot be read is not proven local
        local = False
    return local_sink if local is True else _remote_sink


def _remote_sink() -> bool:
    return False


def start_tool_gateway(config: Mapping[str, Any], database: Database, session_alive: Callable[[], bool], *,
                       sink_is_local: Callable[[], bool] = local_sink) -> ToolGateway | None:
    """The started gateway of this attempt, or ``None`` when its packet froze no connection with callable tools.

    ``config`` is the supervisor's configuration (its ``tool_gateway.socket_path``, ``runner_id`` and immutable ``task_packet``).  Any identity that is missing or empty raises
    ``ValidationFailure`` (the caller starts nothing).  The caller stops the returned gateway.

    ``sink_is_local`` says whether the model endpoint that receives each tool result is local.  The authority asks it on every call, and only an exact ``True`` counts.  The
    supervisor passes ``model_sink`` of its inference bridge.  The default, ``local_sink``, is only for a caller that already knows its model endpoint is on this machine.
    A caller relaying a step from another machine passes a function that answers ``False``."""
    packet = config["task_packet"]
    frozen = frozen_for(packet)
    if not frozen:
        return None
    contexts, account_unknown = frozen_contexts(packet.get("capabilities"))
    task_id, attempt_id, project = _identity(packet, "task_id"), _identity(packet, "attempt_id"), _identity(packet, "repository_id")
    runner_id = config.get("runner_id")
    if not isinstance(runner_id, str) or not runner_id:
        raise ValidationFailure(_MISSING.format(name="runner id"))
    section = config.get("tool_gateway")
    if not isinstance(section, Mapping) or not isinstance(section.get("socket_path"), str):
        raise ValidationFailure("the supervisor configuration does not name a tool gateway socket, so the tool gateway was not started")
    bound: dict[str, tuple[Upstream, bool, tuple[str, ...]]] = {}
    for connection_id, connection in frozen.items():
        upstream, is_local, secrets = upstream_binding(connection, connection_id, database)
        bound[connection_id] = (upstream, is_local is True, tuple(secrets))
    authority = ToolGatewayAuthority(
        task_id=task_id, attempt_id=attempt_id, project=project, frozen=frozen, contexts=contexts, account_unknown=account_unknown, session_alive=session_alive,
        is_local=lambda connection_id: bound[connection_id][1], sink_is_local=sink_is_local)
    connections = {
        connection_id: (bound[connection_id][0], SQLiteAdmission(lambda: database.connect(), task_id=task_id, attempt_id=attempt_id, runner_id=runner_id, connections={connection_id},
                                                                 authority=authority))
        for connection_id in frozen}
    return ToolGateway(socket_path=section["socket_path"], connections=connections, secret_values=lambda: [secret for _, _, secrets in bound.values() for secret in secrets]).start()
