"""Where a tool result goes (RC-C0): the gateway classifies a call by its upstream and by the model endpoint that receives the result.

A call is local only when the upstream and the sink both answer exactly ``True``.  Every other answer, an exception included, makes the call cloud, so it needs the project's
``CloudAccess.decision``.  A refused call is refused at admission: the spy upstream is never listed or called, and the agent sees only the gateway's fixed refusal words.
"""
from __future__ import annotations

import itertools
import unittest
import unittest.mock
from typing import Any, Callable

from forgecommand import tool_gateway_wiring as wiring
from forgecommand.runtime.tool_gateway import WORDS_REFUSED, ToolGateway
from forgecommand.runtime.tool_gateway_record import SQLiteAdmission
from forgecommand.skill_loading import url_digest
from forgecommand.tool_gateway_authority import REASON_CLOUD_REFUSED, FrozenConnection, ToolGatewayAuthority
from tests import fast_fixtures
from tests.test_tool_gateway_wiring import ATTEMPT, CONN, CONTEXT, PROJECT, RUNNER, TASK, URL, FakeUpstream, World


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _fails(*_: Any) -> bool:
    raise RuntimeError("cannot classify")


UPSTREAM: dict[str, Callable[[str], Any]] = {"local": lambda _connection: True, "unknown": lambda _connection: None, "raising": _fails}
SINK: dict[str, Callable[[], Any]] = {"local": lambda: True, "unknown": lambda: None, "remote": lambda: False, "raising": _fails}
DECISION = {"allowed": True, "refused": False}
MATRIX = list(itertools.product(UPSTREAM, SINK, DECISION))


class SinkMatrix(World):
    """Each row starts its own gateway on its own socket, with a fresh spy upstream and the project's cloud decision replaced."""

    def gateway(self, row: int, is_local: Callable[[str], Any], sink_is_local: Callable[[], Any]) -> tuple[ToolGateway, FakeUpstream]:
        spy = FakeUpstream()
        authority = ToolGatewayAuthority(
            task_id=TASK, attempt_id=ATTEMPT, project=PROJECT, frozen={CONN: FrozenConnection(url_digest(URL), "external-http", None)}, contexts=[dict(CONTEXT)],
            account_unknown=False, session_alive=lambda: True, is_local=is_local, sink_is_local=sink_is_local)
        admission = SQLiteAdmission(lambda: self.database.connect(), task_id=TASK, attempt_id=ATTEMPT, runner_id=RUNNER, connections={CONN}, authority=authority)
        self.socket = str(self.root / f"row-{row}.sock")
        gateway = ToolGateway(socket_path=self.socket, connections={CONN: (spy, admission)}, secret_values=list).start()
        self.addCleanup(gateway.stop)
        return gateway, spy

    def test_the_call_is_local_only_when_upstream_and_sink_are_both_proven_local(self) -> None:
        self.assertEqual(24, len(MATRIX))
        for row, (upstream, sink, decision) in enumerate(MATRIX):
            with self.subTest(upstream=upstream, sink=sink, decision=decision):
                before = len(self.rows())
                _, spy = self.gateway(row, UPSTREAM[upstream], SINK[sink])
                with unittest.mock.patch("forgecommand.tool_gateway_authority.CloudAccess") as access:
                    access.return_value.decision.return_value.allowed = DECISION[decision]
                    result = self.call_echo()
                asked = access.return_value.decision.call_args_list
                new = self.rows()[before:]
                stored = [row_[0] for row_ in self.database.query("SELECT cloud FROM tool_gateway_calls WHERE kind='STARTED' ORDER BY sequence_id")][-1:]
                if upstream == "local" and sink == "local":
                    self.assertEqual([], asked)
                    self.assertFalse(result["isError"], result)
                    self.assertEqual(1, len(spy.calls))
                    self.assertEqual([0], stored)
                    continue
                self.assertEqual([unittest.mock.call(PROJECT, task_id=TASK)], asked)
                if decision == "allowed":
                    self.assertFalse(result["isError"], result)
                    self.assertEqual(1, len(spy.calls))
                    self.assertEqual([1], stored)
                else:
                    self.assertEqual(result, {"content": [{"type": "text", "text": WORDS_REFUSED}], "isError": True})
                    self.assertEqual((0, 0), (len(spy.calls), spy.listed))
                    self.assertEqual([("REFUSED", "tools/call", "echo", REASON_CLOUD_REFUSED)], new)

    def test_the_sink_is_asked_again_on_every_call(self) -> None:
        sink = {"value": True}
        _, spy = self.gateway(0, UPSTREAM["local"], lambda: sink["value"])
        with unittest.mock.patch("forgecommand.tool_gateway_authority.CloudAccess") as access:
            access.return_value.decision.return_value.allowed = False
            self.assertFalse(self.call_echo()["isError"])
            sink["value"] = False
            self.assertTrue(self.call_echo()["isError"])
            sink["value"] = True
            self.assertFalse(self.call_echo()["isError"])
        self.assertEqual(2, len(spy.calls))
        self.assertEqual(1, access.return_value.decision.call_count)


class StartToolGatewaySink(World):
    """``start_tool_gateway`` takes the sink from its caller.  With no sink given, the step runs on this machine and its sink is local."""

    def start(self, **sink: Any) -> None:
        gateway = wiring.start_tool_gateway(self.config(), self.database, lambda: True, **sink)
        self.assertIsNotNone(gateway)
        self.addCleanup(gateway.stop)

    def test_with_no_sink_given_a_local_upstream_stays_local(self) -> None:
        with unittest.mock.patch("forgecommand.tool_gateway_authority.CloudAccess") as access:
            self.start()
            self.assertFalse(self.call_echo()["isError"])
        self.assertEqual([], access.return_value.decision.call_args_list)
        self.assertEqual(1, len(self.upstream.calls))
        self.assertTrue(wiring.local_sink())

    def test_a_remote_sink_with_the_project_refused_sends_nothing(self) -> None:
        self.start(sink_is_local=lambda: False)
        result = self.call_echo()
        self.assertEqual(result, {"content": [{"type": "text", "text": WORDS_REFUSED}], "isError": True})
        self.assertEqual((0, 0), (len(self.upstream.calls), self.upstream.listed))
        self.assertEqual([("REFUSED", "tools/call", "echo", REASON_CLOUD_REFUSED)], self.rows())

    def test_a_remote_sink_with_the_project_allowed_is_recorded_as_cloud(self) -> None:
        with unittest.mock.patch("forgecommand.tool_gateway_authority.CloudAccess") as access:
            access.return_value.decision.return_value.allowed = True
            self.start(sink_is_local=lambda: False)
            self.assertFalse(self.call_echo()["isError"])
        self.assertEqual([unittest.mock.call(PROJECT, task_id=TASK)], access.return_value.decision.call_args_list)
        self.assertEqual([1], [row[0] for row in self.database.query("SELECT cloud FROM tool_gateway_calls WHERE kind='STARTED'")])


LOOPBACK_BRIDGE = {"socket_path": "/run/example/inference.sock", "upstream_host": "127.0.0.1", "upstream_port": 8000}
PRIVATE_BRIDGE = {**LOOPBACK_BRIDGE, "upstream_host": "192.0.2.10", "network_policy": {"targets": []}}


class _Unreadable(dict):
    def get(self, *_: Any) -> Any:
        raise RuntimeError("cannot read")


class ModelSink(unittest.TestCase):
    """``model_sink`` answers ``True`` only for a bridge to the loopback host.  Every other bridge, and no bridge, answers ``False``."""

    def test_only_a_plain_loopback_bridge_is_local(self) -> None:
        rows: dict[str, Any] = {
            "loopback": (LOOPBACK_BRIDGE, True),
            "private target with a network policy": (PRIVATE_BRIDGE, False),
            "loopback host with a network policy": ({**LOOPBACK_BRIDGE, "network_policy": {"targets": []}}, False),
            "tls": ({**PRIVATE_BRIDGE, "tls": True}, False),
            "loopback host with tls": ({**LOOPBACK_BRIDGE, "tls": True}, False),
            "no bridge": (None, False),
            "empty": ({}, False),
            "no host": ({"upstream_port": 8000}, False),
            "host is not a string": ({**LOOPBACK_BRIDGE, "upstream_host": 2130706433}, False),
            "host is bytes": ({**LOOPBACK_BRIDGE, "upstream_host": b"127.0.0.1"}, False),
            "host name for loopback": ({**LOOPBACK_BRIDGE, "upstream_host": "localhost"}, False),
            "other host": ({**LOOPBACK_BRIDGE, "upstream_host": "192.0.2.10"}, False),
            "a list": ([("upstream_host", "127.0.0.1")], False),
            "unreadable": (_Unreadable(LOOPBACK_BRIDGE), False),
        }
        for name, (forward, expected) in rows.items():
            with self.subTest(name):
                self.assertIs(expected, wiring.model_sink(forward)())

    def test_the_answer_is_taken_when_the_gateway_starts(self) -> None:
        bridge = dict(LOOPBACK_BRIDGE)
        sink = wiring.model_sink(bridge)
        bridge["upstream_host"] = "192.0.2.10"
        self.assertIs(True, sink())


class ModelSinkThroughTheGateway(World):
    """A local upstream with the sink taken from the model bridge, and the project's real cloud decision (off)."""

    def start(self, forward: Any) -> None:
        gateway = wiring.start_tool_gateway(self.config(), self.database, lambda: True, sink_is_local=wiring.model_sink(forward))
        self.assertIsNotNone(gateway)
        self.addCleanup(gateway.stop)

    def test_a_model_on_another_machine_with_the_project_cloud_off_sends_nothing(self) -> None:
        for row, forward in enumerate((PRIVATE_BRIDGE, {**PRIVATE_BRIDGE, "tls": True}, None)):
            with self.subTest(forward=forward):
                self.socket = str(self.root / f"remote-{row}.sock")
                before = len(self.rows())
                self.start(forward)
                result = self.call_echo()
                self.assertEqual(result, {"content": [{"type": "text", "text": WORDS_REFUSED}], "isError": True})
                self.assertEqual((0, 0), (len(self.upstream.calls), self.upstream.listed))
                self.assertEqual([("REFUSED", "tools/call", "echo", REASON_CLOUD_REFUSED)], self.rows()[before:])

    def test_a_loopback_model_stays_local_and_the_call_is_sent(self) -> None:
        with unittest.mock.patch("forgecommand.tool_gateway_authority.CloudAccess") as access:
            self.start(LOOPBACK_BRIDGE)
            self.assertFalse(self.call_echo()["isError"])
        self.assertEqual([], access.return_value.decision.call_args_list)
        self.assertEqual(1, len(self.upstream.calls))
        self.assertEqual([0], [row[0] for row in self.database.query("SELECT cloud FROM tool_gateway_calls WHERE kind='STARTED'")])


if __name__ == "__main__":
    unittest.main()
