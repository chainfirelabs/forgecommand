"""FC-20.4b3d2 (contract FC-20.4b rule 12, acceptance 12): agent commands get no route to the tool gateway.

The gateway's socket (``/run/forgecommand-tools.sock``) and the relay port (``127.0.0.1:18700``) exist only in the agent's own sandbox.  A command run through the terminal executor keeps its separate
``--unshare-net`` sandbox.  The proof is made in a real bubblewrap (skipped, in words, where no sandbox can start): listeners are bound on the host, a Unix socket and the relay's own loopback port
(when it is free) and a free one, each is shown to accept a connection from the host, and a command run through ``BubblewrapTerminalExecutor`` then fails to connect to every one of them, to the
gateway's in-sandbox socket path and to the relay port; no listener sees the sandbox.  So "cannot reach" never means only "nothing is there".
"""
from __future__ import annotations

import json
import shutil
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

from forgecommand.runtime.acp import (RELAY_SANDBOX_SOCKET, RELAY_SANDBOX_TOOL_SOCKET, TOOL_GATEWAY_PORT, BubblewrapCommand, BubblewrapTerminalExecutor, CommandSpec, tool_gateway_port)
from tests.test_acp_supervisor_process import PYTHON, SANDBOX_PROBLEM

PROBE = '''
import errno, json, socket, sys
targets = json.loads(sys.argv[1])
seen = {}
for label, kind, where in targets:
    family = socket.AF_UNIX if kind == "unix" else socket.AF_INET
    client = socket.socket(family, socket.SOCK_STREAM)
    client.settimeout(3)
    try:
        client.connect(where if kind == "unix" else tuple(where))
        seen[label] = "CONNECTED"
    except OSError as exc:
        seen[label] = "UNREACHABLE " + errno.errorcode.get(exc.errno or 0, type(exc).__name__)
    finally:
        client.close()
print(json.dumps(seen, sort_keys=True))
'''


class Listener:
    """A host-side listener that counts every connection it accepts."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.accepted = 0
        self.sock.listen(8)
        self.sock.settimeout(0.1)
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self) -> None:
        while not self.stopping.is_set():
            try:
                connection, _ = self.sock.accept()
            except OSError:
                continue
            self.accepted += 1
            connection.close()

    def close(self) -> None:
        self.stopping.set()
        self.thread.join(2)
        self.sock.close()


class Store:
    """The terminal executor's store, reduced to what one run needs."""

    def __init__(self) -> None:
        self.finished: list[dict[str, Any]] = []

    def terminal_finished(self, terminal_id: str, **fields: Any) -> None:
        self.finished.append({"terminal_id": terminal_id, **fields})


@unittest.skipIf(SANDBOX_PROBLEM is not None, f"the real-sandbox check needs a working sandbox: {SANDBOX_PROBLEM}")
class TerminalCommandsHaveNoRouteToTheGatewayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="fc-reach-", dir="/tmp")).resolve()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        (self.root / "wt").mkdir()
        (self.root / "wt" / "a.txt").write_text("x")
        self.listeners: dict[str, Listener] = {}
        self.addCleanup(self.close_listeners)

    def close_listeners(self) -> None:
        for listener in self.listeners.values():
            listener.close()

    def listen_unix(self, label: str) -> str:
        path = str(self.root / f"{label}.sock")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(path)
        self.listeners[label] = Listener(sock)
        return path

    def listen_tcp(self, label: str, port: int) -> int | None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            sock.close()
            return None
        self.listeners[label] = Listener(sock)
        return int(sock.getsockname()[1])

    def host_connects(self, kind: str, where: Any) -> bool:
        client = socket.socket(socket.AF_UNIX if kind == "unix" else socket.AF_INET, socket.SOCK_STREAM)
        client.settimeout(3)
        try:
            client.connect(where if kind == "unix" else tuple(where))
            return True
        except OSError:
            return False
        finally:
            client.close()

    def test_a_command_in_the_terminal_sandbox_cannot_connect_to_the_gateway_socket_or_the_relay_port_though_listeners_exist(self) -> None:
        relay_port = tool_gateway_port(8001)
        self.assertEqual(TOOL_GATEWAY_PORT, relay_port)
        unix_path = self.listen_unix("gateway-like")
        free_port = self.listen_tcp("free-port", 0)
        self.assertIsNotNone(free_port)
        relay_bound = self.listen_tcp("relay-port", relay_port)       # (the relay's own port on the host side, when this machine has it free)
        targets: list[tuple[str, str, Any]] = [("host unix socket", "unix", unix_path), ("gateway socket path", "unix", RELAY_SANDBOX_TOOL_SOCKET), ("inference socket path", "unix", RELAY_SANDBOX_SOCKET),
                                               ("host loopback port", "tcp", ["127.0.0.1", free_port]), ("relay port", "tcp", ["127.0.0.1", relay_port])]
        # The listeners are real: a connection from the host reaches each (this is what "cannot reach" is measured against).
        self.assertTrue(self.host_connects("unix", unix_path))
        self.assertTrue(self.host_connects("tcp", ["127.0.0.1", free_port]))
        if relay_bound is not None:
            self.assertTrue(self.host_connects("tcp", ["127.0.0.1", relay_port]))
        time.sleep(0.3)
        before = {label: listener.accepted for label, listener in self.listeners.items()}
        self.assertEqual(1, before["gateway-like"])
        self.assertEqual(1, before["free-port"])
        spec = CommandSpec(executable=PYTHON, arguments=("-I", "-c", PROBE, json.dumps(targets)), kind="required-check", writable_worktree=False)
        command = BubblewrapCommand.for_command(spec=spec, worktree=self.root / "wt")
        self.assertIn("--unshare-net", command.arguments)
        executor = BubblewrapTerminalExecutor(store=Store(), artifact_dir=self.root / "artifacts")      # type: ignore[arg-type]
        outcome = executor.execute(terminal_id="reach", command=command, timeout_seconds=30)
        self.assertEqual(0, outcome["exit_code"], outcome)
        seen = json.loads(outcome["output"])
        self.assertEqual({label for label, _kind, _where in targets}, set(seen), seen)
        for label, answer in seen.items():
            self.assertTrue(answer.startswith("UNREACHABLE"), f"{label}: {answer}")
        time.sleep(0.3)
        self.assertEqual(before, {label: listener.accepted for label, listener in self.listeners.items()}, "no listener on the host saw the sandboxed command")


if __name__ == "__main__":
    unittest.main()
