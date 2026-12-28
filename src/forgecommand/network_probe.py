"""A bounded, self-cleaning probe of the worker network boundary (used by ``doctor``).

The probe starts one throwaway bubblewrap sandbox with the *production* isolation arguments (``OMPACPLaunch.isolated_network_parts``) and
the real inference relay, against two local loopback test listeners that only this probe owns:

* listener A is the stand-in inference endpoint, reachable only through the relay;
* listener B is a second loopback port on the host, which an isolated worker must not be able to reach.

Inside the sandbox a tiny client connects to both.  The probe passes only when A answered with its unique banner (so the relay really
carried bytes to the host) and B was unreachable (so the namespace really is empty).  Nothing here touches the controller database, the
controller's own ports, or any worker; the sandbox runs ``/usr/bin/python3`` and exits, and ``--die-with-parent`` plus the PID namespace
remove anything left behind.  It finishes in well under two seconds and never raises.
"""
from __future__ import annotations

import contextlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .runtime import inference_relay
from .runtime.acp import OMPACPLaunch, RELAY_PYTHON
from .runtime.inference_relay import InferenceForwarder
from .verification import BWRAP_EXECUTABLE

PROBE_TIMEOUT_SECONDS = 4.0
_CLIENT_TIMEOUT_SECONDS = 1.0

# Runs inside the sandbox in place of OMP: connect to each port, report only whether the banner came back.
_CLIENT = r"""
import json, socket, sys
def attempt(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=%(timeout)s) as peer:
            peer.settimeout(%(timeout)s)
            return peer.recv(64).decode("ascii", "replace")
    except OSError as exc:
        return "UNREACHABLE:" + type(exc).__name__
print(json.dumps({"relayed": attempt(int(sys.argv[1])), "other": attempt(int(sys.argv[2]))}))
""" % {"timeout": _CLIENT_TIMEOUT_SECONDS}


@dataclass(frozen=True)
class NetworkProbeResult:
    verified: bool
    detail: str
    seconds: float
    evidence: dict[str, Any]


class _Banner:
    """A loopback listener that answers every connection with one fixed banner and counts connections."""

    def __init__(self, banner: str) -> None:
        self.banner = banner.encode("ascii")
        self.connections = 0
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(4)
        self._listener.settimeout(0.1)
        self.port = int(self._listener.getsockname()[1])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, name="forgecommand-network-probe-listener", daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                peer, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            self.connections += 1
            with contextlib.suppress(OSError), peer:
                peer.sendall(self.banner)

    def close(self) -> None:
        self._stop.set()
        with contextlib.suppress(OSError):
            self._listener.close()
        self._thread.join(timeout=1)


def probe_worker_network() -> NetworkProbeResult:
    """Run the probe once.  Callers should run it only where bubblewrap is known to start (``probe_check_sandbox``)."""
    started = time.monotonic()

    def done(verified: bool, detail: str, **evidence: Any) -> NetworkProbeResult:
        return NetworkProbeResult(verified, detail, round(time.monotonic() - started, 3), evidence)

    if not Path(BWRAP_EXECUTABLE).is_file() or not Path(RELAY_PYTHON).is_file():
        return done(False, f"{BWRAP_EXECUTABLE} and {RELAY_PYTHON} are both needed to run the probe")
    inference = other = forwarder = None
    scratch = tempfile.mkdtemp(prefix="fc-netprobe-")
    try:
        os.chmod(scratch, 0o700)
        inference_banner, other_banner = "probe-inference-" + secrets.token_hex(6), "probe-other-" + secrets.token_hex(6)
        inference, other = _Banner(inference_banner), _Banner(other_banner)
        bridge = {"socket_path": os.path.join(scratch, "i.sock"), "upstream_host": "127.0.0.1", "upstream_port": inference.port}
        forwarder = InferenceForwarder(socket_path=bridge["socket_path"], upstream_host="127.0.0.1", upstream_port=inference.port).start()
        relay = Path(inference_relay.__file__).resolve()
        isolation, launcher, prefix = OMPACPLaunch.isolated_network_parts(bridge, relay)
        argv = [
            BWRAP_EXECUTABLE, "--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid", "--unshare-ipc",
            "--unshare-uts", "--unshare-cgroup", *isolation, "--cap-drop", "ALL", "--clearenv",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
            *launcher, "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--", *prefix, RELAY_PYTHON, "-I", "-c", _CLIENT, str(inference.port), str(other.port),
        ]
        completed = subprocess.run(argv, text=True, capture_output=True, timeout=PROBE_TIMEOUT_SECONDS, stdin=subprocess.DEVNULL,
                                   env={"PATH": "/usr/bin:/bin"})
        if completed.returncode != 0:
            reason = " ".join(completed.stderr.split())[:160]
            return done(False, "the probe sandbox could not run" + (f" ({reason})" if reason else ""), returncode=completed.returncode)
        try:
            seen = json.loads(completed.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return done(False, "the probe sandbox gave no usable answer")
        relayed_ok = seen.get("relayed") == inference_banner
        isolated_ok = str(seen.get("other", "")).startswith("UNREACHABLE") and other.connections == 0
        if relayed_ok and isolated_ok:
            return done(True, "verified", relayed=True, other_port_reachable=False)
        if not relayed_ok:
            return done(False, "a worker sandbox could not reach its inference endpoint through the relay", relayed=False, other_port_reachable=not isolated_ok)
        return done(False, "a worker sandbox could reach a loopback port it should not be able to reach", relayed=True, other_port_reachable=True)
    except subprocess.TimeoutExpired:
        return done(False, f"the probe did not finish within {PROBE_TIMEOUT_SECONDS:g} seconds and was stopped")
    except Exception as exc:  # noqa: BLE001 - a diagnostic must never raise
        return done(False, f"the probe could not run ({type(exc).__name__})")
    finally:
        if forwarder is not None:
            with contextlib.suppress(Exception):
                forwarder.stop()
        for listener in (inference, other):
            if listener is not None:
                with contextlib.suppress(Exception):
                    listener.close()
        shutil.rmtree(scratch, ignore_errors=True)
