"""PX11-W3 evidence, finding S5: W3 support is inferred from cache capability version 1, which a pre-W3 cache worker also advertises.

(a) REMOVED (ECO-D-163: D6 deferred, the grant member max_full_bundle_bytes no longer exists, so no pre-W3 worker can be handed it).
(b) A worker with NO cache support can be staged a full bundle above its fixed 512 MiB.  Correct: a non-cache worker never gets a bundle above 512 MiB.

This checkout holds both halves (the worker and the controller's W3 change), so the controller code under test is this checkout's ``src``, run in a subprocess
(``PYTHONPATH`` set to it) from a scratch working directory, with stubs for the database, the settings (4 GiB) and git; a declared size stands for the 513 MiB
bundle (nothing that large is written).  No network, no controller port, no sleeps.  Measured numbers go on a line starting ``EVIDENCE``.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MIB = 1024**2
GIB = 1024**3

DRIVER = r"""
import json, sys, tempfile, contextlib
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
GIB = 1024 ** 3
MIB = 1024 ** 2
which = sys.argv[1]
if which == "grant":
    from forgecommand.worker_service import WorkerService
    job = {"job_id": "job-1", "kind": "STEP", "dispatch_id": "d-1", "runner_id": "r-1", "attempt_id": "a-1", "lease_id": "l-1", "packet_sha256": "0" * 64, "base_sha": "1" * 40, "endpoint_name": "e"}
    # a pre-W3 cache worker: it reported project_cache version 1, so the controller judges the session cache-ready
    cache = SimpleNamespace(offers=lambda _m: True, grant_ready=lambda _m: True, grant_fields=lambda _j: {"bundle_prerequisites": [], "input_generation": 1, "accept_seconds": 600})
    made = WorkerService.__new__(WorkerService)
    made.db = SimpleNamespace(query=lambda *_a, **_k: [{"name": "packet", "sha256": "2" * 64, "bytes": 10}])
    made.project_cache = cache
    made.settings = None
    store = SimpleNamespace(current=lambda: SimpleNamespace(max_full_bundle_bytes=4 * GIB))
    with mock.patch("forgecommand.worker_service.SettingsStore", return_value=store):
        print(json.dumps(made.grant(job, {"machine_id": "m-1"})))
else:
    from forgecommand import pull_adapter
    from forgecommand.pull_adapter import PullAdapter
    declared = 513 * MIB
    class Git:
        def _run_hardened(self, checkout, *args, **kw):
            if args[0] == "bundle":
                Path(args[2]).write_bytes(b"x")      # (a one byte stand-in; the declared size below is what the controller measures)
            return SimpleNamespace(returncode=0, stderr=b"")
    with tempfile.TemporaryDirectory() as tmp:
        adapter = PullAdapter(SimpleNamespace(query=lambda *_a, **_k: [{"state": "APPROVED"}]), tmp, git=Git(), registry=SimpleNamespace(get=lambda _r: SimpleNamespace(local_checkout=tmp)),
                              project_cache=None)      # D6 deferred: no max_bundle_bytes argument; the cap is the fixed 512 MiB. project_cache None: a machine with no cache support, every bundle is a full one
        packet = {"dispatch_id": "d-1", "repository_id": "r-1", "base_sha": "1" * 40}
        with mock.patch.object(pull_adapter, "file_sha256", return_value=("0" * 64, declared)):
            try:
                staged = adapter.prepare_inputs("m-nocache", packet=packet, capability={})
                out = {"staged": True, "bundle_bytes": [i["bytes"] for i in staged["inputs"] if i["name"] == "bundle"][0]}
            except Exception as exc:
                out = {"staged": False, "error": str(exc)[:120]}
    print(json.dumps(out))
"""


def evidence(**numbers: Any) -> None:
    print("EVIDENCE " + " ".join(f"{key}={value}" for key, value in numbers.items()))


def run_controller(scratch: Path, which: str) -> dict[str, Any]:
    """This checkout's controller code, run on the driver with the stubs from the working directory ``scratch``; the printed JSON."""
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    done = subprocess.run(
        [sys.executable, "-c", DRIVER, which],
        cwd=scratch,
        env=env,
        capture_output=True,
        timeout=120,
    )
    if done.returncode != 0:
        raise AssertionError(done.stderr.decode("utf-8", "replace")[-800:])
    return json.loads(done.stdout.decode("utf-8").strip().splitlines()[-1])


class S5Capability(unittest.TestCase):
    def test_s5b_a_worker_without_cache_support_is_never_staged_a_bundle_above_512_mib(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            outcome = run_controller(Path(scratch), "stage")
        evidence(
            finding="S5b",
            staged=outcome.get("staged"),
            bundle_bytes=outcome.get("bundle_bytes"),
            fixed_cap=512 * MIB,
        )
        self.assertFalse(
            outcome["staged"],
            f"a 513 MiB full bundle ({outcome.get('bundle_bytes')} bytes) was staged for a machine with no cache support, whose fixed cap is {512 * MIB}",
        )


if __name__ == "__main__":
    unittest.main()
