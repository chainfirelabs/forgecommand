"""PX-11 X2 (ECO-D-139) over the REAL controller: the controller half is the real ``SessionConnection`` of the controller tree (``FC_PX11_CONTROLLER_TREE``, as in test_px11_joint_27f_ssh),
the worker half the real ``StdioClient`` and the real ``JobExecution.download_inputs`` of a single-job pod.

* same input: the first job's bundle reader is held live (``HolderGate``); the pod's request for that input is refused 503 ``busy`` reason ``same_input``; the pod waits, the holder
  is let go, the reader drains, and the pod's next try fetches the input in full.
* the ceiling: the child's process register is lowered to ONE reader (``READER_SLOTS.ceiling``; the shipped 64 is unchanged); with the first job's reader held the pod's request for the
  SECOND job's bundle is refused ``busy`` reason ``reader_ceiling``; once the held reader drains below the ceiling the pod's retry succeeds.
Skipped, named, when the controller tree is not reachable.
"""

from __future__ import annotations

import hashlib
import os
import time
import unittest
from typing import Any
from unittest.mock import patch

from forgecommand.worker.client import InputBusy
from forgecommand.worker.config import WorkerConfig
from forgecommand.worker.executor import JobExecution
from forgecommand.worker.runner import WorkerRunner
from tests import test_px11_joint_27f_ssh as joint

CEILING = '''
if os.environ.get("FC_X2_CEILING"):
    # X2: the process's reader register lowered for this child only (the shipped MAX_LIVE_INPUT_READERS is not changed)
    from forgecommand import worker_routes as _x2_routes
    _x2_routes.READER_SLOTS.ceiling = int(os.environ["FC_X2_CEILING"])
'''
CHILD = joint.CHILD.replace("cfg = json.loads(sys.argv[1])", CEILING + "\ncfg = json.loads(sys.argv[1])", 1)
assert "FC_X2_CEILING" in CHILD


@unittest.skipUnless(joint.reachable(), joint.SKIP)
class JointPodBusyBase(joint.JointSshBase):
    MIB = 8
    CEILING_OVERRIDE: int | None = None

    def setUp(self) -> None:
        patcher = patch.object(joint, "CHILD", CHILD)
        patcher.start()
        self.addCleanup(patcher.stop)
        environment = patch.dict(os.environ, {"FC_X2_CEILING": str(self.CEILING_OVERRIDE)} if self.CEILING_OVERRIDE else {}, clear=False)
        environment.start()
        self.addCleanup(environment.stop)
        super().setUp()

    def ask(self, word: str) -> dict:
        self.control.sendall((word + "\n").encode())
        head, body = self.reply()
        self.assertEqual(word.split()[0], head)
        return body

    def pod(self, client: Any, item: dict) -> JobExecution:
        root = self.directory / "worker"
        root.mkdir()
        config = WorkerConfig(root=root, controller="127.0.0.1:1", machine_id="machine-1")
        config.jobs_dir.mkdir()
        runner = WorkerRunner(config)
        self.addCleanup(runner.stopping.set)
        runner.client = lambda: client      # type: ignore[method-assign]
        runner.single_job = True
        grant = {"job_id": item["job"], "kind": "STEP", "dispatch_id": "d", "runner_id": "r", "attempt_id": None, "lease_id": None, "packet_sha256": "0" * 64, "base_sha": "b" * 40,
                 "heartbeat_seconds": 30, "lease_seconds": 60, "endpoint": "e", "inputs": [{"name": "bundle", "sha256": item["sha256"], "bytes": item["bytes"]}]}
        job = JobExecution(runner, grant)
        (job.directory / "inputs").mkdir(parents=True, exist_ok=True)
        return job

    def run_pod(self, pick: Any, expected_reason: str) -> None:
        """``pick(ready)`` is the input the pod fetches (``ready`` as the child reports it)."""
        gate = joint.HolderGate(self)
        with patch("forgecommand.worker.stdio.os.fdopen", gate.fdopen):
            client, ready = self.start_client()
            holder, outcome = gate.hold(client, ready)
            target = pick(ready)
            reasons: list = []
            real_download = client.download

            def download(*args: Any, **kwargs: Any) -> None:
                try:
                    real_download(*args, **kwargs)
                except InputBusy as exc:
                    reasons.append(exc.reason)
                    raise
            client.download = download      # type: ignore[method-assign]
            job = self.pod(client, target)
            waits: list = []

            def wait(seconds: float, ended) -> bool:      # type: ignore[no-untyped-def]
                waits.append(seconds)
                if len(waits) == 1:
                    gate.release.set()      # (the held reader is let go: it streams its last bytes and its thread ends)
                    holder.join(30)
                time.sleep(0.2 * len(waits))
                return bool(ended())
            job.busy_wait = wait      # type: ignore[method-assign]
            started = time.monotonic()
            job.download_inputs(client)
            seconds = time.monotonic() - started
            refusals = self.ask("REFUSALS")["items"]
        data = (job.directory / "inputs" / "bundle").read_bytes()
        self.assertEqual(target["sha256"], hashlib.sha256(data).hexdigest(), "the pod's retry fetched the input in full")
        self.assertEqual({"ok": True}, outcome, "the held reader completed")
        self.assertGreaterEqual(len(waits), 1)
        self.assertEqual([expected_reason] * len(waits), reasons, "every refusal the pod saw carried the controller's reason")
        self.assertEqual([[target["job"], "bundle", 503, "busy"]] * len(waits), refusals)
        self.assertLess(seconds, 60.0)


class JointPodSameInputTests(JointPodBusyBase):
    def test_x2_ssh_pod_same_input_busy_then_success_once_the_reader_drains(self) -> None:
        self.run_pod(lambda ready: {key: ready[key] for key in ("job", "sha256", "bytes")}, "same_input")


class JointPodCeilingTests(JointPodBusyBase):
    JOBS = 2
    CEILING_OVERRIDE = 1

    def test_x2_ssh_pod_reader_ceiling_busy_then_success_once_readers_drain_below_it(self) -> None:
        def second(ready: dict) -> dict:
            self.assertNotEqual(ready["job"], ready["jobs"][1]["job"], "the premise: another job's input, so only the ceiling can refuse it")
            return ready["jobs"][1]
        self.run_pod(second, "reader_ceiling")
