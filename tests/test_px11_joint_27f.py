"""FC-PX-11 test 27f, the joint run: four simultaneous input downloads of one (machine, repository) pair (four jobs of that pair, each with its own bundle), every receiver parked, through the REAL controller sending path
(``WorkerListener`` -> ``WorkerRoutes.emit_input`` -> the pair emission mutex G1 -> ``TlsInputSink`` with its small SO_SNDBUF) and Lane D's REAL worker download code
(the worker half of this checkout, ``forgecommand.worker.client.ControllerClient.download`` with its pair budget and small SO_RCVBUF), over real TLS 1.3 on 127.0.0.1 (an ephemeral port).

The worker half runs in a child process importing ``forgecommand`` from the worker tree (read-only; it is never modified); this process is the controller.  The assertion is on bytes ahead of
commit: what the controller's transport accepted (acknowledged by the peer's TCP stack plus still in the send queue, read from the kernel per connection) minus what the worker has written, aggregated over the four downloads, with all
four receivers parked.  X1 (ECO-D-136) allows one live reader per (job, input), so the four downloads are four jobs' inputs: the bound is per pair, not per input.  A second test asserts X1
itself through the same path: a second simultaneous download of ONE job's input is refused at once with the retryable 503 ``busy``, and nothing is charged.  The tests are skipped, named, when the worker tree is not reachable (FC_PX11_WORKER_TREE, else this checkout), and fails instead under FC_PX11_REQUIRE_JOINT=1 (the gate; tests/px11_joint.py); the controller-side bound is then pinned by the seam tests alone.
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import worker_listener, worker_routes
from tests import px11_joint
from tests.worker_world import ListenerWorld

WORKER_TREE = px11_joint.worker_tree()      # (FC_PX11_WORKER_TREE, else this checkout: the merged commit is both trees)
MIB = 1 << 20
DOWNLOADS = 4
INPUT_BYTES = 16 * MIB

CHILD = r'''
import hashlib, json, os, sys, threading
from pathlib import Path
from forgecommand.worker import client as client_module
from forgecommand.worker.client import ControllerClient

cfg = json.loads(sys.argv[1])
real_fdopen = os.fdopen
release = threading.Event()
lock = threading.Lock()
state = {"written": 0, "parked": 0, "ok": 0, "failed": [], "probe": None}

class Gated:
    def __init__(self, handle): self.h, self.own = handle, 0
    def write(self, data):
        if self.own >= 1 and not release.is_set():
            with lock: state["parked"] += 1
            release.wait(60)
            with lock: state["parked"] -= 1
        n = self.h.write(data); self.own += len(data)
        with lock: state["written"] += len(data)
        return n
    def __enter__(self): return self
    def __exit__(self, *a): return self.h.__exit__(*a)
    def __getattr__(self, name): return getattr(self.h, name)

def fdopen(fd, mode="r", *a, **k):
    h = real_fdopen(fd, mode, *a, **k)
    return Gated(h) if "w" in mode else h
os.fdopen = fdopen
client = ControllerClient("127.0.0.1", cfg["port"], authority_path=cfg["authority"], certificate_path=cfg["certificate"], key_path=cfg["key"], server_name="127.0.0.1")

def run(i):
    target = Path(cfg["dir"]) / f"in-{i}"
    item = cfg["inputs"][i]
    try:
        client.download(item["path"], target, expected_sha256=item["sha256"], expected_bytes=item["bytes"], max_bytes=item["bytes"] + 1, pair=cfg["pair"])
        with lock: state["ok"] += 1
    except BaseException as exc:
        with lock: state["failed"].append(type(exc).__name__ + ": " + str(exc)[:120])

def probe():
    # X1: one more download of the FIRST input while its own download is parked (a budget key of its own, so the worker's pair budget cannot hold it back: only the controller answers)
    item = cfg["inputs"][0]
    try:
        client.download(item["path"], Path(cfg["dir"]) / "in-probe", expected_sha256=item["sha256"], expected_bytes=item["bytes"], max_bytes=item["bytes"] + 1, pair="x1-probe")
        return "ok"
    except BaseException as exc:
        return type(exc).__name__ + ": " + str(exc)[:160]

threads = [threading.Thread(target=run, args=(i,), daemon=True) for i in range(cfg["downloads"])]
for t in threads: t.start()
print("READY", flush=True)
for line in sys.stdin:
    line = line.strip()
    if line == "STATUS":
        with lock: print("STATUS " + json.dumps(state), flush=True)
    elif line == "PROBE":
        outcome = probe()
        with lock: state["probe"] = outcome; print("STATUS " + json.dumps(state), flush=True)
    elif line == "GO":
        release.set()
        with lock: print("STATUS " + json.dumps(state), flush=True)
    elif line == "DONE":
        for t in threads: t.join(120)
        with lock: print("STATUS " + json.dumps(state), flush=True)
        break
print("FINAL", flush=True)
'''


def reachable() -> bool:
    return (WORKER_TREE / "src" / "forgecommand" / "worker" / "download_budget.py").is_file()


@px11_joint.joint(reachable(), f"Lane D's worker tree ({WORKER_TREE}) with the per-pair budget is not reachable: set FC_PX11_WORKER_TREE")
class JointTlsDownloadTests(ListenerWorld):
    def setUp(self) -> None:
        super().setUp()
        self.answer, self.identity = self.enroll()
        self.approve_directly()
        # Four jobs of the SAME (machine, repository) pair (one machine; every packet names the same repository, here none, as before), each GRANTED with its own bundle: X1 allows one live
        # reader per (job, input), so four simultaneous downloads of one pair are four jobs' inputs.
        self.jobs = [self.stage(f"joint-27f-{index}") for index in range(DOWNLOADS)]

    def stage(self, job: str) -> dict:
        from forgecommand.pull_adapter import PullAdapter, job_directory, write_private
        directory = job_directory(self.runtime, job)
        (directory / "inputs").mkdir(parents=True, mode=0o700, exist_ok=True)
        (directory / "artifacts").mkdir(mode=0o700, exist_ok=True)
        packet_digest, packet_size = write_private(directory / "inputs" / "packet", b'{"packet": true}')
        digest, size = write_private(directory / "inputs" / "bundle", os.urandom(1024) * (INPUT_BYTES // 1024))
        adapter = PullAdapter(self.db, self.runtime, clock=lambda: self.now)
        with self.db.transaction() as connection:
            adapter.create_job(connection, job_id=job, kind="MACHINE_TEST", machine_id="example-machine", dispatch_id=job, runner_id="runner-" + job, endpoint_name="local-model",
                               base_sha="a" * 40, packet_sha256=packet_digest, inputs=[{"name": "packet", "sha256": packet_digest, "bytes": packet_size}, {"name": "bundle", "sha256": digest, "bytes": size}],
                               documents_delivered=False)
            connection.execute("UPDATE worker_jobs SET state='GRANTED' WHERE job_id=?", (job,))
        return {"job": job, "path": f"/worker/v1/jobs/{job}/inputs/bundle", "sha256": digest, "bytes": size}

    def child(self, directory: str, jobs: list[dict] | None = None) -> subprocess.Popen:
        inputs = self.jobs if jobs is None else jobs
        config = {"port": self.port, "authority": str(self.identity.authority_path), "certificate": str(self.identity.certificate_path), "key": str(self.identity.key_path), "dir": directory,
                  "inputs": [{key: item[key] for key in ("path", "sha256", "bytes")} for item in inputs], "pair": "acme/app", "downloads": len(inputs)}
        script = Path(directory) / "child.py"
        script.write_text(CHILD)
        env = {**os.environ, "PYTHONPATH": str(WORKER_TREE / "src")}
        process = subprocess.Popen([sys.executable, str(script), json.dumps(config)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env, cwd=directory)
        self.addCleanup(lambda: (process.kill(), process.wait(10), process.stdout.close(), process.stdin.close()))
        return process

    @staticmethod
    def ask(process: subprocess.Popen, word: str) -> dict:
        process.stdin.write(word + "\n")
        process.stdin.flush()
        line = process.stdout.readline()
        assert line.startswith("STATUS "), line
        return json.loads(line[len("STATUS "):])

    def test_27f_four_parked_downloads_through_the_real_controller_path_stay_within_one_mib(self) -> None:
        sinks: list = []
        real_begin = worker_listener.TlsInputSink.begin

        def recording_begin(sink, size: int, digest: str) -> None:
            real_begin(sink, size, digest)
            sinks.append(sink)

        def accepted_bytes() -> int:
            """What the controller's transport has taken from the sender on every input connection: bytes the peer's TCP stack has acknowledged (tcpi_bytes_acked) plus what still sits in the
            send queue (TIOCOUTQ).  Counted in the kernel because a blocked ``send`` of a large chunk has not returned, so counting returns would miss what it has already handed over."""
            total = 0
            for sink in list(sinks):
                connection = sink.handler.connection
                try:
                    info = connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 232)
                    total += struct.unpack_from("Q", info, 120)[0] + worker_listener.unsent_bytes(connection)
                except OSError:
                    continue
            return total

        with tempfile.TemporaryDirectory() as directory, patch.object(worker_listener.TlsInputSink, "begin", recording_begin):
            process = self.child(directory)
            self.assertEqual("READY", process.stdout.readline().strip())
            peak, last, since, deadline = 0, None, time.monotonic(), time.monotonic() + 25
            state: dict = {}
            while time.monotonic() < deadline:       # (sample the bytes ahead until nothing changes for a while: the senders have run into whatever holds them)
                time.sleep(0.05)
                state = self.ask(process, "STATUS")
                accepted = accepted_bytes()
                ahead = accepted - state["written"]
                peak = max(peak, ahead)
                if (accepted, state["written"]) != last:
                    last, since = (accepted, state["written"]), time.monotonic()
                elif time.monotonic() - since > 1.5 and state["written"] > 0:
                    break
            accepted = accepted_bytes()
            ahead = accepted - state["written"]
            sys.stderr.write(f"PX11-MEASURE joint-27f tls downloads={DOWNLOADS} accepted={accepted} written={state['written']} ahead={ahead} peak_ahead={peak} parked={state['parked']} "
                             f"sndbuf={[sink.send_buffer for sink in sinks]}\n")
            self.assertGreater(state["written"], 0, "the receivers wrote their first bytes")
            self.assertGreaterEqual(state["parked"], 1, "at least one receiver is parked after its first write")
            self.assertLessEqual(ahead, MIB, "aggregate bytes ahead of the commit, controller send buffer plus transport, stay within 1 MiB")
            self.assertLessEqual(peak, MIB)
            self.assertTrue(sinks and all(sink.send_buffer is not None and sink.send_buffer <= 4 * worker_listener.INPUT_SNDBUF_BYTES for sink in sinks), "every input connection had its small send buffer")
            self.ask(process, "GO")
            final = self.ask(process, "DONE")
            self.assertEqual([], final["failed"], final)
            self.assertEqual(DOWNLOADS, final["ok"])
            for index in range(DOWNLOADS):
                self.assertEqual(self.jobs[index]["sha256"], hashlib.sha256((Path(directory) / f"in-{index}").read_bytes()).hexdigest())

    def charged(self, job: str) -> tuple:
        """What a charge would change: the job's own worker_jobs row (its state, attempt and stop record) and the attempts table."""
        return tuple(self.db.query("SELECT * FROM worker_jobs WHERE job_id=?", (job,))[0]), self.db.query("SELECT COUNT(*) FROM attempts")[0][0]

    def test_27f_x1_a_second_simultaneous_download_of_the_same_input_is_refused_busy_and_charges_nothing(self) -> None:
        """X1 through the same real path: while one download of a job's input is live (its receiver parked), a second download of THAT input is refused at once with the retryable 503
        ``busy`` (the controller answers it; the worker sees status 503), the first download is unharmed, and the job's row and the attempts are unchanged."""
        first = self.jobs[0]
        refusals: list = []
        real_emit = worker_routes.WorkerRoutes.emit_input

        def recording_emit(routes, machine, route, sink, *args, **kwargs):
            try:
                return real_emit(routes, machine, route, sink, *args, **kwargs)
            except worker_routes.WorkerRefusal as exc:
                refusals.append((route.job_id, route.name, exc.status, exc.code))
                raise

        with tempfile.TemporaryDirectory() as directory, patch.object(worker_routes.WorkerRoutes, "emit_input", recording_emit):
            process = self.child(directory, [first])
            self.assertEqual("READY", process.stdout.readline().strip())
            deadline, state = time.monotonic() + 25, {}
            while time.monotonic() < deadline:
                time.sleep(0.05)
                state = self.ask(process, "STATUS")
                if state["parked"] >= 1:
                    break
            self.assertEqual(1, state["parked"], "the premise: the first download is live, its receiver parked after its first write")
            before = self.charged(first["job"])
            started = time.monotonic()
            state = self.ask(process, "PROBE")
            seconds = time.monotonic() - started
            sys.stderr.write(f"PX11-MEASURE joint-27f tls x1 probe={state['probe']!r} refusals={refusals} seconds={seconds:.2f}\n")
            self.assertIn("status 503", str(state["probe"]), "the worker's real download sees the retryable 503")
            self.assertEqual([(first["job"], "bundle", 503, "busy")], refusals, "the controller refused the second reader of the same input with busy")
            self.assertLess(seconds, worker_routes.CHUNK_DEADLINE_SECONDS, "refused at once, not after a read's bound")
            self.assertEqual(before, self.charged(first["job"]), "a busy refusal charges nothing: the job's row and the attempts are unchanged")
            self.assertFalse((Path(directory) / "in-probe").exists(), "the refused download left no file")
            self.ask(process, "GO")
            final = self.ask(process, "DONE")
            self.assertEqual([], final["failed"], final)
            self.assertEqual(1, final["ok"], "the first download, the input's one live reader, completes")
            self.assertEqual(first["sha256"], hashlib.sha256((Path(directory) / "in-0").read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
