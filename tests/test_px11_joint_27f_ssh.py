"""FC-PX-11 test 27f, the joint run over SSH/stdio, through the REAL W2c-3 controller wiring: four simultaneous parked input downloads of one (machine, repository) pair (four jobs of that pair, each with its own bundle), then the machine's access is removed; and one full-speed download cut by the same removal.

The controller half runs in a child process importing ``forgecommand`` and the controller's own ``tests.test_project_cache_fence.FenceWorld`` from the controller tree (read-only, never modified; set FC_PX11_CONTROLLER_TREE
to move it).  The child instantiates the FenceWorld by hand (``setUp()``: real enrollment, real access fences, real ``WorkerService`` over a real database), stages the input with ``big_job`` (the machine is made
an SSH machine, as a session judges it) and runs the REAL ``ssh_sessions.SessionConnection`` over its own stdin/stdout: ``greet``, ``run``, the request classifier and ``_send_input`` with its Window, which calls the
real ``WorkerRoutes.emit_input`` (job and input lookup, the F1 fence, the G1 mutex, the epoch, machine-state and repository re-check before every chunk).  Nothing is a stand-in.  The revoke is a real committed
access removal (``access.remove(AccessCause.LEFT_APPROVED, ...)``); the child answers REVOKED after it returns, and that reply is the commit point the worker side measures from.  This process is the worker: the REAL
``StdioClient.download`` with its pair budget and its confirmed window, over real pipes (no sockets, no 8765 or 8000).

Asserted (test 1, every receiver parked): the controller echoes the worker's download window (196608), the four parked downloads never put more than the pair budget ahead of what the worker has written, and after the
revoke commits no more than one chunk, and at most 1 MiB, arrives; the downloads then fail and leave no partial file.  Test 2 (not parked): one 24 MiB download at full speed, cut by a revoke once 256 KiB has arrived:
no more than one chunk after the commit, the real ``ControllerUnreachable``, fewer than 24 MiB in all, no partial file.
X1 (ECO-D-136, the controller's ``READER_SLOTS``) allows one live reader per (job, input), so the four parked downloads are four jobs' inputs: the bound is per pair, not per input.  Test 3 asserts X1
through the same path: a second simultaneous download of ONE job's input is refused at once with the retryable 503 ``busy`` and nothing is charged.  Test 4 shows the REAL worker job path
(``WorkerRunner``'s grant from ``jobs/next`` -> ``JobExecution`` -> ``download_inputs``) treats that refusal as the uncharged re-offer: the job is released locally, nothing is sent to the
controller, the controller's row and the attempts are unchanged, and the next ``jobs/next`` hands the same job out again.
The tests are skipped, named, when the controller tree (with W2c-3, ``emit_input`` in the SSH sender) is not reachable.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.worker import stdio
from forgecommand.worker.client import ControllerUnreachable
from forgecommand.worker.config import WorkerConfig
from forgecommand.worker.executor import JobExecution
from forgecommand.worker.runner import WorkerRunner
from forgecommand.worker.stdio import CHUNK_BYTES, DATA, Channel, StdioClient
from forgecommand.worker_protocol import NEXT_PATH

CONTROLLER_TREE_VARIABLE = "FC_PX11_CONTROLLER_TREE"
# No default: a joint test never points at another lane's live worktree. Unset -> skipped, naming the variable.
_CONTROLLER_TREE_SET = os.environ.get(CONTROLLER_TREE_VARIABLE, "")
CONTROLLER_TREE = Path(_CONTROLLER_TREE_SET or ".")
MIB = 1 << 20
DOWNLOADS = 4
REAL_FDOPEN = os.fdopen

CHILD = r'''
import json, os, socket, sys, threading, unittest
from types import SimpleNamespace
from forgecommand.access_fence import AccessCause
from forgecommand import worker_routes
from forgecommand.ssh_sessions import SessionConnection
from forgecommand.worker.stdio import Channel, HELLO
from tests.test_project_cache_controller import REPO
from tests.test_project_cache_fence import FenceWorld

cfg = json.loads(sys.argv[1])
frames_out = os.fdopen(os.dup(1), "wb", buffering=0)
os.dup2(2, 1)
control = socket.socket(fileno=cfg["control_fd"])
control_in = control.makefile("r")

def say(word, **extra):
    control.sendall((word + " " + json.dumps(extra) + "\n").encode())

class World(FenceWorld):
    def runTest(self):
        pass

world = World()
world.setUp()
world.access.state_dir = None            # (as the controller's own SSH fence test does: the removal is made in this process)
SSH_MACHINE = "ssh-machine"
with world.db.transaction() as connection:      # (a session speaks only for a machine of kind SSH, and a kind cannot be changed: this is one, approved for the same repository as the FenceWorld's machine)
    connection.execute("INSERT INTO machine_identities(machine_id,kind,state,qualification,token_id,enrolled_at,state_changed_at,facts_json,self_test_json,endpoints_json,approval_json) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                       (SSH_MACHINE, "SSH", "APPROVED", "PASSED", None, "t", "t", "{}", "{}", "[]",
                        json.dumps({"trust_zone": "restricted", "repositories": [REPO], "concurrency": 4, "network_zone": "private-lan", "approved_by": "admin", "approved_at": "t"})))
# X1 allows one live reader per (job, input): simultaneous downloads of one pair are of distinct jobs of that pair (same machine, same repository), each with its own bundle
names = ["joint-27f-ssh"] if cfg["jobs"] == 1 else [f"joint-27f-ssh-{index}" for index in range(cfg["jobs"])]
jobs = [world.big_job(name, mib=cfg["mib"], machine=SSH_MACHINE) for name in names]
inputs = [dict(world.db.query("SELECT sha256,bytes FROM worker_job_inputs WHERE job_id=? AND name='bundle'", (name,))[0]) for name in jobs]
job, bundle = jobs[0], inputs[0]
refusals = []
real_emit = worker_routes.WorkerRoutes.emit_input

def recording_emit(routes, machine, route, sink, *args, **kwargs):
    try:
        return real_emit(routes, machine, route, sink, *args, **kwargs)
    except worker_routes.WorkerRefusal as exc:
        refusals.append([route.job_id, route.name, exc.status, exc.code])
        raise
worker_routes.WorkerRoutes.emit_input = recording_emit      # (records the controller's own refusals; the call itself is the real one)

def charged(name):
    """What a charge would change: the job's worker_jobs row and the attempts table."""
    return {"row": dict(world.db.query("SELECT * FROM worker_jobs WHERE job_id=?", (name,))[0]), "attempts": world.db.query("SELECT COUNT(*) FROM attempts")[0][0]}

class Process:
    terminated = False
    def poll(self): return 0 if self.terminated else None
    def terminate(self): self.terminated = True
    def kill(self): self.terminated = True

say("BUILT")
channel = Channel(sys.stdin.buffer, frames_out)
frame = channel.read_frame()
assert frame is not None and frame[0] == HELLO, frame
hello = channel.parse_head(frame[2])
opened = SimpleNamespace(channel=channel, process=Process(), key_file=None, hello=hello)
connection = SessionConnection(opened, SSH_MACHINE, world.enrollment, world.service, stopping=threading.Event())
connection.greet()
if cfg.get("chunk_deadline"):
    # G1: one chunk of a pair is in flight at a time, so four parked receivers of one pair take the emission one after the other, each for the chunk deadline (10 s in production: 40 s here).  The session builds its own
    # WorkerRoutes with that default and exposes no argument for it, so the test shortens the real object's deadline; every other piece of the path is the production one.
    connection.routes.chunk_deadline = cfg["chunk_deadline"]
threading.Thread(target=connection.run, daemon=True).start()
say("READY", job=job, sha256=bundle["sha256"], bytes=bundle["bytes"], download_window=connection.download_window,
    jobs=[{"job": name, "sha256": item["sha256"], "bytes": item["bytes"]} for name, item in zip(jobs, inputs)])
for line in control_in:
    word = line.split()[0] if line.split() else ""
    if word == "REVOKE":
        world.access.remove(AccessCause.LEFT_APPROVED, SSH_MACHINE, None, actor="admin", reason="test")        # (a real committed removal: returns once it has committed)
        say("REVOKED", reason=connection.ended_because)
    elif word == "CHARGED":
        say("CHARGED", **charged(line.split()[1]))
    elif word == "REFUSALS":
        say("REFUSALS", items=list(refusals))
    elif word == "QUIT":
        break
connection.end("the test is over")
try:
    world.doCleanups()
finally:
    sys.stderr.flush()
    os._exit(0)
'''


def reachable() -> bool:
    if not _CONTROLLER_TREE_SET:
        return False
    source = CONTROLLER_TREE / "src" / "forgecommand" / "ssh_sessions.py"
    return source.is_file() and "emit_input" in source.read_text(encoding="utf-8")


SKIP = f"{CONTROLLER_TREE_VARIABLE} is not set to a controller tree with the SSH sender's emit_input wiring (W2c-3; now: {_CONTROLLER_TREE_SET or 'unset'}): set {CONTROLLER_TREE_VARIABLE}"


class JointSshBase(unittest.TestCase):
    MIB = 8
    CHUNK_DEADLINE: float | None = None
    JOBS = 1

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        to_child_r, to_child_w = os.pipe()
        from_child_r, from_child_w = os.pipe()
        ours, theirs = socket.socketpair()
        script = self.directory / "child.py"      # (the child runs in a scratch directory)
        script.write_text(CHILD, encoding="utf-8")
        config = {"control_fd": theirs.fileno(), "mib": self.MIB, "chunk_deadline": self.CHUNK_DEADLINE, "jobs": self.JOBS}
        guard = [entry for entry in os.environ.get("PYTHONPATH", "").split(os.pathsep) if "test-guard" in entry]      # (the network guard stays on; the worker's own tree does not: the child imports the controller's)
        env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(CONTROLLER_TREE), str(CONTROLLER_TREE / "src"), *guard]), "PYTHONDONTWRITEBYTECODE": "1"}      # (the controller tree is never written to)
        self.process = subprocess.Popen([sys.executable, str(script), json.dumps(config)], stdin=to_child_r, stdout=from_child_w, stderr=subprocess.PIPE, env=env, cwd=str(self.directory),
                                        pass_fds=(theirs.fileno(),))
        for descriptor in (to_child_r, from_child_w):
            os.close(descriptor)
        theirs.close()
        self.control = ours
        self.control_in = ours.makefile("r")
        self.channel = Channel(REAL_FDOPEN(from_child_r, "rb", buffering=1 << 16), REAL_FDOPEN(to_child_w, "wb", buffering=0))     # type: ignore[arg-type]
        self.addCleanup(self.stop_child)
        self.lock = threading.Lock()
        self.arrived = 0
        real_read = self.channel.read_frame

        def counting():
            frame = real_read()
            if frame is not None and frame[0] == DATA:
                with self.lock:
                    self.arrived += len(frame[2])
            return frame
        self.channel.read_frame = counting      # type: ignore[method-assign]

    def stop_child(self) -> None:
        with_error: OSError | None = None
        try:
            self.control.sendall(b"QUIT\n")
        except OSError as exc:
            with_error = exc
        self.channel.close()
        try:
            self.process.wait(10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(10)
        stderr = self.process.stderr.read().decode("utf-8", "replace") if self.process.stderr else ""
        self.process.stderr and self.process.stderr.close()
        self.control_in.close()
        self.control.close()
        if with_error is not None and stderr.strip():
            sys.stderr.write("controller child stderr: " + stderr[-2000:] + "\n")

    def reply(self, timeout: float = 60.0) -> tuple[str, dict]:
        self.control.settimeout(timeout)
        line = self.control_in.readline()
        head, _, rest = line.partition(" ")
        return head, json.loads(rest or "{}")

    def start_client(self) -> tuple[StdioClient, dict]:
        """Wait for the child's world, start the real worker client against it, and return it with what the child reports (the real job, its sha256 and size, the echoed window)."""
        client = StdioClient(self.channel, timeout=20.0)
        self.addCleanup(client.channel.close)
        self.assertEqual("BUILT", self.reply(120)[0], "the real controller world (enrollment, service, staged input) is built")
        starter = threading.Thread(target=lambda: client.start("test"), daemon=True)
        starter.start()
        head, ready = self.reply()
        self.assertEqual("READY", head)
        starter.join(20)
        return client, ready


@unittest.skipUnless(reachable(), SKIP)
class JointSshParkedTests(JointSshBase):
    MIB = 8
    CHUNK_DEADLINE = 4.0
    JOBS = DOWNLOADS

    def test_27f_ssh_four_parked_downloads_then_a_revoke_stay_within_one_chunk_and_one_mib(self) -> None:
        release = threading.Event()
        self.addCleanup(release.set)
        state = {"written": 0, "parked": 0, "ok": 0, "failed": []}
        real_fdopen = os.fdopen

        class Gated:
            def __init__(self, handle) -> None:
                self.handle, self.own = handle, 0

            def write(self, data: bytes) -> int:
                if self.own >= 1 and not release.is_set():
                    with self.outer.lock:
                        state["parked"] += 1
                    release.wait(60)
                    with self.outer.lock:
                        state["parked"] -= 1
                written = self.handle.write(data)
                self.own += len(data)
                with self.outer.lock:
                    state["written"] += len(data)
                return written

            outer = self

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return self.handle.__exit__(*exc)

            def __getattr__(self, name: str):
                return getattr(self.handle, name)

        def gated_fdopen(descriptor, mode="r", *args, **kwargs):
            handle = real_fdopen(descriptor, mode, *args, **kwargs)
            return Gated(handle) if "w" in mode else handle

        with patch("forgecommand.worker.stdio.os.fdopen", gated_fdopen):
            client, ready = self.start_client()
            self.assertEqual(stdio.DOWNLOAD_WINDOW_BYTES, 196608)
            self.assertEqual(196608, ready["download_window"], "the real controller session echoes the window the worker advertised")
            self.assertEqual(196608, client.download_window)

            def run(index: int) -> None:
                item = ready["jobs"][index]      # (four jobs of the one pair: X1 allows one live reader per job and input)
                try:
                    client.download(f"/worker/v1/jobs/{item['job']}/inputs/bundle", self.directory / f"in-{index}", expected_sha256=item["sha256"], expected_bytes=item["bytes"],
                                    max_bytes=item["bytes"] + 1, pair="acme/app")
                    with self.lock:
                        state["ok"] += 1
                except ControllerUnreachable as exc:
                    with self.lock:
                        state["failed"].append(str(exc))
            threads = [threading.Thread(target=run, args=(index,), daemon=True) for index in range(DOWNLOADS)]
            for thread in threads:
                thread.start()
            last, since, deadline = None, time.monotonic(), time.monotonic() + 60
            while time.monotonic() < deadline:       # (until all four receivers are parked and nothing more arrives for a while)
                time.sleep(0.05)
                with self.lock:
                    now = (self.arrived, state["written"], state["parked"])
                if now != last:
                    last, since = now, time.monotonic()
                elif time.monotonic() - since > 1.5 and now[2] == DOWNLOADS:
                    break
            with self.lock:
                arrived, written, parked = self.arrived, state["written"], state["parked"]
            ahead = arrived - written
            sys.stderr.write(f"PX11-MEASURE joint-27f ssh downloads={DOWNLOADS} arrived={arrived} written={written} ahead={ahead} parked={parked} window={client.download_window}\n")
            self.assertEqual(DOWNLOADS, parked, "all four receivers are parked after their first write")
            self.assertGreater(ahead, 0)
            self.assertLessEqual(ahead, DOWNLOADS * stdio.DOWNLOAD_WINDOW_BYTES, "ahead of the commit: at most one window per stream")
            self.assertLessEqual(ahead, MIB, "four streams of one pair stay within the pair's 1 MiB budget")
            # the revoke commits: the controller's session ends and its access check refuses from now on
            mark = arrived
            self.control.sendall(b"REVOKE\n")
            head, _ = self.reply()
            self.assertEqual("REVOKED", head)
            time.sleep(1.0)
            with self.lock:
                post = self.arrived - mark
            sys.stderr.write(f"PX11-MEASURE joint-27f ssh post_commit_arrival={post}\n")
            self.assertLessEqual(post, CHUNK_BYTES, "after the revoke commits no more than one chunk arrives")
            self.assertLessEqual(post, MIB)
            release.set()
            for thread in threads:
                thread.join(30)
            with self.lock:
                after_release = self.arrived - mark
            self.assertLessEqual(after_release, CHUNK_BYTES, "letting the receivers go does not bring more bytes: the session is over")
            self.assertEqual(DOWNLOADS, len({item["job"] for item in ready["jobs"]}), "four distinct jobs")
            self.assertEqual(0, state["ok"], state)
            self.assertEqual(DOWNLOADS, len(state["failed"]), state)
            for index in range(DOWNLOADS):
                self.assertFalse((self.directory / f"in-{index}").exists(), "no partial input is left behind")


@unittest.skipUnless(reachable(), SKIP)
class JointSshFullSpeedTests(JointSshBase):
    MIB = 24

    def test_27f_ssh_a_full_speed_download_is_cut_by_a_revoke_within_one_chunk(self) -> None:
        client, ready = self.start_client()
        target = self.directory / "in-full"
        outcome: dict = {}

        def run() -> None:
            try:
                client.download(f"/worker/v1/jobs/{ready['job']}/inputs/bundle", target, expected_sha256=ready["sha256"], expected_bytes=ready["bytes"], max_bytes=ready["bytes"] + 1, pair="acme/app")
                outcome["ok"] = True
            except BaseException as exc:  # noqa: BLE001 - the type is asserted below
                outcome["error"] = exc
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            with self.lock:
                if self.arrived >= 256 * 1024:
                    break
            time.sleep(0.002)
        with self.lock:
            before = self.arrived
        self.assertGreaterEqual(before, 256 * 1024, "the download was under way at full speed")
        self.control.sendall(b"REVOKE\n")
        head, _ = self.reply()
        # The commit point is the moment the REVOKED reply returns: the child answers only after ``access.remove`` has committed, so every byte counted after this mark was released
        # (or already on the pipe) after the commit.  (A mark taken when REVOKE is sent would count bytes released legitimately before the commit.)
        with self.lock:
            mark = self.arrived
        self.assertEqual("REVOKED", head)
        thread.join(30)
        time.sleep(1.0)       # (frames already on the pipe arrive)
        with self.lock:
            total = self.arrived
        post = total - mark
        sys.stderr.write(f"PX11-MEASURE joint-27f ssh full-speed before_revoke={before} at_commit={mark} post_commit_arrival={post} total={total} of={ready['bytes']}\n")
        self.assertLessEqual(post, CHUNK_BYTES, "after the revoke commits no more than one chunk arrives")
        self.assertLessEqual(post, MIB)
        self.assertFalse(thread.is_alive(), "the download ended")
        self.assertIn("error", outcome, outcome)
        self.assertIsInstance(outcome["error"], ControllerUnreachable)
        self.assertLess(total, ready["bytes"], "the stream was cut short")
        self.assertFalse(target.exists(), "no partial input is left behind")


class HolderGate:
    """Parks one download of the test's choosing: a write to a file named ``holder`` waits, after its first write, until ``release`` is set; every other file (the executor's own inputs) is untouched."""

    def __init__(self, test: JointSshBase) -> None:
        self.test, self.release, self.parked = test, threading.Event(), 0
        test.addCleanup(self.release.set)

    def fdopen(self, descriptor, mode="r", *args, **kwargs):
        name = os.readlink(f"/proc/self/fd/{descriptor}") if isinstance(descriptor, int) else ""
        handle = REAL_FDOPEN(descriptor, mode, *args, **kwargs)
        if "w" not in mode or not name.endswith("/holder"):
            return handle
        gate = self

        class Parked:
            own = 0

            def write(self, data: bytes) -> int:
                if self.own >= 1 and not gate.release.is_set():
                    gate.parked += 1
                    gate.release.wait(60)
                    gate.parked -= 1
                self.own += len(data)
                return handle.write(data)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return handle.__exit__(*exc)

            def __getattr__(self, attribute: str):
                return getattr(handle, attribute)
        return Parked()

    def hold(self, client: StdioClient, ready: dict) -> tuple[threading.Thread, dict]:
        """One download of the first job's bundle, parked after its first write: the controller's reader of that (job, input) is live while it waits."""
        outcome: dict = {}

        def run() -> None:
            try:
                client.download(f"/worker/v1/jobs/{ready['job']}/inputs/bundle", self.test.directory / "holder", expected_sha256=ready["sha256"], expected_bytes=ready["bytes"],
                                max_bytes=ready["bytes"] + 1, pair="acme/app")
                outcome["ok"] = True
            except BaseException as exc:  # noqa: BLE001 - asserted by the caller
                outcome["error"] = exc
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and not self.parked:
            time.sleep(0.02)
        self.test.assertEqual(1, self.parked, "the premise: the holder download is live, its receiver parked after its first write")
        return thread, outcome


@unittest.skipUnless(reachable(), SKIP)
class JointSshX1Tests(JointSshBase):
    MIB = 8

    def ask(self, word: str) -> dict:
        self.control.sendall((word + "\n").encode())
        head, body = self.reply()
        self.assertEqual(word.split()[0], head)
        return body

    def test_27f_ssh_x1_a_second_simultaneous_download_of_the_same_input_is_refused_busy_and_charges_nothing(self) -> None:
        gate = HolderGate(self)
        with patch("forgecommand.worker.stdio.os.fdopen", gate.fdopen):
            client, ready = self.start_client()
            holder, outcome = gate.hold(client, ready)
            before = self.ask(f"CHARGED {ready['job']}")
            started = time.monotonic()
            with self.assertRaises(ControllerUnreachable) as caught:      # (a budget key of its own, so the worker's pair budget cannot hold it back: only the controller answers)
                client.download(f"/worker/v1/jobs/{ready['job']}/inputs/bundle", self.directory / "probe", expected_sha256=ready["sha256"], expected_bytes=ready["bytes"],
                                max_bytes=ready["bytes"] + 1, pair="x1-probe")
            seconds = time.monotonic() - started
            refusals = self.ask("REFUSALS")["items"]
            sys.stderr.write(f"PX11-MEASURE joint-27f ssh x1 probe={caught.exception} refusals={refusals} seconds={seconds:.2f}\n")
            self.assertIn("status 503", str(caught.exception), "the worker's real download sees the retryable 503")
            self.assertEqual([[ready["job"], "bundle", 503, "busy"]], refusals, "the controller refused the second reader of the same input with busy")
            self.assertLess(seconds, 10.0, "refused at once, not after a read's bound")
            self.assertEqual(before, self.ask(f"CHARGED {ready['job']}"), "a busy refusal charges nothing: the job's row and the attempts are unchanged")
            self.assertFalse((self.directory / "probe").exists(), "the refused download left no file")
            gate.release.set()
            holder.join(30)
        self.assertEqual({"ok": True}, outcome, "the input's one live reader completes")

    def test_27f_ssh_x1_the_real_worker_job_path_takes_the_busy_refusal_as_the_uncharged_re_offer(self) -> None:
        """The claim X1 was accepted on, on the REAL worker job path: the grant comes from the real ``jobs/next``; the real ``JobExecution`` fetches its inputs through the real
        ``download_inputs``; its bundle request finds the input's reader live and gets 503 ``busy``; the job is released on the worker (``JobAborted``: "the controller hands the job out
        again"), nothing is sent to the controller, the job's row and the attempts are unchanged, and the next ``jobs/next`` grants the same job again."""
        gate = HolderGate(self)
        stable = ("state", "attempt_id", "task_id", "accepted_at", "stopped_at", "stop_kind", "stop_proof", "finished_at")
        with patch("forgecommand.worker.stdio.os.fdopen", gate.fdopen):
            client, ready = self.start_client()
            holder, _ = gate.hold(client, ready)
            offered = client.post_json(NEXT_PATH, {"free_slots": 1, "wait_seconds": 0, "holding": []})
            self.assertEqual(200, offered.status)
            grant = offered.json()["job"]
            self.assertEqual(ready["job"], grant["job_id"], "the real controller grants the staged job")
            granted = self.ask(f"CHARGED {ready['job']}")
            root = self.directory / "worker"
            root.mkdir()
            config = WorkerConfig(root=root, controller="127.0.0.1:1", machine_id="machine-1")
            config.jobs_dir.mkdir()
            runner = WorkerRunner(config)
            self.addCleanup(runner.stopping.set)
            posts: list = []
            real_post = client.post_json

            def recording_post(path: str, body, **kwargs):
                posts.append(path)
                return real_post(path, body, **kwargs)
            client.post_json = recording_post      # type: ignore[method-assign]
            runner.client = lambda: client      # type: ignore[method-assign]
            job = JobExecution(runner, grant)
            job.start()
            self.assertTrue(job.finished.wait(30), "the job ended")
            with job.ledger.transaction() as connection:
                note = connection.execute("SELECT note FROM jobs WHERE job_id=?", (ready["job"],)).fetchone()[0]
            refusals = self.ask("REFUSALS")["items"]
            sys.stderr.write(f"PX11-MEASURE joint-27f ssh x1 job_path state={job.state} note={note!r} refusals={refusals} posts={posts}\n")
            self.assertEqual("RELEASED", job.state, "the job is released on the worker before it was accepted")
            self.assertIn("status 503", note)
            self.assertIn("the controller hands the job out again", note)
            self.assertEqual([[ready["job"], "bundle", 503, "busy"]], refusals, "the bundle request was the controller's busy refusal (the packet was served)")
            self.assertEqual([], posts, "nothing was sent to the controller: no accept, no stop notice, no failure")
            self.assertEqual(granted, self.ask(f"CHARGED {ready['job']}"), "nothing charged: the job's row and the attempts are as the grant left them")
            again = real_post(NEXT_PATH, {"free_slots": 1, "wait_seconds": 0, "holding": []})
            self.assertEqual(200, again.status)
            self.assertEqual(ready["job"], (again.json()["job"] or {}).get("job_id"), "the next look for work hands the same job out again: the uncharged re-offer")
            reoffered = self.ask(f"CHARGED {ready['job']}")
            self.assertEqual("GRANTED", reoffered["row"]["state"])
            self.assertEqual({key: granted["row"][key] for key in stable}, {key: reoffered["row"][key] for key in stable}, "the re-offer charged nothing")
            self.assertEqual(granted["attempts"], reoffered["attempts"])
            gate.release.set()
            holder.join(30)


if __name__ == "__main__":
    unittest.main()
