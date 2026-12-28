"""RC-F3 proofs of the two losses of a shared folder copy.

A. Power loss.  The worker is a real process and is killed with SIGKILL, once while it places the copy and once while the agent runs.  The restarted worker's start-up sweep
   removes the copy, the controller records the removal once (a resend of the notice adds nothing), and nothing is left on the worker's disk.
B. The machine never returns.  The copy is shown held on the machine card and on the project's directory list.  A person writes it off with a reason, the audit row names the
   person, the reason and the machine, and a removal notice that arrives afterwards is recorded as late and changes nothing else.

Scratch ports and neutral fixtures only.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from forgecommand import folder_snapshot
from tests.test_rc_f2b_card import GRANT, HELD_DIGEST, HELD_JOB, LIVE_DIGEST, LIVE_JOB, MACHINE, WRITE_OFF, CardWorld, setUpModule as card_setup      # noqa: F401
from tests.test_rc_f3_folders_proof import BWRAP, BWRAP_REASON, FOLDER_NAME, NEEDS_TOOLS, OTHER_REASON, SECOND, FolderStepMixin
from tests.worker_e2e import E2EWorld, setUpModule  # noqa: F401

SLOW_END_TO_END = True          # the runner (scripts/run_tests_parallel.py) reads this tag without importing: --skip-slow leaves this module out of a quick run

ROOT = Path(__file__).resolve().parents[1]
STALL = (
    "import os, time\n"
    "from forgecommand.worker import placement\n"
    "_real = placement._write_entries\n"
    "def _slow(*args, **kwargs):\n"
    "    mark = os.environ.get('LOSS_PROOF_MARK')\n"
    "    if mark:\n"
    "        open(mark, 'w').write('placing')\n"
    "        time.sleep(600)\n"
    "    return _real(*args, **kwargs)\n"
    "placement._write_entries = _slow\n"
)


class PowerLossWorld(FolderStepMixin, E2EWorld):
    """The worker runs as its own process so that it can be killed the way a power cut kills it."""

    def setUp(self) -> None:
        super().setUp()
        self.scratch = Path(tempfile.mkdtemp(prefix="loss-proof-"))
        self.addCleanup(self.clean_scratch)
        (self.scratch / "sitecustomize.py").write_text(STALL, encoding="utf-8")
        self.mark = self.scratch / "placing.mark"
        self.process: subprocess.Popen | None = None
        self.addCleanup(self.kill_everything)

    def clean_scratch(self) -> None:
        import shutil
        for folder, names, _files in os.walk(self.scratch):
            for name in names:
                if not os.path.islink(os.path.join(folder, name)):
                    os.chmod(os.path.join(folder, name), 0o700)
        shutil.rmtree(self.scratch, ignore_errors=True)

    # ---- the worker as a process
    def spawn(self, *, stall: bool) -> subprocess.Popen:
        env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(ROOT / "src"), str(self.scratch)])}
        env.pop("LOSS_PROOF_MARK", None)
        if stall:
            env["LOSS_PROOF_MARK"] = str(self.mark)
        log = open(self.scratch / ("worker-stalled.log" if stall else "worker.log"), "ab")      # noqa: SIM115
        self.process = subprocess.Popen([sys.executable, "-m", "forgecommand.worker.main", "--root", str(self.worker_root), "run"], cwd=str(ROOT), env=env,
                                        stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
        return self.process

    def leftovers(self) -> list[int]:
        """Processes whose command line names this test's worker folder or its stand-in agent: the agent a killed worker leaves behind."""
        found = []
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit() or int(entry.name) == os.getpid():
                continue
            try:
                line = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
            except OSError:
                continue
            if str(self.worker_root) in line or str(self.agent) in line:
                found.append(int(entry.name))
        return found

    def agent_is_running(self) -> bool:
        """True when the worker process has a sandbox (bubblewrap) process below it: the agent was started."""
        if self.process is None:
            return False
        parents: dict[int, int] = {}
        names: dict[int, str] = {}
        for entry in Path("/proc").iterdir():
            if entry.name.isdigit():
                try:
                    stat = (entry / "stat").read_text()
                except OSError:
                    continue
                name, _, rest = stat.rpartition(") ")
                parents[int(entry.name)] = int(rest.split()[1])
                names[int(entry.name)] = name.split("(", 1)[1]
        for pid in parents:
            walker = pid
            while walker in parents and walker != self.process.pid and walker > 1:
                walker = parents[walker]
            if walker == self.process.pid and names[pid] == "bwrap":
                return True
        return False

    def power_cut(self) -> None:
        """SIGKILL the worker and every process of its group, the agent included, then any stray left naming this test's folders."""
        assert self.process is not None
        try:
            os.killpg(self.process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        self.process.wait(timeout=30)
        for pid in self.leftovers():
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        deadline = time.monotonic() + 15
        while self.leftovers() and time.monotonic() < deadline:
            time.sleep(0.2)
        self.assertEqual([], self.leftovers(), "no process of the killed worker is left")
        self.process = None

    def kill_everything(self) -> None:
        if self.process is not None:
            try:
                os.killpg(self.process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.process.wait(timeout=30)
        for pid in self.leftovers():
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def bring_up(self, *, stall: bool) -> None:
        self.enroll_worker(SECOND)
        self.approve_second()
        self.spawn(stall=False)      # (the machine test has no copy to place)
        self.pump(lambda: self.second_row()["state"] == "APPROVED", message="the test job of the second machine")
        self.prefer_second()
        if stall:
            self.power_cut()
            self.spawn(stall=True)
            self.pump(lambda: self.second_row()["state"] == "APPROVED", seconds=30, message="the second machine to stay approved")

    # ---- what the controller and the disk show
    def rows(self) -> list[tuple[str, str]]:
        found = self.controller.db.query("SELECT event_type,dispatch_id FROM audit_events WHERE event_type LIKE 'FOLDER_COPY_%' AND event_type<>? ORDER BY audit_id", (folder_snapshot.BYTES_SERVED,))
        return [(str(row[0]), str(row[1])) for row in found]

    def first_job(self) -> str:
        sent = [job for event, job in self.rows() if event == folder_snapshot.COPY_SENT]
        self.assertTrue(sent, "a copy was sent")
        return sent[0]

    def pump_until_job(self, until, message: str, seconds: float = 120.0) -> None:
        try:
            self.pump(until, seconds=seconds, message=message)
        except AssertionError:
            self.fail(f"timed out waiting for {message}: rows {self.rows()}, jobs {[tuple(row) for row in self.controller.db.query('SELECT job_id,state FROM worker_jobs')]}, "
                      f"disk {self.copies_on_the_worker(self.worker_root)}, worker log {(self.scratch / 'worker.log').read_text(errors='replace')[-1500:] if (self.scratch / 'worker.log').exists() else ''}")

    def prove_the_sweep(self, job_id: str) -> None:
        self.pump_until_job(lambda: (folder_snapshot.COPY_REMOVED, job_id) in self.rows(), "the controller to record the removal of the killed job's copy")
        mine = [event for event, job in self.rows() if job == job_id]
        self.assertEqual([folder_snapshot.COPY_SENT, folder_snapshot.COPY_REMOVED], mine, "one copy sent, and its removal recorded once")
        self.assertFalse((self.worker_root / "snapshots" / job_id).exists(), "no folder of the killed job's copy is left on the worker")
        left = [name for name in self.copies_on_the_worker(self.worker_root) if name.split("/")[0] == job_id or name.endswith(("a.txt", "b.md")) and name.startswith(job_id)]
        self.assertEqual([], left, f"nothing of the killed job's copy is left on disk: {left}")
        self.assertFalse((self.worker_root / "snapshot-memory").exists(), "the worker has no memory root to leave a copy in")
        with self.controller.db.transaction() as connection:
            current = folder_snapshot.copy_state(connection, {"grant_id": self.grant_of(job_id), "job_id": job_id, "machine_id": SECOND, "manifest_digest": self.digest_of(job_id)})
            self.assertEqual("REMOVED", current["state"])
            resent = folder_snapshot.record_tombstone(self.controller.db, connection, SECOND, job_id, {"grant_id": current["grant_id"], "manifest_digest": current["manifest_digest"], "outcome": "removed"})
        self.assertIsNone(resent, "a resend of the removal notice writes nothing")
        self.assertEqual([folder_snapshot.COPY_SENT, folder_snapshot.COPY_REMOVED], [event for event, job in self.rows() if job == job_id], "still one removal row")

    def digest_of(self, job_id: str) -> str:
        return str(json.loads(self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type=? AND dispatch_id=?", (folder_snapshot.COPY_SENT, job_id))[0][0])["manifest_digest"])

    def grant_of(self, job_id: str) -> str:
        return str(json.loads(self.controller.db.query("SELECT details_json FROM audit_events WHERE event_type=? AND dispatch_id=?", (folder_snapshot.COPY_SENT, job_id))[0][0])["grant_id"])


@unittest.skipUnless(NEEDS_TOOLS, OTHER_REASON)
@unittest.skipUnless(os.path.exists(BWRAP), BWRAP_REASON)
class PowerLossTests(PowerLossWorld):
    def start_step(self) -> str:
        task_id = self.plan_step("folder-read", goal="HANG while holding the shared folder")
        self.link_project(task_id)
        self.controller.refresh_ready()
        return task_id

    def test_a_kill_while_the_copy_is_being_placed_leaves_nothing_after_the_restart_sweep(self) -> None:
        self.bring_up(stall=True)
        self.start_step()
        self.pump_until_job(lambda: self.mark.exists(), "the worker to be placing the copy")
        job_id = self.first_job()
        self.assertTrue((self.worker_root / "snapshots" / job_id).exists(), "the copy's folder was begun on the worker")
        self.power_cut()
        self.spawn(stall=False)
        self.prove_the_sweep(job_id)

    def test_a_kill_while_the_agent_runs_leaves_nothing_after_the_restart_sweep(self) -> None:
        self.bring_up(stall=False)
        self.start_step()
        self.pump_until_job(lambda: any(name.endswith("a.txt") for name in self.copies_on_the_worker(self.worker_root)), "the copy to be placed")
        self.pump_until_job(self.agent_is_running, "the agent to be running")
        job_id = self.first_job()
        self.power_cut()
        self.assertTrue(any(name.endswith("a.txt") for name in self.copies_on_the_worker(self.worker_root)), "the copy was still on disk when the power went")
        self.spawn(stall=False)
        self.prove_the_sweep(job_id)


class NeverReturnsTests(CardWorld):
    """CardWorld has a project grant, one copy in use (LIVE_JOB) and one copy no machine confirmed removed (HELD_JOB)."""

    def held_key(self) -> dict:
        return self.key(HELD_JOB, HELD_DIGEST)

    def folder_rows(self) -> list[tuple[str, str]]:
        return [(str(row[0]), str(row[1])) for row in self.db.query("SELECT event_type,dispatch_id FROM audit_events WHERE event_type LIKE 'FOLDER_COPY_%' ORDER BY audit_id")]

    def test_the_held_copy_is_shown_on_the_card_and_the_grant_list_with_the_words_that_say_so(self) -> None:
        held = self.copies()[HELD_JOB]
        self.assertEqual(("UNCONFIRMED", True, True, FOLDER_NAME), (held["state"], held["held"], held["can_write_off"], held["grant_name"]))
        status, _headers, listed = self.listing()
        self.assertEqual(200, status, listed)
        states = {(item["machine"], item["state"]) for item in listed["live"][0]["copies"]}
        self.assertIn((MACHINE, "UNCONFIRMED"), states)
        script = (ROOT / "src" / "forgecommand" / "templates" / "admin.js").read_text(encoding="utf-8")
        self.assertIn("UNCONFIRMED:'held: nothing confirms the machine removed it'", script, "the card page words an unconfirmed copy as held")

    def listing(self):
        from tests.test_rc_f1_folders_controller import PROJECT
        return self.get(f"/api/v1/work-projects/{PROJECT}/grants", self.people["alex-phone"])

    def test_a_write_off_names_the_person_the_reason_and_the_machine_and_a_late_notice_is_recorded_late_only(self) -> None:
        before = self.folder_rows()
        done = self.must("alex-phone", WRITE_OFF, MACHINE, {"job_id": HELD_JOB, "manifest_digest": HELD_DIGEST, "reason": "the machine was wiped and will not return"})
        self.assertEqual("written_off", done["result"]["state"])
        rows = [row for row in self.db.query("SELECT * FROM audit_events WHERE event_type=?", (folder_snapshot.COPY_WRITTEN_OFF,))]
        self.assertEqual(1, len(rows))
        row = rows[0]
        details = json.loads(row["details_json"])
        self.assertNotIn(str(row["actor"]), ("", "controller"), "a person is named, not the controller")
        self.assertEqual("the machine was wiped and will not return", row["reason"])
        self.assertEqual((MACHINE, HELD_JOB, GRANT, "UNCONFIRMED", "WRITTEN_OFF"), (row["machine_id"], row["dispatch_id"], details["grant_id"], details["state_before"], details["state"]))
        self.assertEqual(before + [(folder_snapshot.COPY_WRITTEN_OFF, HELD_JOB)], self.folder_rows(), "the write-off added exactly one row")
        self.assertNotIn(HELD_JOB, self.copies(), "a written-off copy leaves the card's list")
        self.assertEqual("SENT", self.copies()[LIVE_JOB]["state"], "the copy in use is untouched")
        with self.db.transaction() as connection:
            late = folder_snapshot.record_tombstone(self.db, connection, MACHINE, HELD_JOB, {"grant_id": GRANT, "manifest_digest": HELD_DIGEST, "outcome": "removed", "storage": "memory", "at": 1})
        self.assertEqual(folder_snapshot.COPY_REMOVED_LATE, late)
        self.assertEqual(before + [(folder_snapshot.COPY_WRITTEN_OFF, HELD_JOB), (folder_snapshot.COPY_REMOVED_LATE, HELD_JOB)], self.folder_rows(), "only the late row was added")
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type=?", (folder_snapshot.COPY_WRITTEN_OFF,))), "the write-off row stands, unchanged")
        with self.db.transaction() as connection:
            again = folder_snapshot.record_tombstone(self.db, connection, MACHINE, HELD_JOB, {"grant_id": GRANT, "manifest_digest": HELD_DIGEST, "outcome": "removed"})
            self.assertIsNone(again, "a second late notice writes nothing")
            states = {item["job_id"]: item["state"] for item in folder_snapshot.copies_for(connection, machine_id=MACHINE)}
        self.assertEqual({HELD_JOB: "REMOVED_LATE", LIVE_JOB: "SENT"}, states)
        self.assertEqual(LIVE_DIGEST, self.digest_of_copy(LIVE_JOB), "the copy in use keeps its own digest")

    def digest_of_copy(self, job: str) -> str:
        with self.db.transaction() as connection:
            return str(next(item["manifest_digest"] for item in folder_snapshot.copies_for(connection, machine_id=MACHINE) if item["job_id"] == job))


if __name__ == "__main__":
    unittest.main()
