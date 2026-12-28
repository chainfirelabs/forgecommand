"""FC-PX-11 PX-R8 part A (ECO-D-146), the worker side.

- S5: a folder the audited reset cannot explain is RETAINED: the 300 s pressure rule never releases it; only an audited per-folder release (the CLI, or the controller's
  ``release-retained-folder`` command: results/px11-r8-retained-contract.md) deletes it, one folder, audited, admission unchanged; refused for a live or unreadable job group;
- S4: the reset takes its job-group parents from the unit's fixed cgroup location, so an absent, truncated or corrupt ``job-groups.parents`` never sends it to a same-user /proc scan;
- S2: an unfinished run of an EARLIER boot with no durable end is held like C1 (never resumed, admission closed until the audited reset).
"""

from __future__ import annotations

import json
import subprocess
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from forgecommand.worker import space_guard as space_guard_module
from forgecommand.worker import space_guard_reset
from forgecommand.worker.guard_state import StateError, StateStore, empty_body, validate_body
from forgecommand.worker.job_group import PARENTS_NAME
from forgecommand.worker.space_guard import BY_GUARD, PRESSURE_RELEASE_SECONDS, RELEASE_AUDIT_NAME
from tests import test_px11_r7_worker as r7
from tests.test_px11_worker_space_guard import GIB

QUIET = {"out": lambda _line: None}


def unexaminable(_root: Path) -> list[int]:
    raise space_guard_reset.Uncertain("process 4442 of this user cannot be examined")


class R8World(r7.R7World):
    def seed(self, *, retained: tuple[str, ...] = (), stopped: tuple[str, ...] = (), degraded: dict[str, dict[str, str]] | None = None, pressure: bool = False) -> None:
        kept: dict[str, Any] = {}
        for job_id in retained:
            self.kept_folder(job_id)
            kept[job_id] = {"stopped_at": self.now[0], "phase": "retained", "roots": {}, "retained_at": 1_795_600_000, "reason": "found by the audited reset"}
        for job_id in stopped:
            self.kept_folder(job_id)
            kept[job_id] = {"stopped_at": self.now[0], "phase": "stopped", "roots": {}}
        store = StateStore(self.path(), helper=False)
        store.read()
        store.write(dict(empty_body(), boot_id=space_guard_module.boot_id(), pressure_since=self.now[0] if pressure else None, kept=kept, degraded=degraded or {}))

    def audit(self) -> list[dict[str, Any]]:
        path = self.root / RELEASE_AUDIT_NAME
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def survivor(self) -> dict[str, dict[str, str]]:
        """A DEGRADED survivor in the record (a live process, pid and start ticks): it closes admission for a reason the release must not touch."""
        process = subprocess.Popen(["/bin/sleep", "300"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        r7.r6.LIVE.append(process)
        return {"job-stuck": {str(process.pid): space_guard_module._process_table()[process.pid][3]}}      # noqa: SLF001

    def fake_parent(self, job_id: str, members: str | None) -> Path:
        """A stand-in for the unit's fixed cgroup location with one job group: ``members`` is its cgroup.procs (None: the list is missing, the group unreadable)."""
        parent = self.root.parent / f"{self.root.name}-cg"
        group = parent / f"fc-job-{job_id}"
        group.mkdir(parents=True, exist_ok=True)
        if members is not None:
            (group / "cgroup.procs").write_text(members)
        self.addCleanup(lambda: __import__("shutil").rmtree(parent, ignore_errors=True))
        return parent


# ---- S5: RETAINED
class RetainedTests(R8World):
    def test_the_reset_makes_an_unexplained_folder_retained(self) -> None:
        self.kept_folder("job-lost")
        self.assertEqual(0, space_guard_reset.reset(self.root, confirm=True, jobs_dir=self.root, scan=unexaminable, fixed_parents=lambda: [], **QUIET))
        entry = StateStore(self.path()).read(self.root)["kept"]["job-lost"]
        self.assertEqual("retained", entry["phase"])
        self.assertIsInstance(entry["retained_at"], int)

    def test_the_pressure_rule_leaves_a_retained_folder_and_still_releases_a_guard_stopped_one(self) -> None:
        self.seed(retained=("job-lost",), stopped=("job-stop",), pressure=True)
        self.disk.free = GIB
        self.now[0] += PRESSURE_RELEASE_SECONDS * 3
        _ledger, guard = self.guard_with()
        guard.tick()
        guard.tick()
        self.assertFalse((self.root / "job-stop").exists(), "control: the guard-stopped folder is pressure-released")
        self.assertTrue((self.root / "job-lost").is_dir(), "the RETAINED folder is never pressure-released")
        released = guard.released()
        self.assertEqual(["job-stop"], [item["job_id"] for item in released])
        self.assertEqual(BY_GUARD, released[0]["by"])
        report = guard.report() or {}
        self.assertEqual(["job-lost"], [item["job_id"] for item in report["retained"]])
        self.assertEqual({"job_id", "retention_id", "retained_at", "reason", "group", "releasable"}, set(report["retained"][0]), "PX-R9 S5: retention_id added")
        self.assertEqual(1, report["retained_count"])
        self.assertEqual("retained", StateStore(self.path()).read(self.root)["kept"]["job-lost"]["phase"], "durable across ticks")

    def test_a_retained_entry_must_carry_its_time(self) -> None:
        body = dict(empty_body(), kept={"job-a": {"stopped_at": 1, "phase": "retained", "roots": {}}})
        with self.assertRaises(StateError):
            validate_body(body)

    def test_the_cli_release_deletes_one_folder_audits_it_and_leaves_admission_closed(self) -> None:
        self.seed(retained=("job-a", "job-b"), degraded=self.survivor())
        self.assertEqual(0, space_guard_reset.release(self.root, "job-a", confirm=False, jobs_dir=self.root, fixed_parents=lambda: [], **QUIET), "a dry run")
        self.assertTrue((self.root / "job-a").is_dir(), "without --confirm nothing changes")
        self.assertEqual(0, space_guard_reset.release(self.root, "job-a", confirm=True, reason="checked", jobs_dir=self.root, fixed_parents=lambda: [], **QUIET))
        self.assertFalse((self.root / "job-a").exists(), "that folder is deleted")
        self.assertTrue((self.root / "job-b").is_dir(), "the other RETAINED folder stays")
        body = StateStore(self.path()).read(self.root)
        self.assertNotIn("job-a", body["kept"])
        self.assertEqual("retained", body["kept"]["job-b"]["phase"])
        self.assertIn("job-stuck", body["degraded"], "the survivor is not cleared")
        entry = body["released"][-1]
        self.assertEqual("job-a", entry["job_id"])
        self.assertTrue(entry["by"].startswith("cli:"))
        steps = [(line["step"], line["job_id"], line["via"]) for line in self.audit()]
        self.assertEqual([("intent", "job-a", "cli"), ("released", "job-a", "cli")], steps)
        self.assertEqual("checked", self.audit()[0]["reason"])
        self.assertIsNotNone(self.audit()[0]["folder"], "the intent names the folder's identity")
        with patch.object(space_guard_module, "_signal", lambda *_args: None):      # (the survivor ignores SIGKILL)
            ledger, _guard = self.guard_with()
            self.assertIn("DEGRADED", ledger.reserve("job-new", 1, self.root) or "", "admission stays closed")

    def test_the_controller_release_deletes_one_folder_with_by_and_leaves_admission_closed(self) -> None:
        from forgecommand.worker.runner import WorkerRunner
        self.seed(retained=("job-a", "job-b"), degraded=self.survivor())
        with patch.object(space_guard_module, "_signal", lambda *_args: None):
            ledger, guard = self.guard_with()
            guard.ensure_reconciled()
            rid = {item["job_id"]: item["retention_id"] for item in guard.retained()}      # (PX-R9 S5: the key is the reported retention_id)
            command = {"command_id": 4107, "command": "release-retained-folder", "job_id": "job-a", "retention_id": rid["job-a"], "valid_for_seconds": 3600,
                       "requested_by": "operator@admin", "reason": "leftover"}
            result = WorkerRunner._release_retained(SimpleNamespace(space_guard=guard), command)      # noqa: SLF001
            self.assertEqual("released", result["outcome"], result)
            self.assertEqual({"command_id", "job_id", "outcome", "detail", "released_at"}, set(result))
            self.assertFalse((self.root / "job-a").exists())
            self.assertTrue((self.root / "job-b").is_dir())
            released = guard.released()[-1]
            self.assertEqual(("job-a", "admin:operator@admin", 4107), (released["job_id"], released["by"], released["command_id"]))
            self.assertEqual(["intent", "released"], [line["step"] for line in self.audit()])
            self.assertEqual(4107, self.audit()[0]["command_id"])
            self.assertIn("DEGRADED", ledger.reserve("job-new", 1, self.root) or "", "admission stays closed")
            self.assertEqual(["job-stuck"], guard.degraded())
            again = WorkerRunner._release_retained(SimpleNamespace(space_guard=guard), dict(command, command_id=4108, job_id="job-b"))      # noqa: SLF001
            self.assertEqual("refused", again["outcome"], "another folder's retention_id: refused")
            self.assertTrue((self.root / "job-b").is_dir())
            self.assertEqual("refused", WorkerRunner._release_retained(SimpleNamespace(space_guard=guard), dict(command, command_id=4109, job_id="job-b",  # noqa: SLF001
                                                                                                                requested_by="", retention_id=rid["job-b"]))["outcome"])

    def test_a_release_is_refused_for_a_live_or_unreadable_job_group(self) -> None:
        for name, members in (("live", "4242\n"), ("unreadable", None)):
            with self.subTest(name):
                self.seed(retained=("job-a",))
                parent = self.fake_parent("job-a", members)
                lines: list[str] = []
                self.assertEqual(1, space_guard_reset.release(self.root, "job-a", confirm=True, jobs_dir=self.root, fixed_parents=lambda parent=parent: [parent], out=lines.append))
                self.assertIn("REFUSED", lines[-1])
                self.assertTrue((self.root / "job-a").is_dir(), "nothing deleted")
                self.assertEqual("refused", self.audit()[-1]["step"])
                __import__("shutil").rmtree(parent)

    def test_a_folder_that_is_not_retained_is_refused(self) -> None:
        self.seed(stopped=("job-stop",))
        self.assertEqual(1, space_guard_reset.release(self.root, "job-stop", confirm=True, jobs_dir=self.root, fixed_parents=lambda: [], **QUIET))
        self.assertTrue((self.root / "job-stop").is_dir())
        _ledger, guard = self.guard_with()
        self.assertEqual("refused", guard.release_retained("job-stop", by="admin:x", via="controller")["outcome"])


# ---- S4: the parents come from the unit's fixed location
class FixedParentsTests(R8World):
    def damage(self, how: str) -> None:
        path = self.root / PARENTS_NAME
        if how == "truncated":
            path.write_bytes(b"/sys/fs/cgroup/user.sl")
        elif how == "corrupt":
            path.write_bytes(b"\xff\xfe\x00garbage\n/../../etc\n")
        else:
            path.unlink(missing_ok=True)

    def test_absent_truncated_or_corrupt_parents_never_fall_back_to_the_proc_scan(self) -> None:
        for how in ("absent", "truncated", "corrupt"):
            with self.subTest(how):
                parent = self.fake_parent("job-old", "")      # (the unit's location holds an empty ForgeCommand job group)
                self.damage(how)
                found = space_guard_reset.plan(self.root, jobs_dir=self.root, scan=unexaminable, fixed_parents=lambda parent=parent: [parent])
                self.assertIsNone(found["refusal"], found)
                self.assertEqual("cgroup", found["mechanism"])
                self.assertEqual(how, found["parents_file"])
                self.kept_folder(f"job-x-{how}")
                self.assertEqual(0, space_guard_reset.reset(self.root, confirm=True, jobs_dir=self.root, scan=unexaminable, fixed_parents=lambda parent=parent: [parent], **QUIET),
                                 "an unexaminable unrelated same-user process does not block the reset")
                __import__("shutil").rmtree(parent)

    def test_a_live_member_at_the_units_location_still_refuses_with_no_parents_file(self) -> None:
        parent = self.fake_parent("job-live", "4242\n")
        found = space_guard_reset.plan(self.root, jobs_dir=self.root, scan=unexaminable, fixed_parents=lambda: [parent], alive=lambda _known: {})
        self.assertIn("still alive", found["refusal"] or "", "the decision is the job groups'")

    def test_the_fixed_location_is_derived_from_the_unit(self) -> None:
        base = self.root.parent / f"{self.root.name}-cgroot"
        unit = base / "user.slice" / "user-1000.slice" / "user@1000.service" / "app.slice" / "forgecommand-worker-m1.service"
        unit.mkdir(parents=True)
        (base / "user.slice" / "user-1000.slice" / "user@1000.service" / "app.slice" / "other.service").mkdir()
        self.addCleanup(lambda: __import__("shutil").rmtree(base, ignore_errors=True))
        from forgecommand.worker.job_group import unit_parents
        self.assertEqual([unit], unit_parents(1000, root=base))


# ---- S2: an earlier boot's unfinished run without a durable end is held
class EarlierBootTests(R8World):
    def dead_supervisor(self) -> dict[str, Any]:
        return r7.UnrecordedStopTests.dead_supervisor(self)      # type: ignore[arg-type]

    def test_c1_through_a_changed_boot_id_without_a_saved_guard_entry_is_held(self) -> None:
        from forgecommand.worker import runner as runner_module
        self.kept_folder("job-run")      # (the stop's intent was never saved, then the machine lost power: the record does not name it)
        rows = [{"job_id": "job-run", "state": "RUNNING", "note": "", "grant_json": "{}", **dict(self.dead_supervisor(), boot_id="an-earlier-boot")}]
        ledger, guard = self.guard_with(groups=self.cgroups(), ledger_rows=rows)
        self.assertIn("job-run", ledger.reserve("job-new", 1, self.root) or "", "admission closed, naming the job")
        self.assertIn("job-run", guard.held_ids())
        guard.tick()
        self.assertIsNotNone(ledger.reserve("job-new", 1, self.root), "still closed: only the audited reset")
        made: list[Any] = []

        def execution(*args: Any, **_kwargs: Any) -> Any:
            made.append(args)
            raise ValueError("constructed")
        fake = SimpleNamespace(probe_workspace=lambda: None, config=self.runner.config, space_guard=guard, space=guard.ledger, lock=threading.Lock(), jobs={},
                               ledger=SimpleNamespace(query=lambda _sql, *_args: list(rows), transaction=lambda: (_ for _ in ()).throw(AssertionError("no ledger change"))))
        with patch.object(runner_module, "JobExecution", execution):
            runner_module.WorkerRunner.resume_jobs(fake)
        self.assertEqual([], made, "the run is not resumed")

    def test_unrecorded_ends_holds_an_earlier_boot_run_and_not_a_recorded_end(self) -> None:
        run = dict(self.dead_supervisor(), boot_id="an-earlier-boot")
        rows = [{"job_id": "job-a", "state": "RUNNING", "note": "", **run}, {"job_id": "job-b", "state": "FENCED", "note": "lost contact", **dict(run, run_state="EXITED")},
                {"job_id": "job-c", "state": "DONE", "note": "", **run}]
        self.assertEqual(["job-a"], space_guard_module.unrecorded_ends(rows, boot=space_guard_module.boot_id()))


# ---- PX-R8 ruling: the job-level release never deletes a RETAINED folder
class JobLevelReleaseTests(R8World):
    def held_then_reset(self) -> tuple[Any, Any]:
        """A C1 held job (its supervisor gone, its run row still RUNNING, nothing recorded) carried through the audited reset: it comes back as a stopped job, its folder RETAINED."""
        import sqlite3
        self.cgroups()
        self.kept_folder("job-run")
        run = r7.UnrecordedStopTests.dead_supervisor(self)      # type: ignore[arg-type]
        database = self.root / "ledger.sqlite3"
        connection = sqlite3.connect(database)
        connection.executescript("CREATE TABLE jobs (job_id TEXT, state TEXT, note TEXT, runner_id TEXT); CREATE TABLE runtime_runs (runner_id TEXT, state TEXT, pid INTEGER, "
                                 "boot_id TEXT, process_start_ticks TEXT);")
        connection.execute("INSERT INTO jobs VALUES ('job-run','RUNNING','','r1')")
        connection.execute("INSERT INTO runtime_runs VALUES ('r1','RUNNING',?,?,?)", (run["pid"], run["boot_id"], run["process_start_ticks"]))
        connection.commit()
        connection.close()
        rows = [{"job_id": "job-run", "state": "RUNNING", "note": "", "grant_json": "{}", **run}]
        _ledger, held = self.guard_with(groups=self.cgroups(), ledger_rows=rows)
        self.assertIn("job-run", held.held_ids(), "held before the reset")
        self.assertEqual(0, space_guard_reset.reset(self.root, confirm=True, jobs_dir=self.root, ledger_path=database, scan=unexaminable, fixed_parents=lambda: [], **QUIET))
        _ledger, guard = self.guard_with(groups=self.cgroups(), ledger_rows=rows)
        self.assertEqual([], guard.held_ids())
        self.assertIn("job-run", guard.stopped_ids(), "after the reset it comes back as a stopped job")
        return guard, StateStore(self.path()).read(self.root)["kept"]["job-run"]

    def job(self, guard: Any) -> Any:
        from forgecommand.worker.executor import JobExecution
        deleted: list[str] = []
        job = SimpleNamespace(job_id="job-run", state="FENCED", stop_acknowledged=False, pending_acks=set(), _ack_lock=threading.Lock(), release_requested=threading.Event(),
                              stop_requested=threading.Event(), recover_requested=threading.Event(), runner=SimpleNamespace(space_guard=guard), space_released=None,
                              released=False, deleted=deleted, note=lambda *_args: None, cleanup_files=lambda: (deleted.append("job-run"), __import__("shutil").rmtree(self.root / "job-run")))
        job.retained_release_refusal = lambda: JobExecution.retained_release_refusal(job)
        job.apply = lambda commands: JobExecution.apply_commands(job, commands)
        job.release = lambda: JobExecution._release(job)      # noqa: SLF001
        return job

    def test_a_held_job_after_the_reset_refuses_the_job_level_release_until_the_audited_release(self) -> None:
        guard, entry = self.held_then_reset()
        self.assertEqual("retained", entry["phase"])
        job = self.job(guard)
        job.apply([{"command": "release"}])
        self.assertFalse(job.release_requested.is_set(), "the job-level release is refused")
        self.assertNotIn("release", job.pending_acks, "never acknowledged: the controller does not record the folder as released")
        job.release_requested.set()
        job.release()      # (defence in depth: the release path itself keeps a RETAINED folder)
        self.assertEqual([], job.deleted)
        self.assertTrue((self.root / "job-run").is_dir(), "the folder stays")
        refusals = [line for line in self.audit() if line["step"] == "refused"]
        self.assertEqual([("release", "job-release", "job-run")], [(line["action"], line["via"], line["job_id"]) for line in refusals], "the refusal is audited once")
        self.assertIn("space-guard-release", refusals[0]["detail"])
        self.assertIn("release-retained-folder", refusals[0]["detail"])
        words = (guard.report() or {})["words"]
        self.assertIn("job-level release of job job-run", words)
        self.assertIn("REFUSED", words)
        answer = guard.release_retained("job-run", by="admin:operator@admin", via="controller", retention_id=entry["retention_id"], command_id=4110, reason="checked")
        self.assertEqual("released", answer["outcome"], answer)
        self.assertFalse((self.root / "job-run").exists(), "the audited per-folder release deletes it")
        self.assertEqual(["refused", "intent", "released"], [line["step"] for line in self.audit()])
        self.assertIsNone(guard.job_release_refusal("job-run"), "nothing is retained any more")
        job.apply([{"command": "release"}])
        self.assertTrue(job.release_requested.is_set(), "the job-level release now only ends the job's bookkeeping")
        self.assertIn("release", job.pending_acks)
        self.assertNotIn("REFUSED", (guard.report() or {}).get("words", ""))

    def test_an_ordinary_job_release_is_not_refused(self) -> None:
        self.seed(stopped=("job-run",))
        _ledger, guard = self.guard_with()
        job = self.job(guard)
        job.apply([{"command": "release"}])
        self.assertTrue(job.release_requested.is_set())
        job.release()
        self.assertEqual(["job-run"], job.deleted)
        self.assertEqual([], self.audit())
