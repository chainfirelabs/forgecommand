"""RC-F3d (F-22): two folder-copy mismatches in a row on one machine keep shared-folder copies off it.

A worker whose placed copy does not match its manifest stops the step with cause ``folders_mismatch``.  The controller counts these per machine, sets a stored flag at the second one
in a row, resets the count when a step that was sent folders finishes, removes the staged inputs of the stopped job so the retry stages the copy again, and while the flag is set
``receives_folders`` answers False.  Only an administrator clears the flag, with a reason, and that writes one audit row.  The worker side uses the real ``place_folders`` and
``_stop_cause``; the controller side uses the real ``grant`` and ``stopped``.
"""
from __future__ import annotations

import argparse
import hashlib
import inspect
import json
import sqlite3
from contextlib import closing
import tempfile
import threading
import unittest
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import cli, folders_flag, worker_service
from forgecommand import database as database_module
from forgecommand.admin_machines import MACHINE_INTENTS
from forgecommand.pull_adapter import PullAdapter, job_directory
from forgecommand.worker import executor as executor_module
from forgecommand.worker import placement
from forgecommand.worker.executor import JobExecution, JobFailed
from forgecommand.worker_protocol import ProtocolError, validate
from tests import fast_fixtures
from tests.test_machine_admin import MachineWorld
from tests.test_project_cache_controller import CacheWorld, MACHINE as CACHE_MACHINE

CAUSE = "folders_mismatch"
WORDS = "The copy of a shared folder did not match its manifest, so the job was not run."
DIGEST = "cd" * 32
INTENT = "admin.machines.clear_folders_flag"
CLEAR_MACHINE = "example-machine"
REASON = "the disk on the machine was checked and replaced"
OTHER_CODES = ("write-failed", "no-snapshot-root", "storage_not_memory", "system-path", "bad-snapshot", "exclusive-create", "over-limit")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class FoldersFlagTests(CacheWorld):
    def staged(self, commit: int, *, folders: bool = True) -> dict:
        job_id = self.stage(self.commits[commit])
        if folders:
            with self.db.transaction() as connection:
                connection.execute("INSERT INTO worker_job_inputs(job_id,name,sha256,bytes,prerequisites_json) VALUES(?,?,?,?,?)", (job_id, "folders", DIGEST, 10, "[]"))
        return self.db.query("SELECT * FROM worker_jobs WHERE job_id=?", (job_id,))[0]

    def mismatch(self, commit: int = 0) -> dict:
        job = self.staged(commit)
        with self.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='GRANTED' WHERE job_id=?", (job["job_id"],))
        self.service.stopped(self.tls, job["job_id"], {"proof": WORDS, "kind": "failed", "cause": CAUSE})
        return job

    def row(self):
        rows = self.db.query("SELECT * FROM machine_folders_flags WHERE machine_id=?", (CACHE_MACHINE,))
        return rows[0] if rows else None

    def test_the_schema_takes_the_cause_and_the_grant_member(self) -> None:
        validate("stoppedRequest", {"proof": "x", "kind": "failed", "cause": CAUSE})
        with self.assertRaises(ProtocolError):
            validate("stoppedRequest", {"proof": "x", "kind": "failed", "cause": "folders_broken"})
        grant = self.service.grant(self.staged(0), self.tls)
        self.assertIs(True, grant["folders_cause_ok"])
        validate("grant", grant)
        executor_module.validate_grant(grant)
        with self.assertRaises(ProtocolError):
            validate("grant", {**grant, "folders_cause_ok": False})

    def test_a_grant_for_a_job_without_folders_has_no_member(self) -> None:
        self.assertNotIn("folders_cause_ok", self.service.grant(self.staged(2, folders=False), self.tls))

    def test_one_mismatch_keeps_the_machine(self) -> None:
        self.mismatch(0)
        row = self.row()
        self.assertEqual((1, 0), (row["consecutive_failures"], row["flagged"]))
        self.assertFalse(folders_flag.is_flagged(self.db, CACHE_MACHINE))

    def test_two_in_a_row_set_the_flag_with_when_and_why(self) -> None:
        self.mismatch(0)
        self.mismatch(1)
        row = self.row()
        self.assertEqual((2, 1), (row["consecutive_failures"], row["flagged"]))
        self.assertTrue(row["flagged_at"])
        self.assertTrue(row["flag_reason"])
        self.assertIsNone(row["cleared_by"])
        self.assertTrue(folders_flag.is_flagged(self.db, CACHE_MACHINE))

    def test_a_finished_folders_step_sets_the_count_to_zero(self) -> None:
        self.mismatch(0)
        self.assertEqual(1, self.row()["consecutive_failures"])
        with self.db.transaction() as connection:
            folders_flag.record_success(connection, CACHE_MACHINE)
        self.assertEqual(0, self.row()["consecutive_failures"])
        self.mismatch(1)
        self.assertEqual((1, 0), (self.row()["consecutive_failures"], self.row()["flagged"]))

    def test_finish_counts_a_success_for_a_job_that_was_sent_folders(self) -> None:
        source = inspect.getsource(worker_service.WorkerService.finish)
        self.assertIn("folders_flag.record_success", source)
        self.assertIn("name='folders'", source)

    def test_another_cause_or_kind_is_not_counted(self) -> None:
        job = self.staged(0)
        with self.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='GRANTED' WHERE job_id=?", (job["job_id"],))
        self.service.stopped(self.tls, job["job_id"], {"proof": "the agent crashed", "kind": "failed"})
        second = self.staged(1)
        with self.db.transaction() as connection:
            connection.execute("UPDATE worker_jobs SET state='GRANTED' WHERE job_id=?", (second["job_id"],))
        self.service.stopped(self.tls, second["job_id"], {"proof": "cancelled", "kind": "cancel", "cause": CAUSE})
        self.assertIsNone(self.row())

    def test_a_flagged_machine_does_not_receive_folders_and_a_clear_row_does(self) -> None:
        adapter = PullAdapter(self.db, self.runtime, features=lambda machine, job: frozenset({"folders"}), clock=lambda: self.now)
        with patch.object(adapter, "receives_documents", return_value=True):
            self.assertTrue(adapter.receives_folders(CACHE_MACHINE))
            self.mismatch(0)
            self.assertTrue(adapter.receives_folders(CACHE_MACHINE), "one mismatch keeps the machine")
            self.mismatch(1)
            self.assertFalse(adapter.receives_folders(CACHE_MACHINE))
            self.assertFalse(adapter.receives_folders(CACHE_MACHINE, "job-9"))
            self.assertTrue(adapter.receives_folders("another-machine"), "the flag is per machine")
            folders_flag.clear(self.db, CACHE_MACHINE, by="admin", reason=REASON, now="2026-12-01T10:00:00+00:00")
            self.assertTrue(adapter.receives_folders(CACHE_MACHINE), "True after the clear")

    def test_the_restage_removes_inputs_and_inputs_json_of_that_job_only(self) -> None:
        self.report(self.tls, self.inventory([]))
        first = self.stage(self.commits[0])
        second = self.stage(self.commits[1])
        for job_id in (first, second):
            with self.db.transaction() as connection:
                connection.execute("INSERT INTO worker_job_inputs(job_id,name,sha256,bytes,prerequisites_json) VALUES(?,?,?,?,?)", (job_id, "folders", DIGEST, 10, "[]"))
                connection.execute("UPDATE worker_jobs SET state='GRANTED' WHERE job_id=?", (job_id,))
        self.assertTrue((job_directory(self.runtime, first) / "inputs.json").is_file())
        self.service.stopped(self.tls, first, {"proof": WORDS, "kind": "failed", "cause": CAUSE})
        self.assertFalse((job_directory(self.runtime, first) / "inputs").exists())
        self.assertFalse((job_directory(self.runtime, first) / "inputs.json").exists())
        self.assertTrue(Path(job_directory(self.runtime, second) / "inputs.json").is_file())


class WorkerCauseTests(unittest.TestCase):
    """The worker side: which placement failures send ``folders_mismatch``."""

    def job(self, grant: dict, code: str) -> JobExecution:
        job = object.__new__(JobExecution)
        job.job_id = "job-1"
        job.kind = "STEP"
        job.grant = grant
        job.folders_mismatch = False
        job.skills_mismatch = False
        job.identity_refused = False
        job.space_stop = None
        job.stop_requested = threading.Event()
        job.runner = SimpleNamespace(snapshot_roots=[])
        job.config = SimpleNamespace(root=Path("."))
        job.packet = {"directory_snapshots": [{"grant_id": "dg-0123456789abcdef"}]}
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory()))
        job.directory = scratch
        (scratch / "inputs").mkdir()
        (scratch / "inputs" / "folders").write_bytes(b"x")
        with patch.object(executor_module, "place_snapshots", side_effect=placement.PlacementError(code)):
            with self.assertRaises(JobFailed):
                job.place_folders()
        return job

    def cause(self, job: JobExecution) -> str | None:
        return vars(JobExecution)["_stop_cause"](job, "failed", False)

    def test_every_mismatch_code_sends_the_cause_when_the_grant_says_the_controller_takes_it(self) -> None:
        self.assertTrue(placement.MISMATCH_CODES)
        for code in sorted(placement.MISMATCH_CODES):
            with self.subTest(code=code):
                self.assertEqual(CAUSE, self.cause(self.job({"folders_cause_ok": True}, code)))

    def test_no_cause_without_the_grant_member(self) -> None:
        for grant in ({}, {"folders_cause_ok": False}, {"skills_cause_ok": True}):
            with self.subTest(grant=grant):
                self.assertIsNone(self.cause(self.job(grant, "digest-mismatch")))

    def test_a_write_failure_and_the_other_codes_send_no_cause(self) -> None:
        for code in OTHER_CODES:
            with self.subTest(code=code):
                self.assertNotIn(code, placement.MISMATCH_CODES)
                job = self.job({"folders_cause_ok": True}, code)
                self.assertFalse(job.folders_mismatch)
                self.assertIsNone(self.cause(job))


class FolderFlagClearTests(MachineWorld):
    """The administrator's clear, through the same door the Admin page and the CLI use."""

    def setUp(self) -> None:
        super().setUp()
        self.identity = self.enrolled(CLEAR_MACHINE)

    def flag(self) -> None:
        for _ in range(folders_flag.THRESHOLD):
            with self.db.transaction() as connection:
                folders_flag.record_mismatch(connection, CLEAR_MACHINE, "2026-12-01T10:00:00+00:00")
        self.assertTrue(folders_flag.is_flagged(self.db, CLEAR_MACHINE))

    def row(self):
        return self.db.query("SELECT * FROM machine_folders_flags WHERE machine_id=?", (CLEAR_MACHINE,))[0]

    def audit(self) -> list:
        return self.db.query("SELECT * FROM audit_events WHERE event_type=? ORDER BY audit_id", (folders_flag.CLEARED,))

    def test_the_audit_name_and_intent(self) -> None:
        self.assertEqual("FOLDERS_FLAG_CLEARED", folders_flag.CLEARED)
        self.assertIn(INTENT, MACHINE_INTENTS)

    def test_a_non_administrator_is_refused_and_nothing_changes(self) -> None:
        self.flag()
        self.assertEqual(403, self.preview("team-phone", INTENT, CLEAR_MACHINE, {"reason": REASON})[0])
        self.assertTrue(folders_flag.is_flagged(self.db, CLEAR_MACHINE))
        self.assertEqual([], self.audit())

    def test_clearing_writes_the_row_and_the_audit_event(self) -> None:
        self.flag()
        status, shown = self.preview("alex-phone", INTENT, CLEAR_MACHINE, {"reason": REASON})
        self.assertEqual(200, status, shown)
        self.assertEqual([], self.audit(), "a preview writes nothing")
        body = self.must("alex-phone", INTENT, CLEAR_MACHINE, {"reason": REASON})
        self.assertEqual(CLEAR_MACHINE, body["result"]["machine_id"])
        row = self.row()
        self.assertEqual((0, 0, REASON), (row["consecutive_failures"], row["flagged"], row["clear_reason"]))
        self.assertTrue(row["cleared_by"].startswith("alex"), row["cleared_by"])
        audit = self.audit()
        self.assertEqual(1, len(audit))
        self.assertEqual((CLEAR_MACHINE, REASON), tuple(json.loads(audit[0]["details_json"])[key] for key in ("machine_id", "reason")))

    def test_an_unflagged_machine_is_refused_with_no_audit_row(self) -> None:
        status, shown = self.preview("alex-phone", INTENT, CLEAR_MACHINE, {"reason": REASON})
        self.assertEqual(200, status, shown)
        self.assertIn("nothing to clear", shown["preview"]["blocked"])
        self.assertNotEqual(200, self.change("alex-phone", INTENT, CLEAR_MACHINE, {"reason": REASON})[0])
        with self.assertRaises(folders_flag.ClearRefused):
            folders_flag.clear(self.db, CLEAR_MACHINE, by="admin", reason=REASON, now="2026-12-01T10:00:00+00:00")
        self.assertEqual([], self.audit())

    def test_clear_needs_who_and_a_reason(self) -> None:
        self.flag()
        for by, reason in (("", REASON), ("admin", ""), ("admin", "   "), ("admin", "x" * (folders_flag.MAX_REASON + 1))):
            with self.subTest(by=by, reason=reason[:5]):
                with self.assertRaises(folders_flag.ClearRefused):
                    folders_flag.clear(self.db, CLEAR_MACHINE, by=by, reason=reason, now="2026-12-01T10:00:00+00:00")
        for params in ({}, {"reason": ""}, {"reason": "x" * (folders_flag.MAX_REASON + 1)}, {"reason": REASON, "extra": 1}):
            with self.subTest(params=params):
                self.assertEqual(400, self.preview("alex-phone", INTENT, CLEAR_MACHINE, params)[0])
        self.assertTrue(folders_flag.is_flagged(self.db, CLEAR_MACHINE))
        self.assertEqual([], self.audit())

    def test_after_a_clear_the_machine_receives_folders_again(self) -> None:
        adapter = PullAdapter(self.db, self.controller.settings.runtime_dir, features=lambda machine, job: frozenset({"folders"}), clock=lambda: datetime.now(UTC))
        with patch.object(adapter, "receives_documents", return_value=True):
            self.flag()
            self.assertFalse(adapter.receives_folders(CLEAR_MACHINE))
            self.must("alex-phone", INTENT, CLEAR_MACHINE, {"reason": REASON})
            self.assertTrue(adapter.receives_folders(CLEAR_MACHINE))

    def test_the_machine_card_carries_folders_flagged(self) -> None:
        def card() -> dict:
            machines = self.overview("alex-phone")[1]["machines"]["machines"]
            return next(item for item in machines if item["machine_id"] == CLEAR_MACHINE)
        self.assertIs(False, card()["folders_flagged"])
        self.flag()
        self.assertIs(True, card()["folders_flagged"])
        self.must("alex-phone", INTENT, CLEAR_MACHINE, {"reason": REASON})
        self.assertIs(False, card()["folders_flagged"])


class MigrationTests(unittest.TestCase):
    def test_step_99_is_pinned_atomic_and_makes_the_table(self) -> None:
        script = Path(database_module.__file__).parent / "migrations" / "099_machine_folders_flags.sql"
        self.assertEqual(99, database_module.CURRENT_SCHEMA_VERSION)
        self.assertEqual(hashlib.sha256(script.read_bytes()).hexdigest(), database_module.MIGRATION_DIGESTS[99])
        self.assertTrue(database_module.MIGRATION_STEPS[99].atomic)
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "controller.sqlite3"
            database_module.Database(path).migrate()
            with closing(sqlite3.connect(path)) as connection:
                self.assertEqual(99, connection.execute("PRAGMA user_version").fetchone()[0])
                columns = {row[1] for row in connection.execute("PRAGMA table_info(machine_folders_flags)")}
        self.assertTrue({"machine_id", "consecutive_failures", "flagged", "flagged_at", "flag_reason", "cleared_by", "cleared_at", "clear_reason"} <= columns)


class CommandLineTests(unittest.TestCase):
    def test_the_command_parses_and_needs_a_reason(self) -> None:
        parser = cli.build_parser()
        args = parser.parse_args(["machine", "clear-folders-flag", "machine-2", "--reason", REASON])
        self.assertEqual(("clear-folders-flag", "machine-2", REASON), (args.machine_command, args.machine, args.reason))
        with patch("sys.stderr"), self.assertRaises(SystemExit):
            parser.parse_args(["machine", "clear-folders-flag", "machine-2"])

    def test_the_command_sends_the_intent_with_the_reason(self) -> None:
        sent = {}

        def submit(_service, _state_dir, intent, target, params):
            sent.update(intent=intent, target=target, params=params)
            return {"machine_id": target}

        args = argparse.Namespace(machine="machine-2", reason=REASON)
        with patch.object(cli, "_workstation_controller", return_value=(object(), "state", None)), patch.object(cli, "_controller_intents", return_value=(object(), "state")), \
                patch.object(cli, "_submit_local", side_effect=submit), patch.object(cli, "_say") as said:
            self.assertEqual(0, cli._run_machine_clear_folders_flag(args))  # noqa: SLF001
        self.assertEqual({"intent": INTENT, "target": "machine-2", "params": {"reason": REASON}}, sent)
        self.assertIn("machine-2", said.call_args_list[0].args[0])


if __name__ == "__main__":
    unittest.main()
