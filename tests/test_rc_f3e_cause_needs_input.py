"""RC-F3e: a mismatch cause counts only for a job that was staged with the matching input.

``folders_mismatch`` counts toward the folders flag only when the stopped job has a ``folders`` row in ``worker_job_inputs``; ``skills_mismatch`` counts toward the skills flag only when it has
a ``skills`` row.  A stop with the cause on a job without that input is recorded as a plain failure: no flag row changes, the staged inputs stay, and the job record is the same as for a
stop with no cause.  Everything goes through the real ``stopped`` route on the fixtures of the RC-F3d and RC-S3b tests.
"""
from __future__ import annotations

import unittest

from forgecommand.pull_adapter import job_directory
from tests import fast_fixtures
from tests.test_project_cache_controller import CacheWorld, MACHINE

DIGEST = "cd" * 32
PROOFS = {"folders_mismatch": "The copy of a shared folder did not match its manifest, so the job was not run.",
          "skills_mismatch": "The skills sent with the job do not match the step's listing, so the job was not run."}
FLAG_TABLES = {"folders_mismatch": "machine_folders_flags", "skills_mismatch": "machine_skills_flags"}
INPUT_NAMES = {"folders_mismatch": "folders", "skills_mismatch": "skills"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class CauseNeedsInputTests(CacheWorld):
    def start(self, commit: int, cause: str, *, staged: bool) -> str:
        job_id = self.stage(self.commits[commit])
        with self.db.transaction() as connection:
            if staged:
                connection.execute("INSERT INTO worker_job_inputs(job_id,name,sha256,bytes,prerequisites_json) VALUES(?,?,?,?,?)", (job_id, INPUT_NAMES[cause], DIGEST, 10, "[]"))
            connection.execute("UPDATE worker_jobs SET state='GRANTED' WHERE job_id=?", (job_id,))
        return job_id

    def stop(self, job_id: str, cause: str | None) -> None:
        body = {"proof": PROOFS["folders_mismatch"], "kind": "failed"}
        if cause is not None:
            body["cause"] = cause
        self.service.stopped(self.tls, job_id, body)

    def flag_rows(self, cause: str) -> list:
        return self.db.query(f"SELECT * FROM {FLAG_TABLES[cause]} WHERE machine_id=?", (MACHINE,))  # noqa: S608  (a fixed table name from the table above)

    def record(self, job_id: str) -> tuple:
        """What the job and its attempt show after the stop, without the job's own name."""
        job = self.db.query("SELECT state,stop_kind,stop_proof FROM worker_jobs WHERE job_id=?", (job_id,))[0]
        attempts = self.db.query("SELECT COUNT(*) AS n FROM worker_jobs WHERE job_id=? AND stop_kind='failed'", (job_id,))[0]["n"]
        return (job["state"], job["stop_kind"], job["stop_proof"], attempts)

    def unstaged_stops_are_plain_failures(self, cause: str) -> None:
        self.report(self.tls, self.inventory([]))
        plain = self.start(2, cause, staged=False)
        self.stop(plain, None)
        expected = self.record(plain)
        first = self.start(0, cause, staged=False)
        second = self.start(1, cause, staged=False)
        for job_id in (first, second):
            self.assertTrue((job_directory(self.runtime, job_id) / "inputs.json").is_file(), "staged before the stop")
            self.assertTrue((job_directory(self.runtime, job_id) / "inputs").is_dir(), "staged before the stop")
            self.stop(job_id, cause)
            self.assertEqual(expected, self.record(job_id), "the stop is recorded as a plain failure")
            self.assertTrue((job_directory(self.runtime, job_id) / "inputs.json").is_file(), "the staged inputs.json stays")
            self.assertTrue((job_directory(self.runtime, job_id) / "inputs").is_dir(), "the staged inputs folder stays")
        self.assertEqual([], self.flag_rows(cause), f"no {FLAG_TABLES[cause]} row is created by a stop on a job without a {INPUT_NAMES[cause]} input")

    def staged_stops_count(self, cause: str) -> None:
        self.report(self.tls, self.inventory([]))
        first = self.start(0, cause, staged=True)
        second = self.start(1, cause, staged=True)
        self.stop(first, cause)
        self.assertEqual((1, 0), tuple(self.flag_rows(cause)[0][key] for key in ("consecutive_failures", "flagged")))
        self.stop(second, cause)
        row = self.flag_rows(cause)[0]
        self.assertEqual((2, 1), (row["consecutive_failures"], row["flagged"]))
        for job_id in (first, second):
            self.assertFalse((job_directory(self.runtime, job_id) / "inputs").exists())
            self.assertFalse((job_directory(self.runtime, job_id) / "inputs.json").exists())

    def test_folders_mismatch_without_a_folders_input_is_a_plain_failure(self) -> None:
        self.unstaged_stops_are_plain_failures("folders_mismatch")

    def test_skills_mismatch_without_a_skills_input_is_a_plain_failure(self) -> None:
        self.unstaged_stops_are_plain_failures("skills_mismatch")

    def test_folders_mismatch_with_a_folders_input_still_counts(self) -> None:
        self.staged_stops_count("folders_mismatch")

    def test_skills_mismatch_with_a_skills_input_still_counts(self) -> None:
        self.staged_stops_count("skills_mismatch")


if __name__ == "__main__":
    unittest.main()
