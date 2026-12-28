"""RC-S4b: every session kind can send the skills_mismatch cause, so two in a row set the flag.

A worker sends the cause only to a controller that says it takes it.  Before this change that was the estimate grant member, which only a session ready for the project cache gets.  The
grant now carries its own member, ``skills_cause_ok``, for any job that was staged with skills, whatever the session kind.  The worker side here is the real ``_stop_cause``; the
controller side is the real ``grant`` and ``stopped``.
"""
from __future__ import annotations

import threading
import unittest
from types import SimpleNamespace

from forgecommand import skills_flag
from forgecommand.worker import executor as executor_module
from forgecommand.worker.executor import JobExecution
from forgecommand.worker_protocol import validate
from tests.test_machine_dispatch import setUpModule  # noqa: F401  (the module-level scratch-database setup)
from tests.test_project_cache_controller import CacheWorld, MACHINE

CAUSE = "skills_mismatch"
WORDS = "The skills sent with the job do not match the step's listing, so the job was not run."
DIGEST = "ab" * 32


def worker_cause(grant: dict) -> str | None:
    """What the real ``_stop_cause`` answers for a failed step whose skills could not be placed, on a worker that holds this grant."""
    stand_in = SimpleNamespace(stop_requested=threading.Event(), space_stop=None, kind="STEP", skills_mismatch=True, folders_mismatch=False, grant=grant, identity_refused=False, runner=None)
    methods = vars(JobExecution)      # (looked up by name, so the test reads the two private methods without a private-member access)
    vars(stand_in)["_controller_takes_cause"] = lambda: methods["_controller_takes_cause"](stand_in)
    return methods["_stop_cause"](stand_in, "failed", False)


class SkillsCauseTests(CacheWorld):
    def staged(self, commit: int, *, skills: bool = True) -> object:
        job_id = self.stage(self.commits[commit])
        if skills:
            with self.db.transaction() as connection:
                connection.execute("INSERT INTO worker_job_inputs(job_id,name,sha256,bytes,prerequisites_json) VALUES(?,?,?,?,?)", (job_id, "skills", DIGEST, 10, "[]"))
        return self.db.query("SELECT * FROM worker_jobs WHERE job_id=?", (job_id,))[0]

    def two_in_a_row(self, machine: dict | None) -> None:
        """Two skill steps; each worker answer comes from the real grant and the real ``_stop_cause``; the notice goes to the real ``stopped``."""
        for commit in (0, 1):
            job = self.staged(commit)
            grant = self.service.grant(job, machine)
            cause = worker_cause(grant)
            self.assertEqual(CAUSE, cause, "the worker sends the cause for this grant")
            with self.db.transaction() as connection:
                connection.execute("UPDATE worker_jobs SET state='GRANTED' WHERE job_id=?", (job["job_id"],))
            self.service.stopped(self.tls, job["job_id"], {"proof": WORDS, "kind": "failed", "cause": cause})
        row = self.db.query("SELECT consecutive_failures,flagged FROM machine_skills_flags WHERE machine_id=?", (MACHINE,))[0]
        self.assertEqual((2, 1), (row["consecutive_failures"], row["flagged"]))
        self.assertTrue(skills_flag.is_flagged(self.db, MACHINE))

    def test_ssh_session_flags_after_two_mismatches(self) -> None:
        self.two_in_a_row(self.ssh)

    def test_pull_machine_without_a_cache_flags_after_two_mismatches(self) -> None:
        job = self.staged(0)
        self.assertNotIn(executor_module.ESTIMATE_GRANT_FIELD, self.service.grant(job, self.tls), "no cache report, so no estimate member")
        self.two_in_a_row(self.tls)

    def test_pull_machine_with_a_cache_flags_after_two_mismatches(self) -> None:
        self.report(self.tls, self.inventory([]))
        self.two_in_a_row(self.tls)

    def test_pod_grant_flags_after_two_mismatches(self) -> None:
        self.two_in_a_row(None)

    def test_a_grant_for_a_job_without_skills_has_no_member(self) -> None:
        for machine in (None, self.ssh, self.tls):
            self.assertNotIn("skills_cause_ok", self.service.grant(self.staged(2, skills=False), machine))

    def test_the_member_is_valid_in_the_schema_and_in_validate_grant(self) -> None:
        grant = self.service.grant(self.staged(0), self.ssh)
        self.assertIs(True, grant["skills_cause_ok"])
        validate("grant", grant)
        executor_module.validate_grant(grant)

    def test_a_grant_with_neither_member_sends_no_cause(self) -> None:
        grant = self.service.grant(self.staged(2, skills=False), self.ssh)
        self.assertNotIn(executor_module.ESTIMATE_GRANT_FIELD, grant)
        self.assertIsNone(worker_cause(grant))

    def test_the_estimate_member_still_takes_the_cause(self) -> None:
        self.assertEqual(CAUSE, worker_cause({executor_module.ESTIMATE_GRANT_FIELD: 2147483648}))


if __name__ == "__main__":
    unittest.main()
