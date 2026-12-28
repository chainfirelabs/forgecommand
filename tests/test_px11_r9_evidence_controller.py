"""FC-PX11-R9-EVIDENCE-CONTROLLER: tests only.  Sol finding S1 (PX11-R9) reproduced against the controller's project cache.

C8 and ECO-D-130: a step whose bundle the machine could not use (an incremental miss, then a full-cache miss) never ran, so none of those outcomes consumes an attempt; only the real
outcome that follows is charged.  The second miss is driven through the real ``ProjectCache.rebase_full`` (which releases the job), and the released job is then reconciled by the real
scheduler.  A defect that reproduces is an ``expectedFailure`` asserting the CORRECT behaviour, so a later repair flips it.  The test prints its measured numbers on a line starting
``EVIDENCE``.  No sleeps, no network, no controller port.
"""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path
from typing import Any

from forgecommand.project_cache import UNCHARGED_ATTEMPT_STATUS, ProjectCache, Refusal
from tests import test_px11_controller_seams as seams
from tests import test_machine_dispatch
from tests.test_machine_dispatch import MachineFixture, setUpModule  # noqa: F401  (the module-level scratch-database setup)


def evidence(**numbers: Any) -> None:
    print("EVIDENCE " + " ".join(f"{key}={value}" for key, value in numbers.items()))


class S1ReleasedMissesUncharged(MachineFixture):
    suspended = test_machine_dispatch.RemoteLifecycleTests.suspended
    absent = seams.UnchargedReleaseTests.absent
    job_row = seams.UnchargedReleaseTests.job_row

    def granted_job(self, generation: int, prerequisites: str) -> str:
        """The job of the latest attempt, GRANTED, with its bundle at ``generation`` (1 = incremental, with prerequisites; 2 = already replaced by the full one)."""
        attempt = self.one("SELECT * FROM attempts ORDER BY rowid DESC LIMIT 1")
        job_id = str(attempt["dispatch_id"])
        raw = sqlite3.connect(self.controller.db.path)
        raw.execute("PRAGMA foreign_keys=OFF")
        try:
            raw.execute(
                "INSERT INTO worker_jobs(job_id,kind,machine_id,task_id,attempt_id,dispatch_id,runner_id,lease_id,state,endpoint_name,base_sha,packet_sha256,offered_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    job_id,
                    "STEP",
                    "remote-one",
                    attempt["task_id"],
                    attempt["attempt_id"],
                    job_id,
                    "runner-" + attempt["attempt_id"],
                    "lease-" + attempt["attempt_id"],
                    "GRANTED",
                    "local-model",
                    "a" * 40,
                    "b" * 64,
                    "2026-01-01T00:00:00+00:00",
                ),
            )
            raw.execute(
                "INSERT INTO worker_job_inputs(job_id,name,sha256,bytes,prerequisites_json,input_generation) VALUES(?,?,?,?,?,?)",
                (job_id, "bundle", "c" * 64, 1024, prerequisites, generation),
            )
            raw.commit()
        finally:
            raw.close()
        return job_id

    def test_s1_released_cache_misses_are_uncharged_and_only_the_real_outcome_is(
        self,
    ) -> None:
        """C8 / ECO-D-130, the whole sequence: incremental miss, full-cache miss (release), its reconcile: none spends an attempt; the real outcome after them does."""
        task_id = self.absent()
        spent_before = seams.attempts_spent(
            self, task_id
        )  # (the step's one attempt is in flight: the fixture counts it until it is reconciled)
        job_id = self.granted_job(1, '["' + "d" * 40 + '"]')
        runtime = Path(tempfile.mkdtemp())
        cache = ProjectCache(
            self.controller.db, runtime, authority_fingerprint=lambda: "f" * 64
        )

        class FullBundles:  # (the pull adapter's bundle builder, reduced to what the replacement needs)
            def build_bundle(
                self,
                repository_id: str,
                base_sha: str,
                built_for: str,
                target: Path,
                prerequisites: Any,
            ) -> tuple[str, int]:
                target.write_bytes(b"full")
                return "e" * 64, 4

        cache.adapter = FullBundles()
        packet = cache.bundle_path(job_id, 1).with_name("packet")
        packet.parent.mkdir(parents=True)
        packet.write_text('{"repository_id": "repo-1"}', encoding="utf-8")
        cache.rebase_full(
            job_id, generation=1, request_id="a" * 32
        )  # the incremental miss: the bundle becomes the full one
        self.assertEqual(2, int(cache.bundle_row(job_id)["input_generation"]))
        self.assertEqual(
            spent_before,
            seams.attempts_spent(self, task_id),
            "the incremental miss spends nothing",
        )
        with self.assertRaises(
            Refusal
        ) as miss:  # the full-cache miss (the machine names generation 2)
            cache.rebase_full(job_id, generation=2, request_id=None)
        self.assertEqual("released", miss.exception.code)
        job = self.one(
            "SELECT state,stop_kind,stop_proof FROM worker_jobs WHERE job_id=?",
            (job_id,),
        )
        self.assertEqual(
            ("STOPPED", "never-accepted"), (job["state"], job["stop_kind"])
        )
        outcome = self.controller.reconcile_runtime()["machine_reconciliation"]
        attempt = self.one(
            "SELECT status FROM attempts WHERE task_id=? ORDER BY rowid DESC LIMIT 1",
            (task_id,),
        )
        spent_after = seams.attempts_spent(self, task_id)
        evidence(
            stalled=len(outcome["stalled"]),
            attempt_status=attempt["status"],
            attempts_spent_before=spent_before,
            attempts_spent_after=spent_after,
        )
        self.assertEqual(
            UNCHARGED_ATTEMPT_STATUS,
            attempt["status"],
            f"the released second miss must be UNCHARGED but is {attempt['status']}: attempts spent {spent_before} -> {spent_after}",
        )
        self.assertEqual(
            0,
            spent_after,
            "no attempt is consumed by the incremental miss, the full-cache miss or the release",
        )
        # the real outcome: the retry runs and is lost for a reason that is not a release of the controller's: it IS charged
        self.assertEqual(1, len(self.controller.apply_due_retries()))
        self.controller.refresh_ready()
        self.controller.dispatch_task(task_id)
        runner = self.one(
            "SELECT runner_id FROM runtime_runs ORDER BY rowid DESC LIMIT 1"
        )["runner_id"]
        self.adapter.runners[("remote-one", runner)].state = "ABSENT"
        self.job_row(
            "STOPPED",
            "never-accepted",
            "no machine took the job in time, so it never ran",
        )
        self.controller.reconcile_runtime()
        self.assertEqual(
            "MISSING_RESULT",
            self.one(
                "SELECT status FROM attempts WHERE task_id=? ORDER BY rowid DESC LIMIT 1",
                (task_id,),
            )["status"],
        )
        self.assertEqual(
            1, seams.attempts_spent(self, task_id), "only the real outcome is charged"
        )


if __name__ == "__main__":
    unittest.main()
