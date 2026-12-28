"""RC-prereq: cause ``prerequisite`` releases a failed accepted step without charge only when the controller can tell the cause is real.

Two senders are real: a job staged with bundle prerequisites, and the worker's identity refusal (no bundle prerequisites; the machine's latest report shows a cgroup fallback and no
process-group opt-in is in effect).  Any other stop with the cause is charged like any failure.  Everything goes through the real ``stopped`` route on the RC-F3e fixtures.
"""
from __future__ import annotations

import json
import unittest
from unittest import mock

from forgecommand import process_group_optin
from forgecommand.process_group_optin import ProcessGroupOptIns
from forgecommand.project_cache import UNCHARGED_PREFIX
from tests import fast_fixtures
from tests.test_project_cache_controller import CacheWorld, MACHINE
from tests.worker_world import good_report

PROOF = "A prerequisite of the job could not be met, so the job was not run."


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def space_guard(reason: str | None, optin: dict | None = None) -> dict:
    """A worker's space guard report: no fallback (an unknown limit) when ``reason`` is None, otherwise the cgroup fallback with that reason."""
    if reason is None:
        bound: dict = {"qualified": False, "reason": "limits_unknown", "cpus": None, "memory_bytes": None}
    else:
        bound = {"qualified": False, "reason": reason, "cpus": 4, "memory_bytes": 8 << 30, "remediation": "run the worker's setup again on this machine"}
    body: dict = {"version": 1, "state": "ok", "words": "The space guard is clear.", "signal_bound": bound}
    if optin is not None:
        body["process_group_optin"] = optin
    return body


class PrerequisiteCauseTests(CacheWorld):
    def post_report(self, guard: dict) -> None:
        self.service.report(self.tls, {**good_report(), "project_cache": self.inventory([]), "space_guard": guard})
        self.assertIsNotNone(self.cache.space_report(MACHINE), "the report was kept")

    def accepted_job(self, *, incremental: bool) -> str:
        """An ACCEPTED step whose bundle was cut against the machine's cache (incremental: prerequisites staged) or is a full one (none)."""
        if incremental:
            self.ship_and_report(self.commits[0])
        job_id = self.stage(self.commits[2])
        staged = json.loads(self.db.query("SELECT prerequisites_json FROM worker_job_inputs WHERE job_id=? AND name='bundle'", (job_id,))[0][0])
        self.assertEqual(incremental, bool(staged), "the bundle is staged as the test needs it")
        self.report(self.tls, self.inventory([self.commits[0]] if incremental else []))
        self.assertEqual(job_id, self.service.offer(self.tls, {"free_slots": 1})["job"]["job_id"])
        self.service.accept(self.tls, job_id, {"inputs_verified": True})
        self.assertEqual("ACCEPTED", self.db.query("SELECT state FROM worker_jobs WHERE job_id=?", (job_id,))[0][0])
        return job_id

    def stop_with_cause(self, job_id: str) -> dict:
        self.service.stopped(self.tls, job_id, {"proof": PROOF, "kind": "failed", "cause": "prerequisite"})
        return self.db.query("SELECT state,stop_kind,stop_proof FROM worker_jobs WHERE job_id=?", (job_id,))[0]

    def test_a_job_with_staged_prerequisites_is_released_without_charge(self) -> None:
        job_id = self.accepted_job(incremental=True)
        self.post_report(space_guard(None))
        row = self.stop_with_cause(job_id)
        self.assertEqual(("STOPPED", "failed"), (row["state"], row["stop_kind"]))
        self.assertTrue(row["stop_proof"].startswith(UNCHARGED_PREFIX), row["stop_proof"])

    def test_a_job_without_prerequisites_on_a_machine_with_no_fallback_is_charged(self) -> None:
        job_id = self.accepted_job(incremental=False)
        self.post_report(space_guard(None))
        row = self.stop_with_cause(job_id)
        self.assertEqual(("STOPPED", "failed"), (row["state"], row["stop_kind"]))
        self.assertFalse(row["stop_proof"].startswith(UNCHARGED_PREFIX), "a claim with nothing staged and no fallback is charged like any failure")
        self.assertEqual(PROOF, row["stop_proof"])

    def test_an_identity_refusal_with_a_fallback_and_no_opt_in_stays_uncharged(self) -> None:
        job_id = self.accepted_job(incremental=False)
        self.post_report(space_guard("no_job_cgroup"))
        row = self.stop_with_cause(job_id)
        self.assertEqual(("STOPPED", "failed"), (row["state"], row["stop_kind"]))
        self.assertTrue(row["stop_proof"].startswith(UNCHARGED_PREFIX), row["stop_proof"])

    def test_a_fallback_with_the_opt_in_in_effect_is_charged(self) -> None:
        with mock.patch.object(process_group_optin, "GRANT_AVAILABLE", True):
            job_id = self.accepted_job(incremental=False)
            granted = ProcessGroupOptIns(self.db).change(MACHINE, grant=True, by="admin", reason="example")
            self.post_report(space_guard("no_job_cgroup", {"state": "active", "revision": granted["revision"], "qualified": False}))
            shown = ProcessGroupOptIns(self.db).shown(MACHINE, self.cache.space_report(MACHINE))
            self.assertTrue(shown["in_effect"], "the opt-in is granted and the worker reports it active")
            row = self.stop_with_cause(job_id)
        self.assertFalse(row["stop_proof"].startswith(UNCHARGED_PREFIX), "with the opt-in in effect an identity refusal cannot happen, so the claim is charged")


if __name__ == "__main__":
    unittest.main()
