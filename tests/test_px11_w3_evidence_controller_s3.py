"""PX11-W3 evidence, Sol finding S3: whole-machine access removal queues no ``forget_projects``.  Tests only.

D9: when access is removed the machine must be asked to forget its copies.  A whole-machine removal passes no repository list, so none is queued.  That is harmless only if the machine
can never return without a new cache epoch.  Two paths are examined with the real access authority:
  * REVOKED / REFUSED: ``approve`` requires QUARANTINED, so reapproval without re-enrolment is impossible (a passing test pins that).
  * QUARANTINE of an APPROVED machine: the machine is held, not removed; ``grant_repository`` brings it back to work WITHOUT re-enrolment, with its old cache untouched.  A defect that reproduces
    is an ``expectedFailure`` asserting that an all-project forget is then pending.
"""

from __future__ import annotations

import unittest
from typing import Any

from forgecommand.access_fence import AccessCause
from forgecommand.enrollment import EnrollmentError
from forgecommand.project_forget import REQUESTED
from tests.test_px11_w3_controller import (
    MACHINE,
    REPO_A,
    ForgetTests,
    setUpModule,  # noqa: F401
)


def evidence(**facts: Any) -> None:
    print("EVIDENCE " + " ".join(f"{key}={value}" for key, value in facts.items()))


class S3WholeMachineRemoval(ForgetTests):
    def test_s3_a_revoked_machine_cannot_be_reapproved_without_re_enrolment(
        self,
    ) -> None:
        self.controller.enrollment.access.remove(
            AccessCause.LEFT_APPROVED, MACHINE, actor="alex", reason="t"
        )
        with self.assertRaises(EnrollmentError) as caught:
            self.controller.enrollment.approve(
                MACHINE,
                actor="alex",
                admin=True,
                trust_zone="restricted",
                repositories=[REPO_A],
                concurrency=1,
            )
        evidence(
            path="revoked",
            approve_refused=True,
            requests_pending=len(self.rows(REQUESTED)),
        )
        self.assertIn("cannot be approved now", str(caught.exception))

    def test_s3_quarantine_then_grant_back_without_re_enrolment_has_an_all_project_forget_pending(
        self,
    ) -> None:
        self.controller.enrollment.access.remove(
            AccessCause.QUARANTINE, MACHINE, actor="alex", reason="t"
        )
        granted = self.controller.enrollment.access.grant_repository(
            MACHINE, REPO_A, actor="alex"
        )
        state = self.db.query(
            "SELECT state,authority_epoch FROM machine_identities WHERE machine_id=?",
            (MACHINE,),
        )[0]
        requests = self.rows(REQUESTED)
        pending = self.worker_service.commands.forgets.pending(MACHINE)
        evidence(
            path="quarantine_then_grant",
            grant_back_ok=granted,
            state=state["state"],
            authority_epoch=state["authority_epoch"],
            forget_requests=len(requests),
            forget_pending=len(pending),
        )
        self.assertTrue(
            any(item["repository_ids"] is None for item in pending),
            "the machine came back to work with its old project cache and no all-project forget is pending",
        )


def load_tests(
    loader: unittest.TestLoader, tests: unittest.TestSuite, pattern: str | None
) -> unittest.TestSuite:
    """Only this module's own tests: the inherited fixture class carries the parent module's tests, which are not re-run here."""
    suite = unittest.TestSuite()
    for name in loader.getTestCaseNames(S3WholeMachineRemoval):
        if name.startswith("test_s"):
            suite.addTest(S3WholeMachineRemoval(name))
    return suite


if __name__ == "__main__":
    unittest.main()
