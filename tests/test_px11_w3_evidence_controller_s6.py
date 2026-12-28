"""PX11-W3 evidence, Sol finding S6: the controller accepted a forget result it should refuse.  Each test asserts the CORRECT behaviour (flipped from ``expectedFailure`` by the round-2 repair: delivery is a durable audit row and a contradictory answer is not kept).

(a) a ``forgotten`` result whose ``remaining`` still names a requested repository contradicts itself and must not be recorded as success.
(b) a result for a valid pending command, submitted before any report answer carried that command to the machine, must not be recorded.
Facts are printed on a line starting ``EVIDENCE``.  No sleeps, no network, no controller port.
"""

from __future__ import annotations

import unittest
from typing import Any

from forgecommand.project_forget import COMMAND, RESULT
from tests.test_px11_w3_controller import (
    FOLDER,
    REPO_A,
    REPO_B,
    ForgetTests,
    setUpModule,  # noqa: F401
)


def evidence(**facts: Any) -> None:
    print("EVIDENCE " + " ".join(f"{key}={value}" for key, value in facts.items()))


class S6ForgetResultAcceptance(ForgetTests):
    def test_s6a_a_forgotten_result_that_leaves_a_requested_repository_in_remaining_is_rejected(
        self,
    ) -> None:
        made = self.ask([REPO_A])
        self.report(FOLDER)  # the answer carries the command to the machine
        self.report(
            FOLDER,
            command_results=[
                {
                    "command_id": made["command_id"],
                    "command": COMMAND,
                    "outcome": "forgotten",
                    "detail": "done",
                    "forgotten": [],
                    "remaining": [REPO_A],
                }
            ],
        )
        kept = self.rows(RESULT)
        still_pending = [
            item
            for item in self.report(FOLDER).get("commands", [])
            if item["command"] == COMMAND
        ]
        evidence(
            requested=REPO_A,
            remaining=REPO_A,
            result_rows=len(kept),
            command_resent=len(still_pending),
        )
        self.assertEqual(
            0,
            len(kept),
            "a forgotten result naming a requested repository in remaining was recorded as the machine's answer",
        )

    def test_s6b_a_result_for_a_pending_command_never_delivered_is_rejected(
        self,
    ) -> None:
        made = self.ask([REPO_A, REPO_B])  # no report answer has carried it yet
        self.report(
            FOLDER,
            command_results=[
                {
                    "command_id": made["command_id"],
                    "command": COMMAND,
                    "outcome": "forgotten",
                    "detail": "guessed",
                    "forgotten": [REPO_A, REPO_B],
                    "remaining": [],
                }
            ],
        )
        kept = self.rows(RESULT)
        evidence(command_id=made["command_id"], delivered=False, result_rows=len(kept))
        self.assertEqual(
            0,
            len(kept),
            "a result for a command no answer had carried to the machine was recorded as success",
        )


def load_tests(
    loader: unittest.TestLoader, tests: unittest.TestSuite, pattern: str | None
) -> unittest.TestSuite:
    """Only this module's own tests: the inherited fixture class carries the parent module's tests, which are not re-run here."""
    suite = unittest.TestSuite()
    for name in loader.getTestCaseNames(S6ForgetResultAcceptance):
        if name.startswith("test_s"):
            suite.addTest(S6ForgetResultAcceptance(name))
    return suite


if __name__ == "__main__":
    unittest.main()
