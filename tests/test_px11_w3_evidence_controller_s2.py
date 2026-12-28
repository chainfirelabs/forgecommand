"""PX11-W3 evidence, Sol finding S2: the audit trail is used as a queue with a bounded scan and an expiry, so a forget request can be lost.  Tests only; each reproduced defect is an
``expectedFailure`` asserting the CORRECT behaviour (C7(e): a deletion obligation is never silently dropped).  The clock is injected; no sleeps, no network, no controller port.

(a) 61 pending requests: after newer ones are answered the oldest must still be delivered.
(b) a machine offline for more than 24 hours must still receive its request (or have it explicitly replaced or cancelled).
"""

from __future__ import annotations

import unittest
from datetime import UTC, datetime, timedelta
from typing import Any

from forgecommand.project_forget import COMMAND, ProjectForgets
from tests.test_px11_w3_controller import MACHINE, World, setUpModule  # noqa: F401


def evidence(**facts: Any) -> None:
    print("EVIDENCE " + " ".join(f"{key}={value}" for key, value in facts.items()))


class S2ForgetQueue(World):
    def forgets_at(self, offset: timedelta) -> ProjectForgets:
        return ProjectForgets(
            self.db, clock=lambda: datetime.now(UTC) + offset, project_cache=self.cache
        )

    def test_s2a_with_61_pending_requests_the_oldest_is_still_delivered_once_newer_ones_finish(
        self,
    ) -> None:
        forgets = self.forgets_at(timedelta(0))
        made = [
            forgets.request(
                MACHINE, [f"example/repo-{index:02d}"], requested_by="alex"
            )["command_id"]
            for index in range(61)
        ]
        delivered: list[int] = []
        for _ in range(
            200
        ):  # each round: the answer carries up to a batch, the machine answers them
            batch = forgets.pending_for(MACHINE)
            if not batch:
                break
            delivered.extend(item["command_id"] for item in batch)
            forgets.accept_results(
                MACHINE,
                [
                    {
                        "command_id": item["command_id"],
                        "command": COMMAND,
                        "outcome": "forgotten",
                        "detail": "ok",
                        "forgotten": item["params"]["repository_ids"],
                        "remaining": [],
                    }
                    for item in batch
                ],
            )
        missing = sorted(set(made) - set(delivered))
        evidence(
            requests=len(made),
            delivered=len(set(delivered)),
            never_delivered=len(missing),
            oldest_delivered=made[0] in delivered,
            still_pending_after=len(forgets.pending_for(MACHINE)),
        )
        self.assertEqual(
            [],
            missing,
            "the oldest request(s) were excluded by the newest-60 scan and never delivered",
        )

    def test_s2b_a_request_for_a_machine_offline_past_24_hours_is_still_delivered(
        self,
    ) -> None:
        asked = self.forgets_at(timedelta(0)).request(
            MACHINE, ["example/repo-a"], requested_by="alex"
        )
        later = self.forgets_at(timedelta(hours=25))
        carried = later.pending_for(MACHINE)
        shown = later.recent(MACHINE)[0]["state"]
        evidence(
            offline_hours=25,
            delivered=len(carried),
            state_shown=shown,
            command_id=asked["command_id"],
        )
        self.assertEqual(
            [asked["command_id"]],
            [item["command_id"] for item in carried],
            f"the request silently expired (state shown: {shown}) and was never delivered",
        )


def load_tests(
    loader: unittest.TestLoader, tests: unittest.TestSuite, pattern: str | None
) -> unittest.TestSuite:
    """Only this module's own tests: the inherited fixture class carries the parent module's tests, which are not re-run here."""
    suite = unittest.TestSuite()
    for name in loader.getTestCaseNames(S2ForgetQueue):
        if name.startswith("test_s"):
            suite.addTest(S2ForgetQueue(name))
    return suite


if __name__ == "__main__":
    unittest.main()
