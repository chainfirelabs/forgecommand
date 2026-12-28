"""P12-F1 (ECO-D-168 fallback F1): in this release the controller never grants the process-group opt-in.

``process_group_optin.GRANT_AVAILABLE`` is False by default and is a test seam only.  These tests leave it at its default (the shared OptInWorld turns it on for the grant machinery tests;
here it is put back to False): the set intent is refused through the action endpoint with nothing written, the preview is blocked with the same words, a GRANTED audit row that is
there anyway is never sent, the card shows the words and no working control, and a revoke still works and is still sent.
"""

from __future__ import annotations

import unittest
from unittest import mock

from forgecommand import process_group_optin
from forgecommand.process_group_optin import GRANT_UNAVAILABLE_WORDS, GRANTED, REVOKED
from tests.test_px11_r9_process_group_optin import (
    GUARD_OFF,
    MACHINE,
    REVOKE,
    SET,
    OptInWorld,
    fallback,
    setUpModule,  # noqa: F401  (unittest runs the shared setUpModule)
)  # noqa: F401  (the module-level scratch-database setup)


class GrantNeverAvailableTests(OptInWorld):
    def setUp(self) -> None:
        super().setUp()
        seam = mock.patch.object(process_group_optin, "GRANT_AVAILABLE", False)
        seam.start()
        self.addCleanup(seam.stop)

    def forged_grant(self) -> dict:
        wire = {
            "version": 1,
            "machine_id": MACHINE,
            "key_fingerprint": self.key(),
            "revision": 1,
            "state": "granted",
            "issued_at": 1,
            "by": "test",
        }
        self.forge(GRANTED, wire)
        return wire

    def test_the_shipped_default_is_the_literal_false(self) -> None:
        import ast
        import inspect

        tree = ast.parse(inspect.getsource(process_group_optin))
        values = [
            node.value
            for node in tree.body
            if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "GRANT_AVAILABLE" for t in node.targets)
        ]
        self.assertEqual(1, len(values))
        self.assertIsInstance(values[0], ast.Constant)
        self.assertIs(False, values[0].value)

    def test_the_action_refuses_the_set_intent_with_nothing_written(self) -> None:
        for guard in (fallback("no_job_cgroup"), GUARD_OFF):
            self.report(guard)
            status, body = self.change("alex-phone", SET, MACHINE, {})
            self.assertEqual((422, "FAILED"), (status, body["outcome"]), body)
            self.assertIn(GRANT_UNAVAILABLE_WORDS, body["error"]["message"])
            self.assertEqual([], self.rows(GRANTED, REVOKED), "no audit row")
            self.assertEqual("none", self.optins.state(MACHINE)["state"])

    def test_the_preview_is_blocked_with_the_same_words(self) -> None:
        self.report(fallback("no_job_cgroup"))
        status, shown = self.preview("alex-phone", SET, MACHINE, {})
        self.assertEqual(200, status, shown)
        self.assertEqual(GRANT_UNAVAILABLE_WORDS, shown["preview"]["blocked"])
        self.assertEqual([], self.rows(GRANTED, REVOKED), "a preview writes nothing")

    def test_a_granted_row_is_never_sent_with_the_guard_on_or_off(self) -> None:
        self.forged_grant()
        self.assertEqual(
            1, len(self.rows(GRANTED)), "the row is in the audit table (inserted directly)"
        )
        for guard in (fallback("no_job_cgroup"), GUARD_OFF):
            self.assertIsNone(self.report(guard)["process_group_optin"], "/worker/report")
            self.assertIsNone(
                self.worker_service.offer(self.session(), {"free_slots": 0})[
                    "process_group_optin"
                ],
                "/worker/next",
            )
        self.assertIsNone(self.optins.wire(MACHINE))
        self.assertIsNone(self.optins.wire(MACHINE, report=GUARD_OFF))

    def test_a_revoke_still_works_and_is_still_sent(self) -> None:
        self.forged_grant()
        self.report(GUARD_OFF)
        body = self.must("alex-phone", REVOKE, MACHINE, {"reason": "done"})
        self.assertEqual("revoked", body["result"]["state"])
        self.assertEqual(1, len(self.rows(REVOKED)))
        for guard in (fallback("no_job_cgroup"), GUARD_OFF):
            self.assertEqual("revoked", self.report(guard)["process_group_optin"]["state"])
        self.assertEqual(
            "revoked",
            self.worker_service.offer(self.session(), {"free_slots": 0})["process_group_optin"]["state"],
        )

    def test_the_card_shows_the_words_and_no_enabled_control(self) -> None:
        for guard in (fallback("no_job_cgroup"), fallback("no_cgroup_namespace"), GUARD_OFF):
            self.report(guard)
            shown = self.card()["process_group_optin"]
            self.assertFalse(shown["control"])
            self.assertEqual(GRANT_UNAVAILABLE_WORDS, shown["control_words"])


if __name__ == "__main__":
    unittest.main()
