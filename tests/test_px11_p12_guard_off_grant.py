"""PX-R9 S4 (ECO-D-157), P12: the admin ACTION endpoint refuses an opt-in GRANT while the machine's latest report is guard-off; a REVOKE is always allowed; a grant is allowed again once a
guard-on report arrives.  The action is called directly (the confirmed change), not only through the disabled button."""

from __future__ import annotations

import unittest

from forgecommand.process_group_optin import GRANTED
from tests.test_px11_r9_process_group_optin import (
    GUARD_OFF,
    MACHINE,
    REVOKE,
    SET,
    OptInWorld,
    fallback,
    setUpModule,  # noqa: F401  (unittest runs the shared setUpModule)
)  # noqa: F401  (the module-level scratch-database setup)


class GuardOffGrantTests(OptInWorld):
    def test_the_action_refuses_a_grant_with_the_guard_off_allows_a_revoke_and_a_grant_once_the_guard_is_on(
        self,
    ) -> None:
        self.report(fallback("no_job_cgroup"))
        self.must(
            "alex-phone", SET, MACHINE, {}
        )  # granted while the guard is on, so there is something to revoke
        self.assertEqual("granted", self.optins.state(MACHINE)["state"])
        self.report(GUARD_OFF)
        self.must(
            "alex-phone", REVOKE, MACHINE, {}
        )  # a revoke is allowed with the guard off
        self.assertEqual("revoked", self.optins.state(MACHINE)["state"])
        before = len(self.rows(GRANTED))
        status, body = self.change(
            "alex-phone", SET, MACHINE, {}
        )  # the confirmed change itself, not the preview
        self.assertEqual((422, "FAILED"), (status, body["outcome"]), body)
        error = body["error"]
        self.assertIn("stop guard off", error["message"])
        self.assertIn("Nothing was changed", error["message"])
        self.assertEqual(
            "revoked", self.optins.state(MACHINE)["state"], "nothing was written"
        )
        self.assertEqual(before, len(self.rows(GRANTED)))
        self.assertIsNotNone(
            self.preview("alex-phone", SET, MACHINE, {})[1]["preview"]["blocked"]
        )
        self.report(fallback("no_job_cgroup"))  # a guard-on report arrives
        self.must("alex-phone", SET, MACHINE, {})
        self.assertEqual("granted", self.optins.state(MACHINE)["state"])


if __name__ == "__main__":
    unittest.main()
