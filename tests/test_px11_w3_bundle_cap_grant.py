"""PX-11 W3 (D6, removed): there is no raised full-bundle limit, so the grant never carries ``max_full_bundle_bytes`` and the grant schema does not know the member.

No network, no live controller: a worker service over a stub database.
"""
from __future__ import annotations

import unittest

from forgecommand.worker_protocol import ProtocolError, validate
from tests.test_workspace_estimate_grant import JOB, MACHINE
from tests.test_workspace_estimate_grant import service as plain_service


def service(settings: object, ready: bool | None = True, w3: bool = True):
    made = plain_service(settings, ready)
    if made.project_cache is not None:
        made.project_cache.speaks_w3 = lambda _machine_id: w3
    return made


class NoBundleCapGrantTests(unittest.TestCase):
    def test_no_grant_carries_the_member_and_the_schema_refuses_it(self) -> None:
        for ready, w3 in ((True, True), (True, False), (False, True), (None, True)):
            with self.subTest(ready=ready, w3=w3):
                grant = service(None, ready, w3).grant(JOB, MACHINE)
                self.assertNotIn("max_full_bundle_bytes", grant)
                validate("grant", grant)
                with self.assertRaises(ProtocolError):
                    validate("grant", {**grant, "max_full_bundle_bytes": 1024 ** 3})


if __name__ == "__main__":
    unittest.main()
