"""SOL-MAX H-05 slice h05d2b1: the controller's report answer tells a model host the serial of the controller's current client certificate for THAT host.

The serial is told only while the machine has an active telemetry grant, is never another machine's, is absent when there is none to tell, and never fails a report.
"""
from __future__ import annotations

import re
import unittest

from forgecommand.machine_ca import MachineAuthorityError

from tests.test_front_certificate import GRANT, MACHINE, OTHER, FrontWorld
from tests.worker_world import good_report


class ClientSerialTests(FrontWorld):
    def serial(self, who=None):
        return (self.service.report(who or self.who, good_report())).get("inference_client_serial")

    def test_the_serial_is_told_while_the_machine_has_an_active_grant(self) -> None:
        self.grant()
        issued = self.authority.inference_client_credentials(MACHINE)
        told = self.serial()
        self.assertEqual(issued.serial, told)
        self.assertRegex(told, r"^[0-9a-f]{1,40}$")
        self.assertEqual(told, self.authority.inference_client_serial(MACHINE))

    def test_no_grant_means_no_key(self) -> None:
        self.authority.inference_client_credentials(MACHINE)
        answer = self.service.report(self.who, good_report())
        self.assertTrue(answer["recorded"])
        self.assertNotIn("inference_client_serial", answer)

    def test_an_ended_or_expired_grant_means_no_key(self) -> None:
        self.grant()
        self.authority.inference_client_credentials(MACHINE)
        self.assertIsNotNone(self.serial())
        self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="done")
        self.assertIsNone(self.serial())
        self.grant()
        self.assertIsNotNone(self.serial())
        self.advance(days=GRANT["days"] + 1)
        self.assertIsNone(self.serial())

    def test_a_grant_without_a_certificate_yet_has_no_key(self) -> None:
        self.grant()
        self.assertIsNone(self.serial())
        self.authority.inference_client_credentials(MACHINE)
        self.assertIsNotNone(self.serial())

    def test_never_another_machines_serial(self) -> None:
        mine = self.authority.inference_client_credentials(MACHINE).serial
        theirs = self.authority.inference_client_credentials(OTHER).serial
        self.assertNotEqual(mine, theirs)
        self.grant()
        self.assertEqual(mine, self.serial())
        self.assertIsNone(self.serial(self.other), "the other machine has no grant of its own")
        self.enrollment.grant_telemetry(OTHER, **GRANT)
        self.assertEqual(theirs, self.serial(self.other))
        self.assertEqual(mine, self.serial())

    def test_a_renewed_certificate_is_staged_and_told_as_the_new_serial_only_once_activated(self) -> None:
        self.grant()
        before = self.authority.inference_client_credentials(MACHINE).serial
        self.assertEqual(before, self.serial())
        staged = self.authority.stage_inference_client(MACHINE).serial        # (the lazy path stages the same way once the renew time comes; the test clock cannot age a real certificate)
        self.assertNotEqual(before, staged)
        self.assertEqual(staged, self.authority.inference_client_staged_serial(MACHINE))
        self.assertEqual(before, self.authority.inference_client_credentials(MACHINE).serial, "a staged renewal does not change the active certificate")
        self.assertEqual(before, self.serial(), "the serial told is still the active one")
        self.authority.activate_inference_client(MACHINE, staged)
        self.assertEqual(staged, self.serial())

    def test_the_answer_works_without_a_server_configuration(self) -> None:
        self.grant()
        self.authority.inference_client_credentials(MACHINE)
        self.assertIsNotNone(self.serial(), "the serial needs the grant and the certificate, not the endpoint settings")
        service = self.make_service(None)
        self.assertEqual(self.authority.inference_client_serial(MACHINE), service.report(self.who, good_report()).get("inference_client_serial"))

    def test_a_failure_reading_the_serial_never_fails_the_report(self) -> None:
        self.grant()
        for failure in (MachineAuthorityError("no"), OSError("gone"), ValueError("odd"), KeyError("x")):
            def broken(machine_id, failure=failure):
                raise failure
            self.authority.inference_client_serial = broken
            answer = self.service.report(self.who, good_report())
            self.assertTrue(answer["recorded"], failure)
            self.assertNotIn("inference_client_serial", answer, failure)
            del self.authority.inference_client_serial

    def test_the_serial_is_lower_case_hex_without_a_prefix(self) -> None:
        self.grant()
        self.authority.inference_client_credentials(MACHINE)
        self.assertIsNotNone(re.fullmatch(r"[0-9a-f]+", self.serial()))


if __name__ == "__main__":
    unittest.main()
