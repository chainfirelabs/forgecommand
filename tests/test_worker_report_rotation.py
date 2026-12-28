"""SOL-MAX H-05 R2c1: the report route delivers a staged client certificate's serial, activates it when the front acknowledges it, and records the activation exactly once.

A real ``MachineAuthority`` (OpenSSL) and real telemetry grants stand behind ``WorkerService.report``.  The acknowledgment (``front_client_serials``) is untrusted evidence that only
chooses the moment: a wrong serial, no grant or no staged file changes nothing and never fails the report.
"""
from __future__ import annotations

import json
import unittest

from forgecommand.errors import ConductorError
from forgecommand.worker_protocol import validate
from tests.test_front_certificate import MACHINE, FrontWorld
from tests.worker_world import good_report


class RotationWorld(FrontWorld):
    def setUp(self) -> None:
        super().setUp()
        self.grant()
        self.active = self.authority.inference_client_credentials(MACHINE).serial        # (issued to the active file on first use; the test clock starts a minute after real time)
        self.staged = self.authority.stage_inference_client(MACHINE).serial

    def send(self, serials: list[str] | None = None, *, who: dict | None = None) -> dict:
        body = good_report()
        if serials is not None:
            body["front_client_serials"] = serials
        return self.service.report(who or self.who, body)

    def events(self, machine: str = MACHINE) -> list[dict]:
        rows = self.db.query("SELECT actor,reason,details_json FROM machine_identity_events WHERE machine_id=? AND json_extract(details_json,'$.event')='INFERENCE_CLIENT_ACTIVATED' ORDER BY event_id", (machine,))
        return [{"actor": row["actor"], "reason": row["reason"], "details": json.loads(row["details_json"])} for row in rows]

    def active_now(self) -> str | None:
        return self.authority.inference_client_serial(MACHINE)


class DeliveryTests(RotationWorld):
    def test_the_reply_names_the_active_and_the_staged_serial(self) -> None:
        answer = self.send()
        self.assertEqual((self.active, self.staged), (answer["inference_client_serial"], answer["inference_client_staged_serial"]))
        self.assertNotEqual(self.active, self.staged)

    def test_no_staged_file_means_no_staged_serial(self) -> None:
        self.authority.activate_inference_client(MACHINE, self.staged)
        self.authority.finish_activation(MACHINE)
        answer = self.send()
        self.assertEqual(self.staged, answer["inference_client_serial"])
        self.assertNotIn("inference_client_staged_serial", answer)

    def test_without_a_grant_no_serial_is_told(self) -> None:
        self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="done")
        answer = self.send([self.staged])
        self.assertTrue(answer["recorded"])
        self.assertNotIn("inference_client_serial", answer)
        self.assertNotIn("inference_client_staged_serial", answer)
        self.assertEqual(self.active, self.active_now(), "no grant: no activation")
        self.assertEqual([], self.events())

    def test_another_machines_serials_are_never_told(self) -> None:
        answer = self.send(who=self.other)
        self.assertNotIn("inference_client_serial", answer)
        self.assertNotIn("inference_client_staged_serial", answer)


class AcknowledgmentTests(RotationWorld):
    def test_an_acknowledged_staged_serial_is_activated_with_one_event(self) -> None:
        answer = self.send([self.active, self.staged])
        self.assertEqual(self.staged, answer["inference_client_serial"])
        self.assertNotIn("inference_client_staged_serial", answer, "the worker re-arms its acknowledgment on any reply naming a staged serial")
        self.assertEqual(self.staged, self.active_now())
        events = self.events()
        self.assertEqual(1, len(events))
        self.assertEqual("controller", events[0]["actor"])
        self.assertEqual("acknowledged by the front", events[0]["reason"])
        self.assertEqual((self.active, self.staged), (events[0]["details"]["old_serial"], events[0]["details"]["new_serial"]))
        self.assertRegex(events[0]["details"]["new_sha256"], r"^[0-9a-f]{64}$")
        self.assertIsNone(self.authority.pending_activation(MACHINE), "the journal is removed once the event exists")
        self.send([self.staged])
        self.assertEqual(1, len(self.events()), "a repeated acknowledgment adds nothing")

    def test_no_acknowledgment_means_no_activation(self) -> None:
        for body in (None, [], [self.active]):
            self.send(body)
        self.assertEqual(self.active, self.active_now())
        self.assertEqual([], self.events())

    def test_a_wrong_serial_activates_nothing(self) -> None:
        answer = self.send(["abc123", "0" + self.staged])
        self.assertEqual(self.active, self.active_now())
        self.assertEqual(self.staged, answer["inference_client_staged_serial"])
        self.assertEqual([], self.events())

    def test_without_a_grant_an_acknowledgment_does_nothing(self) -> None:
        self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="done")
        self.send([self.staged])
        self.assertEqual(self.active, self.active_now())
        self.assertEqual([], self.events())

    def test_a_failing_authority_never_fails_the_report(self) -> None:
        def boom(*_args, **_kwargs):
            raise ConductorError("authority unavailable")
        self.authority.activate_inference_client = boom      # type: ignore[method-assign]
        answer = self.send([self.staged])
        self.assertTrue(answer["recorded"])
        self.assertEqual(self.active, self.active_now())
        self.assertEqual([], self.events())


class JournalTests(RotationWorld):
    def test_an_applied_journal_without_an_event_becomes_exactly_one_event(self) -> None:
        self.authority.activate_inference_client(MACHINE, self.staged)      # (the process died after the rename, before the event)
        self.assertTrue(self.authority.pending_activation(MACHINE).applied)
        for _ in range(3):
            self.send()
        self.assertEqual(1, len(self.events()))
        self.assertIsNone(self.authority.pending_activation(MACHINE))

    def test_the_same_machine_and_new_serial_is_recorded_once(self) -> None:
        self.send([self.staged])
        pending = self.authority.pending_activation(MACHINE)
        self.assertIsNone(pending)
        self.enrollment.record_inference_client_activation(MACHINE, old_serial=self.active, old_sha256=None, new_serial=self.staged, new_sha256="0" * 64, reason="again")
        self.assertEqual(1, len(self.events()), "the same machine and new serial is recorded once")

    def test_a_crash_after_the_event_before_removing_the_journal_adds_nothing(self) -> None:
        self.authority.activate_inference_client(MACHINE, self.staged)
        pending = self.authority.pending_activation(MACHINE)
        self.assertTrue(self.enrollment.record_inference_client_activation(MACHINE, old_serial=pending.old_serial, old_sha256=pending.old_sha256, new_serial=pending.new_serial,
                                                                           new_sha256=pending.new_sha256, reason=pending.reason))
        self.send()
        self.assertEqual(1, len(self.events()))
        self.assertIsNone(self.authority.pending_activation(MACHINE))

    def test_a_journal_that_was_never_applied_is_removed_without_an_event(self) -> None:
        self.authority._write_journal(MACHINE, {"machine_id": MACHINE, "old_serial": self.active, "old_sha256": "1" * 64, "new_serial": self.staged, "new_sha256": "2" * 64,
                                                "reason": "acknowledged by the front", "at": "2026-11-09T00:00:00Z"})
        self.assertFalse(self.authority.pending_activation(MACHINE).applied)
        answer = self.send()
        self.assertIsNone(self.authority.pending_activation(MACHINE))
        self.assertEqual([], self.events())
        self.assertEqual(self.active, answer["inference_client_serial"])
        self.assertEqual(self.staged, answer["inference_client_staged_serial"])

    def test_an_old_journal_is_settled_before_a_new_activation_overwrites_it(self) -> None:
        self.authority.activate_inference_client(MACHINE, self.staged)      # (applied, no event)
        second = self.authority.stage_inference_client(MACHINE).serial
        answer = self.send([second])
        self.assertEqual(second, answer["inference_client_serial"])
        self.assertEqual([self.staged, second], [event["details"]["new_serial"] for event in self.events()])


class SchemaTests(unittest.TestCase):
    def test_the_report_schema_takes_up_to_two_lower_case_serials(self) -> None:
        for serials in ([], ["abc123"], ["abc123", "0" * 40]):
            validate("report", {**good_report(), "front_client_serials": serials})

    def test_the_report_schema_refuses_other_serials(self) -> None:
        for serials in (["a", "b", "c"], ["ABC123"], ["0" * 41], [""], ["xyz"], [1], "abc"):
            with self.subTest(serials=serials), self.assertRaises(Exception):
                validate("report", {**good_report(), "front_client_serials": serials})


if __name__ == "__main__":
    unittest.main()
