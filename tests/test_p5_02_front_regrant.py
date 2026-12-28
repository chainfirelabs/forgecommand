"""P5-02: after a telemetry grant is revoked and granted again, the model host fetches a new front certificate on its next report.

The controller's report answer lists, under ``front_certificate_accepted``, the sha256 digests of the front certificates it would accept from THIS machine under its CURRENT grant (an empty list
when the record belongs to an earlier grant or there is none), only while the machine has an active grant.  The worker reads the key strictly, and asks for a certificate when the one it keeps
is not listed.  An absent key (an older controller) changes nothing.

* Controller: digests only under the current grant, empty after a revoke and a new grant, absent without a grant, never another machine's, never failing a report.
* Worker: a malformed key is ignored and logged once; a request goes out only when the kept digest is not listed; a request that brought no acceptance is not repeated at once.
* End to end (real ``Enrollment`` and machine authority, ``WorkerService.report`` and worker runner): grant, certificate, revoke, grant again, next report asks, a new certificate is signed under
  the new grant and accepted by the same record check the inference policy makes.
"""
from __future__ import annotations

import time
import unittest

from forgecommand.machine_ca import fingerprint_of
from forgecommand.worker.front_identity import FrontReply, parse_front_reply
from tests.test_front_certificate import ADDRESS, GRANT, MACHINE, OTHER, FrontWorld, make_key, make_request
from tests.test_worker_front_runner import RunnerWorld
from tests.worker_world import good_report

KEY = "front_certificate_accepted"


class ControllerListTests(FrontWorld):
    def accepted(self, request: str | None = None, **keywords) -> list[str] | None:
        return self.report(request, **keywords).get(KEY)

    def test_no_grant_means_no_key(self) -> None:
        answer = self.report()
        self.assertTrue(answer["recorded"])
        self.assertNotIn(KEY, answer)

    def test_a_grant_without_a_recorded_certificate_lists_nothing(self) -> None:
        self.grant()
        self.assertEqual([], self.accepted())

    def test_a_certificate_signed_in_this_answer_is_listed_in_it_and_in_the_next(self) -> None:
        self.grant()
        key = make_key()
        answer = self.report(make_request(key))
        digest = answer["front_certificate"]["sha256"]
        self.assertEqual([digest], answer[KEY])
        self.assertEqual([digest], self.accepted(), "a report without a request lists it too")

    def test_two_kept_certificates_are_listed_sorted(self) -> None:
        self.grant()
        first = self.report(make_request(make_key()))["front_certificate"]["sha256"]
        second = self.report(make_request(make_key()))["front_certificate"]["sha256"]
        self.assertNotEqual(first, second)
        self.assertEqual(sorted([first, second]), self.accepted())

    def test_a_revoked_and_granted_again_machine_lists_nothing_until_a_new_certificate_is_signed(self) -> None:
        self.grant()
        key = make_key()
        old = self.report(make_request(key))["front_certificate"]["sha256"]
        self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="done")
        self.assertNotIn(KEY, self.report(), "no grant: nothing is told")
        self.grant()
        self.assertEqual([], self.accepted(), "the record belongs to the ended grant")
        answer = self.report(make_request(key))
        new = answer["front_certificate"]["sha256"]
        self.assertNotEqual(old, new)
        self.assertEqual([new], answer[KEY])
        self.assertEqual([new], self.accepted())

    def test_the_list_is_the_controllers_own_record_for_the_current_grant(self) -> None:
        grant = self.grant()
        self.report(make_request(make_key()))
        grant_id, _, _, digests = self.digests()
        self.assertEqual(grant["grant_id"], grant_id)
        self.assertEqual(sorted(digests), self.accepted())

    def test_never_another_machines_digests(self) -> None:
        self.grant()
        mine = self.report(make_request(make_key()))["front_certificate"]["sha256"]
        self.assertNotIn(KEY, self.report(who=self.other), "the other machine has no grant")
        self.enrollment.grant_telemetry(OTHER, **GRANT)
        theirs = self.report(who=self.other)
        self.assertEqual([], theirs[KEY], "the other machine's own record is empty, whatever this one holds")
        self.assertEqual([mine], self.accepted())

    def test_an_expired_grant_means_no_key(self) -> None:
        self.grant()
        self.report(make_request(make_key()))
        self.advance(days=GRANT["days"] + 1)
        self.assertNotIn(KEY, self.report())

    def test_a_failure_reading_the_record_never_fails_the_report(self) -> None:
        self.grant()
        for failure in (OSError("gone"), ValueError("odd"), KeyError("x"), TypeError("t")):
            def broken(machine_id, failure=failure):
                raise failure
            self.authority.front_certificate_digests = broken
            answer = self.report()
            self.assertTrue(answer["recorded"], failure)
            self.assertNotIn(KEY, answer, failure)
            del self.authority.front_certificate_digests

    def test_the_grant_item_is_unchanged(self) -> None:
        self.grant()
        answer = self.report()
        self.assertEqual(1, len(answer["grants"]))
        self.assertNotIn(KEY, answer["grants"][0])


class ParseTests(unittest.TestCase):
    A, B = "a" * 64, "0123456789abcdef" * 4

    def test_a_list_of_digests_is_read(self) -> None:
        reply = parse_front_reply({KEY: [self.B, self.A]})
        self.assertEqual(frozenset({self.A, self.B}), reply.accepted)
        self.assertFalse(reply.accepted_malformed)

    def test_an_empty_list_is_a_list(self) -> None:
        reply = parse_front_reply({KEY: []})
        self.assertEqual(frozenset(), reply.accepted)
        self.assertFalse(reply.accepted_malformed)

    def test_an_absent_key_is_not_malformed(self) -> None:
        reply = parse_front_reply({"state": "APPROVED"})
        self.assertEqual((None, False), (reply.accepted, reply.accepted_malformed))
        self.assertEqual(FrontReply(None, None, None), reply)

    def test_anything_else_is_ignored_and_flagged(self) -> None:
        for bad in ("a" * 64, None, 5, {"a": 1}, [5], [self.A.upper()], ["a" * 63], ["a" * 65], [self.A, "zz"], [self.A, None], [[self.A]], [self.A] * 9, ["g" * 64],
                    ["a" * 64 + "\n"], [" " + "a" * 63], True):
            reply = parse_front_reply({KEY: bad})
            self.assertIsNone(reply.accepted, repr(bad)[:60])
            self.assertTrue(reply.accepted_malformed, repr(bad)[:60])

    def test_a_malformed_list_does_not_take_the_other_facts_with_it(self) -> None:
        reply = parse_front_reply({KEY: "bad", "inference_client_serial": "ff", "front_certificate_refused": "Not now."})
        self.assertEqual(("ff", "Not now."), (reply.client_serial, reply.refused))


class WorkerRequestTests(RunnerWorld):
    """The runner with the real controller answer, edited only where a test says so."""

    def listed(self, digests: list[str]):
        self.edit = lambda answer: {**answer, KEY: list(digests)}

    def kept(self) -> str:
        digest = self.runner._front_identity.kept_digest()
        self.assertIsNotNone(digest)
        return digest

    def test_the_kept_digest_is_the_der_digest_the_controller_records(self) -> None:
        self.running()
        pem = self.runner._front_identity.certificate_path.read_text(encoding="ascii")
        self.assertEqual(fingerprint_of(pem), self.kept())
        self.assertIn(self.kept(), self.digests()[3])

    def test_a_listed_certificate_is_not_asked_for_again(self) -> None:
        self.running()
        self.assertEqual([self.kept()], self.service.report(self.who, good_report())[KEY])
        for _ in range(3):
            self.assertNotIn("front_certificate_request", self.report())
        self.assertEqual({self.kept()}, set(self.runner._front_accepted))

    def test_a_certificate_that_is_not_listed_is_asked_for_on_the_next_report(self) -> None:
        self.running()
        self.listed(["0" * 64])
        self.assertNotIn("front_certificate_request", self.report(), "the reply that says so is the first to be seen")
        self.assertEqual(frozenset({"0" * 64}), self.runner._front_accepted)
        self.assertEqual(ADDRESS, self.report()["front_certificate_request"]["address"])

    def test_an_empty_list_is_asked_about_too(self) -> None:
        self.running()
        self.listed([])
        self.report()
        self.assertIn("front_certificate_request", self.report())

    def test_an_absent_key_changes_nothing(self) -> None:
        self.running()
        self.edit = lambda answer: {key: value for key, value in answer.items() if key != KEY}
        for _ in range(3):
            self.assertNotIn("front_certificate_request", self.report())
        self.assertIsNone(self.runner._front_accepted)

    def test_a_malformed_key_is_ignored_and_said_once(self) -> None:
        self.running()
        self.edit = lambda answer: {**answer, KEY: "not a list"}
        with self.assertLogs("forgecommand.worker", "ERROR") as logged:
            for _ in range(3):
                self.assertNotIn("front_certificate_request", self.report())
        self.assertEqual(1, "".join(logged.output).count("list of accepted front certificates was not understood"))
        self.assertIsNone(self.runner._front_accepted)

    def test_a_good_list_after_a_malformed_one_is_used(self) -> None:
        self.running()
        self.edit = lambda answer: {**answer, KEY: ["x"]}
        with self.assertLogs("forgecommand.worker", "ERROR"):
            self.report()
        self.listed(["0" * 64])
        self.report()
        self.assertIn("front_certificate_request", self.report())

    def test_a_request_that_brought_no_acceptance_is_not_repeated_at_once(self) -> None:
        self.running()
        self.listed(["0" * 64])
        self.report()
        self.assertIn("front_certificate_request", self.report())
        for _ in range(3):
            self.assertNotIn("front_certificate_request", self.report(), "one request, then a wait")
        self.runner._front_regrant_asked = time.monotonic() - 301
        self.assertIn("front_certificate_request", self.report())

    def test_the_wait_ends_when_the_certificate_is_listed(self) -> None:
        self.running()
        self.listed(["0" * 64])
        self.report()
        self.report()
        self.assertIsNotNone(self.runner._front_regrant_asked)
        self.listed([self.kept()])
        self.report()
        self.report()
        self.assertIsNone(self.runner._front_regrant_asked)

    def test_nothing_is_asked_without_a_grant_the_last_reply_showed(self) -> None:
        self.listed(["0" * 64])
        self.assertNotIn("front_certificate_request", self.report(), "no reply has shown a grant yet")

    def test_an_unreachable_controller_keeps_the_last_list(self) -> None:
        self.running()
        self.listed(["0" * 64])
        self.report()
        self.unreachable = True
        self.report()
        self.assertEqual(frozenset({"0" * 64}), self.runner._front_accepted)


class EndToEndTests(RunnerWorld):
    def accepts(self, digest: str) -> bool:
        """The record check inference_policy makes on a front's certificate: this grant's id, this address and port, a digest in the list."""
        recorded = self.digests()
        grant = self.enrollment.active_telemetry_grant(MACHINE)
        return grant is not None and recorded is not None and recorded[0] == grant["grant_id"] and digest in recorded[3]

    def kept(self) -> str:
        return self.runner._front_identity.kept_digest()

    def test_a_certificate_signed_under_the_first_grant_is_replaced_after_a_new_grant(self) -> None:
        self.running()
        first = self.kept()
        self.assertTrue(self.accepts(first))
        first_grant = self.enrollment.active_telemetry_grant(MACHINE)["grant_id"]
        self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="done")
        second_grant = self.grant()["grant_id"]
        self.assertNotEqual(first_grant, second_grant)
        self.assertFalse(self.accepts(first), "the controller refuses the front's certificate now")

        shown = self.report()
        self.assertNotIn("front_certificate_request", shown, "the reply that says the certificate is not accepted comes first")
        self.assertEqual([], self.service.report(self.who, good_report())[KEY])
        asking = self.report()
        self.assertIn("front_certificate_request", asking)
        second = self.kept()
        self.assertNotEqual(first, second, "a new certificate was signed and kept")
        self.assertTrue(self.accepts(second))
        self.assertFalse(self.accepts(first))
        self.assertEqual(second_grant, self.digests()[0])
        self.assertEqual({second}, set(self.digests()[3]), "the new grant started the record again")

        for _ in range(2):
            self.assertNotIn("front_certificate_request", self.report(), "the next answers list it: no loop")
        self.assertIsNotNone(self.front)
        self.assertIn("reload", self.front.calls, "the running front loaded the new certificate")

    def test_the_same_with_a_report_between_the_revoke_and_the_new_grant(self) -> None:
        self.running()
        first = self.kept()
        self.enrollment.revoke_telemetry(MACHINE, actor="admin", admin=True, reason="done")
        self.assertNotIn(KEY, self.report(), "no grant: no list, the front closes")
        self.assertIsNone(self.front)
        self.grant()
        self.report()
        self.assertFalse(self.accepts(first))
        self.assertIn("front_certificate_request", self.report())
        second = self.kept()
        self.assertNotEqual(first, second)
        self.assertTrue(self.accepts(second))
        self.report()
        self.assertIsNotNone(self.front, "the front is back with the new certificate")


if __name__ == "__main__":
    unittest.main()
