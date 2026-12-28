"""R72 item 1: a wrong or reused authenticator code on the step-up sheet gets words about the authenticator and this device's clock.

The sign-in page keeps its own refusal word for word, and the counting and the waits are the same for a wrong step-up code as for a wrong sign-in code.
"""
from __future__ import annotations

import http.client
import unittest

from tests import fast_fixtures
from tests.password_world import GOOD
from tests.test_intent_transports import call
from tests.test_step_up import APPROVE, STEP_UP, StepUpWorld

STEP_UP_CODE_WORDS = ("That code was not accepted. Check that your authenticator shows the code for ForgeCommand and that this device's clock is right, "
                      "then try the next code.")
SIGN_IN_WORDS = ("That name and password were not accepted. Check both, and try again. If you have not chosen a password yet, use the one-time setup code an administrator gave you "
                 "(Set up with a code on this page).")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class StepUpCodeWordsTests(StepUpWorld):
    def wrong_code(self, seed: bytes, index: int) -> str:
        live = {self.current_code(seed, offset) for offset in range(-2, 3)}
        candidate = f"{(index * 104729) % 1000000:06d}"
        while candidate in live:
            candidate = f"{(int(candidate) + 1) % 1000000:06d}"
        return candidate

    def step_up_from(self, who: str, ip: str, **body) -> tuple[int, dict, dict]:
        headers = {"Authorization": f"Bearer {self.people[who]}", "X-Forwarded-For": ip}
        return call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", STEP_UP, headers=headers, body={"purpose": APPROVE, "target": "script-skill", **body})

    def test_the_sign_in_words_are_pinned(self) -> None:
        self.assertEqual(SIGN_IN_WORDS, self.service.credentials.refusal_words())
    def test_a_wrong_step_up_code_gets_the_clock_words(self) -> None:
        seed = self.enrol_admin()
        status, _headers, body = self.step_up(self.admin, password=GOOD, code=self.wrong_code(seed, 1))
        self.assertEqual(401, status, body)
        self.assertEqual(STEP_UP_CODE_WORDS, body["message"])

    def test_a_reused_step_up_code_gets_the_clock_words(self) -> None:
        seed = self.enrol_admin()
        code = self.fresh_code(seed)
        self.log_in("Alex", GOOD, code=code)                                            # (the code is spent by a sign-in)
        status, _headers, body = self.step_up(self.admin, password=GOOD, code=code)
        self.assertEqual(401, status, body)
        self.assertEqual(STEP_UP_CODE_WORDS, body["message"])
        code = self.fresh_code(seed)
        self.assertEqual(200, self.step_up(self.admin, password=GOOD, code=code)[0])    # (and one spent by a step-up)
        status, _headers, body = self.step_up(self.admin, password=GOOD, code=code)
        self.assertEqual(401, status, body)
        self.assertEqual(STEP_UP_CODE_WORDS, body["message"])

    def test_a_wrong_step_up_password_keeps_its_own_words(self) -> None:
        seed = self.enrol_admin()
        status, _headers, body = self.step_up(self.admin, password=GOOD + "x", code=self.fresh_code(seed))
        self.assertEqual(401, status, body)
        self.assertEqual("The current password was not accepted. Check it and try again.", body["message"])

    def test_the_sign_in_page_keeps_its_words_for_a_wrong_or_reused_code(self) -> None:
        seed = self.enrol_admin()
        status, _headers, body = self.sign_in("Alex", GOOD, code=self.wrong_code(seed, 2))
        self.assertEqual(401, status, body)
        self.assertEqual(SIGN_IN_WORDS, body["message"])
        code = self.fresh_code(seed)
        self.log_in("Alex", GOOD, code=code)
        self.mono.now += 61.0
        status, _headers, body = self.sign_in("Alex", GOOD, code=code)
        self.assertEqual(401, status, body)
        self.assertEqual(SIGN_IN_WORDS, body["message"])

    def test_wrong_step_up_codes_count_and_wait_as_wrong_sign_in_codes_do(self) -> None:
        self.accounts.create("Robin", "admin", actor="test")
        self.sign_up("Robin", GOOD)
        seeds = {"Alex": self.enrol_admin(), "Robin": self.enrol("Robin", GOOD)}

        def run(send, name: str, ip: str) -> list:
            seen = []
            for attempt in range(1, 7):
                self.mono.now += 61.0                     # (61 s apart: never three within two minutes, so only the streak is seen)
                status, headers, body = send(self.wrong_code(seeds[name], attempt))
                seen.append((status, headers.get("retry-after"), body["message"] if status == 429 else None))
            seen.append(self.service.tracker.waiting_seconds(ip))
            return seen

        stepped = run(lambda code: self.step_up_from(self.admin, "10.62.0.1", password=GOOD, code=code), "Alex", "10.62.0.1")
        signed = run(lambda code: self.sign_in("Robin", GOOD, code=code, ip="10.62.0.2"), "Robin", "10.62.0.2")
        self.assertEqual(signed, stepped)
        self.assertEqual([401] * 4 + [429, 429], [item[0] for item in stepped[:6]])   # (the fifth wrong answer starts the wait, as for a password)
        self.assertGreaterEqual(int(stepped[4][1]), 1)                                  # (a real wait, with the same retry-after as the sign-in page's)


if __name__ == "__main__":
    unittest.main()
