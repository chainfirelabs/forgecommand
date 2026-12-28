"""M6-AUTH (ECO-D-188, option A): starting an admin session on the signed-in listener needs a fresh step-up proof (password or authenticator code), spent once, bound to this session.
Most changes inside the session are not asked again (D-028).  An account with neither factor is told what it can do instead."""
from __future__ import annotations

import os

from forgecommand import step_up as step_up_module
from tests import fast_fixtures
from tests.password_world import GOOD, PasswordWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class SessionStartStepUpTests(PasswordWorld):
    def raw_start(self, device: str, params: dict | None = None) -> tuple[int, dict]:
        status, _h, reading = self.get("/api/v1/intents/precondition?type=admin.session.start&target=session", self.people[device])
        self.assertEqual(200, status, reading)
        envelope = self.service.new_envelope("admin.session.start", "session", params or {}, idempotency_key="ui-" + os.urandom(8).hex(), precondition_digest=reading["precondition_digest"])
        status, _h, body = self.post(envelope, self.people[device])
        return status, body

    def test_starting_without_a_step_up_is_refused(self) -> None:
        device = self.use(self.sign_up("Alex"))
        status, body = self.raw_start(device)
        self.assertEqual((422, "FAILED"), (status, body.get("outcome")), body)      # (refused by the change itself, as a confirmation without its proof is)
        self.assertIn("password or authenticator code", body["error"]["message"])
        self.assertEqual(403, self.overview(device)[0])      # no session was started

    def test_starting_with_a_step_up_starts_the_session_and_changes_are_not_asked_again(self) -> None:
        answer = self.sign_up("Alex")
        device = self.use(answer)
        status, _h, proved = self.post_json(step_up_module.PATH, {"purpose": "admin.session.start", "target": "session", "password": GOOD}, **self.bearer(answer["session"]))
        self.assertEqual(200, status, proved)
        status, body = self.raw_start(device, {"step_up": proved["step_up"]["proof"]})
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(200, self.overview(device)[0])
        self.must(device, "admin.account.create", "account", {"name": "Robin", "role": "operator"})      # D-028: a change in the session needs no second proof
        again = self.raw_start(device, {"step_up": proved["step_up"]["proof"]})      # the proof works once
        self.assertNotEqual((200, "SUCCEEDED"), (again[0], again[1].get("outcome")))

    def test_an_account_with_no_factor_is_told_the_workstation_command(self) -> None:
        status, body = self.raw_start("alex-phone")      # a device token of an account with no password and no authenticator, and no identity provider configured
        self.assertEqual((422, "FAILED"), (status, body.get("outcome")), body)
        self.assertIn("forgecommand account setup-code Alex", body["error"]["message"])
        self.assertNotIn("configuration file", body["error"]["message"])
        status, _h, preview = self.get("/api/v1/admin/preview?type=admin.session.start&target=session&params=%7B%7D", self.people["alex-phone"])
        self.assertEqual(200, status, preview)
        self.assertIn("forgecommand account setup-code Alex", preview["preview"]["blocked"] or "")
