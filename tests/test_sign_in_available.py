"""P3-01: the authenticated listener starts whenever ANY sign-in can succeed (an active access token, an active account with a password or a setup
code, or a configured sign-in provider) and keeps waiting, with plain words, only when none exists.  Unreadable state fails closed."""
from __future__ import annotations

import json
import unittest
from datetime import timedelta
from unittest.mock import patch

from forgecommand import operator_commands as oc, service
from forgecommand.accounts import Accounts
from forgecommand.credentials import Credentials
from forgecommand.errors import ConductorError
from forgecommand.intents import clear_api_listener_record, sign_in_methods, write_api_listener_record
from forgecommand.oidc import canonical_config
from forgecommand.settings_store import SIGN_IN_OIDC, SettingsStore
from tests import fast_fixtures
from tests.intent_world import IntentWorld

PROVIDER = {"issuer": "https://id.example.test", "client_id": "forgecommand", "client_secret_source": "systemd:forgecommand-oidc", "label": "Example ID",
            "admin_groups": ["forge-admins"], "operator_groups": ["forge-operators"]}
PASSWORD = "purple harbor lantern 47"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class SignInAvailableTests(IntentWorld):
    def account(self, name: str = "Alex") -> Credentials:
        Accounts(self.db, clock=self.clock).create(name, "admin", actor="test")
        credentials = Credentials(self.db, clock=self.clock)
        credentials._n = 16        # a fast scrypt for tests
        return credentials

    def with_password(self, name: str = "Alex") -> None:
        credentials = self.account(name)
        code = credentials.issue_setup_code(name, actor="test")["once"]["setup_code"]
        credentials.sign_in_with_setup_code(code, PASSWORD, None, remember=False, address="127.0.0.1")

    def build(self, **kwargs: object) -> object:
        return service.build_api_server("127.0.0.1:0", database_path=str(self.db.path), safe_settings=None, intents=self.service, tokens=self.tokens, **kwargs)

    def check_listener_starts(self) -> None:
        server = self.build(wait_for_token=True)
        self.assertIsNotNone(server)
        server.server_close()

    def test_nothing_at_all_is_not_available_and_the_listener_waits(self) -> None:
        self.assertFalse(sign_in_methods(self.db, self.clock()).any)
        self.assertIsNone(self.build(wait_for_token=True))
        with self.assertRaises(ConductorError) as raised:
            self.build()
        message = str(raised.exception)
        self.assertIn("no way to sign in yet: no active access token, no active account with a password or a setup code, and no sign-in provider", message)
        self.assertIn("forgecommand account setup-code", message)
        self.assertIn("forgecommand token issue", message)

    def test_a_password_only_account_starts_the_listener(self) -> None:
        self.with_password()
        methods = sign_in_methods(self.db, self.clock())
        self.assertTrue(methods.password)
        self.assertFalse(methods.token)
        self.check_listener_starts()

    def test_a_pending_setup_code_starts_the_listener_until_it_expires(self) -> None:
        credentials = self.account()
        credentials.issue_setup_code("Alex", actor="test")
        self.assertTrue(sign_in_methods(self.db, self.clock()).setup_code)
        self.check_listener_starts()
        self.clock.advance(days=2)
        self.assertFalse(sign_in_methods(self.db, self.clock()).any)
        self.assertIsNone(self.build(wait_for_token=True))

    def test_a_configured_provider_starts_the_listener(self) -> None:
        store = SettingsStore(self.db)
        store.change({SIGN_IN_OIDC: canonical_config(PROVIDER)}, based_on=store.current().version, actor="test", reason="test", may_remove_lock=False)
        self.assertTrue(sign_in_methods(self.db, self.clock()).provider)
        self.check_listener_starts()

    def test_an_expired_token_with_a_password_account_starts_the_listener(self) -> None:
        self.token_principal("reader", "human", "read", seconds=60)
        self.clock.advance(seconds=120)
        self.with_password()
        methods = sign_in_methods(self.db, self.clock())
        self.assertFalse(methods.token)
        self.assertTrue(methods.password)
        self.check_listener_starts()

    def test_an_expired_token_alone_still_waits(self) -> None:
        self.token_principal("reader", "human", "read", seconds=60)
        self.clock.advance(seconds=120)
        self.assertIsNone(self.build(wait_for_token=True))

    def test_a_disabled_account_with_a_password_does_not_count(self) -> None:
        self.with_password()
        Accounts(self.db, clock=self.clock).set_state("Alex", "disabled", actor="test")
        self.assertFalse(sign_in_methods(self.db, self.clock()).password)

    def test_an_unreadable_state_is_not_available(self) -> None:
        class Broken:
            def query(self, *args: object, **kwargs: object) -> list:
                raise RuntimeError("unreadable")
        with self.assertLogs("forgecommand", level="WARNING") as logged:
            methods = sign_in_methods(Broken(), self.clock())
        self.assertFalse(methods.any)
        self.assertTrue(any("could not be read" in line or "could not read" in line for line in logged.output))

    def test_the_waiting_record_says_what_is_missing_and_gives_both_commands(self) -> None:
        from forgecommand.doctor import api_listener_diagnostic
        write_api_listener_record(self.state_dir, address="127.0.0.1:8766", allowed_origins=(), allowed_hosts=(), waiting=True)
        self.addCleanup(clear_api_listener_record, self.state_dir)
        item = api_listener_diagnostic(self.controller, None)
        self.assertEqual("DEGRADED", item.status)
        self.assertIn(oc.NO_SIGN_IN_FACT, item.reason)
        self.assertIn("forgecommand account setup-code", item.remediation)
        self.assertIn("forgecommand token issue", item.remediation)
        self.assertTrue(item.evidence["waiting_for_token"])

    def test_a_running_listener_with_a_password_account_and_no_read_token_is_healthy(self) -> None:
        from forgecommand.doctor import api_listener_diagnostic
        self.with_password()
        write_api_listener_record(self.state_dir, address="127.0.0.1:8766", allowed_origins=(), allowed_hosts=())
        self.addCleanup(clear_api_listener_record, self.state_dir)
        item = api_listener_diagnostic(self.controller, None)
        self.assertEqual("HEALTHY", item.status)
        self.assertIn("people can sign in on the page", item.reason)
        self.assertNotIn("every request is refused", item.reason)

    def test_the_operator_view_does_not_say_every_request_is_refused_when_a_password_exists(self) -> None:
        from forgecommand import operator_state as ops
        from forgecommand.database import read_only_connection
        write_api_listener_record(self.state_dir, address="127.0.0.1:8766", allowed_origins=(), allowed_hosts=())
        self.addCleanup(clear_api_listener_record, self.state_dir)

        def item() -> dict:
            with read_only_connection(self.controller.settings.database, expected_schema_version=None, verify_integrity=False) as connection:
                items, _ = ops.operator_view(connection, now=self.clock(), settings=self.controller.settings)
            return next(entry for entry in items if entry["subject"] == "health:access_tokens")
        self.assertEqual(ops.NEEDS_OPERATOR_ACTION, item()["state"])
        self.assertIn("no account with a password or setup code and no sign-in provider exists", item()["reason"])
        self.with_password()
        self.assertEqual(ops.HEALTHY, item()["state"])
        self.assertNotIn("every request is refused", item()["reason"])


if __name__ == "__main__":
    unittest.main()
