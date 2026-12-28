"""FC-42: ForgeCommand's sign-in through an identity provider, proved against a real Authentik (opt-in, ``FORGECOMMAND_AUTHENTIK_TESTS=1``).

Every earlier test of the provider sign-in talks to the in-process stand-in of ``tests/oidc_world.py``.  This module is the first against a real provider: a throwaway Authentik and its
PostgreSQL in Docker (images pinned by digest in ``tests/fixtures/authentik/compose.yaml``), configured by a blueprint, trusted through a per-run test certificate authority over TLS, and a real
``forgecommand serve`` subprocess set up with the same ``forgecommand sign-in oidc`` commands ``docs/guides/identity-provider.md`` gives.  The "browser" goes through Authentik's own
sign-in flow; no code or token is ever made outside Authentik.

Run it (the first start pulls the images and is slow)::

    FORGECOMMAND_AUTHENTIK_TESTS=1 prlimit --as=4294967296 timeout 900 python3 -m unittest tests.test_authentik_sign_in

Without the variable, or without a working Docker, every test is skipped with one plain reason (tests/test_authentik_skip_logic.py proves that in the default suite).
"""
from __future__ import annotations

import json
import re
import shutil
import unittest
import urllib.request
from pathlib import Path
from typing import Any

from tests import authentik_world as world

REASON = world.unavailable_reason()
NOT_IN_A_GROUP = "not in a group that may use ForgeCommand"


@unittest.skipIf(REASON is not None, REASON or "")
class AuthentikSignInTests(unittest.TestCase):
    stack: world.AuthentikStack
    controller: world.Controller
    sessions: dict[str, str]
    arguments: list[str]
    check_report: tuple[int, Any]
    configure_report: tuple[int, Any]
    spoken: list[str]        # every output the setup commands produced, searched for secrets at the end

    @classmethod
    def setUpClass(cls) -> None:
        cls.sessions, cls.spoken = {}, []
        scratch = world.scratch_directory()
        cls.addClassCleanup(shutil.rmtree, scratch, ignore_errors=True)
        cls.controller = world.Controller(scratch, world.controller_port())
        cls.addClassCleanup(cls.controller.stop)
        cls.stack = world.AuthentikStack(scratch, cls.controller.origin)
        cls.addClassCleanup(cls.stack.stop)      # registered before anything starts: ``down -v`` runs even when the start fails part way
        cls.stack.prepare()
        cls.stack.start()
        cls.controller.prepare()
        cls.controller.start()
        # Set up as the guide says: the secret and the certificate authority file go in the controller's private ``oidc`` directory, then ``configure`` tests and saves.
        directory = cls.controller.state / "oidc"
        directory.mkdir(mode=0o700, exist_ok=True)
        world.private_file(directory / "client-secret", cls.stack.client_secret + "\n")
        (directory / "provider-ca.pem").write_bytes(cls.stack.ca_file.read_bytes())
        (directory / "provider-ca.pem").chmod(0o644)
        cls.arguments = ["--issuer", cls.stack.issuer, "--client-id", world.CLIENT_ID, "--secret", f"file:{directory / 'client-secret'}", "--ca-file", str(directory / "provider-ca.pem"),
                         "--admin-group", world.ADMIN_GROUP, "--operator-group", world.OPERATOR_GROUP, "--label", "Authentik"]
        cls.check_report = cls.controller.cli("sign-in", "oidc", "test", *cls.arguments)
        cls.configure_report = cls.controller.cli("sign-in", "oidc", "configure", "--yes", *cls.arguments)
        cls.spoken += [json.dumps(cls.check_report[1]), json.dumps(cls.configure_report[1])]

    # ---- helpers
    def sign_in(self, name: str, *, browser: world.Browser | None = None, binding: str | None = None) -> tuple[int, Any, world.Browser, dict[str, str]]:
        """One full provider sign-in: the controller's start, Authentik's flow in the browser, and the sign-in page's finish.  Returns the controller's answer."""
        browser = browser or world.Browser(self.stack, self.controller.origin + "/sign-in")
        status, started, binding = self.controller.begin(binding)
        self.assertEqual(200, status, started)
        query = browser.authorize(started["authorization_url"], name)
        self.assertIn("code", query, f"Authentik did not return a code: {sorted(query)}")
        status, answer = self.controller.finish(query, binding)
        if status == 200:
            self.sessions[name] = answer["session"]
            self.spoken.append(answer["session"])
        return status, answer, browser, query

    def refused(self, status: int, answer: Any) -> str:
        self.assertGreaterEqual(status, 400, answer)
        self.assertNotIn("session", answer)
        return str(answer.get("message", ""))

    # ---- 1
    def test_1_the_setup_commands_pass_against_the_real_discovery_document(self) -> None:
        status, report = self.check_report
        self.assertEqual((0, "PASSED"), (status, report.get("status")), report)
        steps = {step["name"]: step for step in report["steps"]}
        self.assertTrue(all(step["ok"] for step in steps.values()), report)
        self.assertIn("issuer matches", steps["Provider settings"]["message"])
        self.assertIn("PKCE (S256) is supported", steps["Provider settings"]["message"])
        self.assertTrue(steps["Token exchange"]["ok"], "the real token endpoint must accept this client")
        status, report = self.configure_report
        self.assertEqual((0, "CHANGED"), (status, report.get("status")), report)
        # What Authentik publishes: the issuer equals the configured address character for character, and S256 is offered.
        with urllib.request.urlopen(self.stack.issuer + ".well-known/openid-configuration", context=self.stack.tls_context(), timeout=30) as answer:    # noqa: S310
            discovery = json.load(answer)
        self.assertEqual(self.stack.issuer, discovery["issuer"])
        self.assertIn("S256", discovery["code_challenge_methods_supported"])
        self.assertEqual(world.AUTHENTIK_VERSION, self.stack.version())
        status, shown = self.controller.cli("sign-in", "oidc", "show")
        self.assertEqual((0, True, self.stack.issuer), (status, shown["configured"], shown["config"]["issuer"]))
        self.assertEqual(self.controller.origin + "/sign-in", shown["redirect_address"])

    # ---- 2
    def test_2_alice_in_forge_admins_signs_in_as_admin(self) -> None:
        status, answer, browser, _query = self.sign_in("alice")
        self.assertEqual(200, status, answer)
        self.assertEqual(["ak-stage-identification", "ak-stage-password"], browser.stages, "alice had to sign in at Authentik with her password")
        self.assertEqual(("alice", "admin"), (answer["account"]["name"], answer["account"]["role"]))
        self.assertEqual("oidc", answer["method"])
        status, account = self.controller.get("/api/v1/account", self.sessions["alice"])
        self.assertEqual(200, status, account)
        self.assertIn("alice", json.dumps(account))
        self.assertIn("admin", json.dumps(account).lower())
        self.assertEqual(200, self.controller.get("/api/v1/audit-events", self.sessions["alice"])[0], "an administrator may read the audit events")
        self.assertEqual([("alice", "admin")], self.controller.rows("SELECT name, role FROM accounts WHERE name=?", "alice"))

    # ---- 3
    def test_3_bob_in_forge_operators_signs_in_as_operator_and_is_refused_admin_requests(self) -> None:
        status, answer, _browser, _query = self.sign_in("bob")
        self.assertEqual(200, status, answer)
        self.assertEqual(("bob", "operator"), (answer["account"]["name"], answer["account"]["role"]))
        status, account = self.controller.get("/api/v1/account", self.sessions["bob"])
        self.assertEqual(200, status, account)
        self.assertIn("operator", json.dumps(account).lower())
        status, refusal = self.controller.get("/api/v1/audit-events", self.sessions["bob"])
        self.assertEqual(403, status, refusal)

    # ---- 4
    def test_4_carol_in_neither_group_is_refused_and_nothing_is_created(self) -> None:
        sessions_before = self.controller.rows("SELECT COUNT(*) FROM password_sessions")
        status, answer, _browser, _query = self.sign_in("carol")
        self.assertIn(NOT_IN_A_GROUP, self.refused(status, answer))
        self.assertIn("Authentik", self.refused(status, answer))
        self.assertEqual(sessions_before, self.controller.rows("SELECT COUNT(*) FROM password_sessions"), "no session may be created for carol")
        self.assertEqual([], self.controller.rows("SELECT name FROM accounts WHERE name=?", "carol"), "no account may be created for carol")
        self.assertNotIn("carol", self.sessions)

    # ---- 5
    def test_5_bob_removed_at_the_provider_is_refused_next_time_and_his_sessions_end(self) -> None:
        status, answer, browser, _query = self.sign_in("bob")
        self.assertEqual(200, status, answer)
        old = self.sessions["bob"]
        self.assertEqual(200, self.controller.get("/api/v1/account", old)[0])
        self.stack.remove_from_group("bob", world.OPERATOR_GROUP)
        status, answer, _browser, _query = self.sign_in("bob", browser=browser)       # (Authentik still has his session, so there is no password prompt)
        self.assertEqual([], browser.stages)
        self.assertIn(NOT_IN_A_GROUP, self.refused(status, answer))
        self.assertEqual(401, self.controller.get("/api/v1/account", old)[0], "bob's provider sessions end when the provider no longer lists him in a mapped group")

    # ---- 6
    def test_6_sign_out_ends_only_the_forgecommand_session(self) -> None:
        status, answer, browser, _query = self.sign_in("alice")
        self.assertEqual(200, status, answer)
        first = self.sessions["alice"]
        self.assertEqual(200, self.controller.get("/api/v1/account", first)[0])
        self.assertEqual(200, self.controller.sign_out(first)[0])
        self.assertEqual(401, self.controller.get("/api/v1/account", first)[0], "the old session cookie must be refused after sign-out")
        status, answer, _browser, _query = self.sign_in("alice", browser=browser)
        self.assertEqual(200, status, answer)
        self.assertEqual([], browser.stages, "still signed in at the provider: no password prompt (docs/guides/identity-provider.md, Sign out)")
        self.assertNotEqual(first, self.sessions["alice"])
        self.assertEqual(200, self.controller.get("/api/v1/account", self.sessions["alice"])[0])

    # ---- 7
    def test_7_a_tampered_state_and_a_reused_code_fail_closed(self) -> None:
        browser = world.Browser(self.stack, self.controller.origin + "/sign-in")
        status, started, binding = self.controller.begin()
        self.assertEqual(200, status, started)
        query = browser.authorize(started["authorization_url"], "alice")
        tampered = {**query, "state": query["state"][:-1] + ("A" if query["state"][-1] != "A" else "B")}
        status, answer = self.controller.finish(tampered, binding)
        self.assertIn("expired or was already used", self.refused(status, answer))
        # The real answer still works once (the tampered try did not use up the sign-in), and a second use of the same state is refused.
        status, answer = self.controller.finish(query, binding)
        self.assertEqual(200, status, answer)
        self.sessions["alice"] = answer["session"]
        self.spoken.append(answer["session"])
        status, answer = self.controller.finish(query, binding)
        self.assertIn("expired or was already used", self.refused(status, answer))
        # A new sign-in that presents the code Authentik has already redeemed: the real token endpoint refuses it.
        status, started, binding = self.controller.begin()
        self.assertEqual(200, status, started)
        state = re.search(r"state=([^&]+)", started["authorization_url"])
        self.assertIsNotNone(state)
        status, answer = self.controller.finish({"code": query["code"], "state": state.group(1) if state else ""}, binding)
        self.assertIn("did not accept the sign-in code", self.refused(status, answer))

    # ---- 8
    def test_8_no_secret_of_the_run_is_in_the_controller_log_the_database_or_the_output(self) -> None:
        log = Path(self.controller.log).read_text(encoding="utf-8", errors="replace")
        recorded = self.controller.recorded()
        everything = "\n".join([log, recorded, *self.spoken[:2]])
        for index, secret in enumerate(self.stack.every_secret):
            self.assertNotIn(secret, everything, f"secret number {index} of this run is in the controller's log, its database or the setup output")
        self.assertGreater(len(self.sessions), 0)
        for name, session in self.sessions.items():
            self.assertNotIn(session, log + recorded, f"{name}'s session credential is in the controller's log or database")
        self.assertIn("ACCOUNT_CREATED", recorded)      # (the search covered the audit rows too, not an empty table)


if __name__ == "__main__":
    unittest.main()
