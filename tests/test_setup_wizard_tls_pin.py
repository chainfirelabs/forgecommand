"""SOL-MAX H-05 h05e2: the wizard's model-server step offers the https certificate pin path (fake command runner, no network)."""
from __future__ import annotations

import io
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests.test_setup_wizard_models import DIGEST, LAN, STATEMENT, FakeRunner, fake_resolver, outcome

FINGERPRINT = "cd" * 32
CERTIFICATE = {"subject": "CN=model.example.test", "subject_alt_names": [f"IP:{LAN}"], "not_before": "2026-01-01T00:00:00", "not_after": "2030-01-01T00:00:00",
               "sha256": FINGERPRINT, "mode": "pin this certificate (it is the only trust)"}
NOTICE = "The first certificate is UNVERIFIED until you check it on the server's console."


class PinRunner(FakeRunner):
    """The fake runner, whose plans carry the certificate (and, for discover, the unverified-first-use notice)."""

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        result = super().capture(args, secret=secret, answer_yes=answer_yes, as_json=as_json)
        command = list(args)
        if command[:3] == ["setup", "endpoint", "add"] and "--plan" in command and isinstance(result.data, dict) and result.data.get("status") == "PLAN":
            extra: dict[str, Any] = {"certificate": CERTIFICATE}
            if "--discover" in command:
                extra["network_notice"] = NOTICE
            return outcome(result.code, {**result.data, **extra})
        return result

    def adds(self) -> list[list[str]]:
        return [command for command in self.argv if command[:3] == ["setup", "endpoint", "add"]]


class TlsPinTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)

    def run_step(self, inputs: dict[str, str | int | bool], *, runner: FakeRunner | None = None) -> tuple[int, str, FakeRunner]:
        runner = runner or PinRunner()
        out = io.StringIO()
        every = {"endpoint_id": "lan-1", "server": f"https://{LAN}:8443/v1", "tls_trust": "fingerprint", "context_capacity": 65536, "output_limit": 8192, "developer_role": "yes", **inputs}
        answers = sw.Answers(confirmations={"model-server": True}, inputs={"model-server": every})
        session = sw.Session(steps=steps_module.local_model_steps(fake_resolver([LAN]))[:1], look=sw.Look(styled=False), out=out, err=io.StringIO(),
                             state_root=self.root, runner=runner, answers=answers, interactive=False)
        return sw.run_wizard(session), out.getvalue(), runner

    def assert_no_plain_http_flags(self, runner: PinRunner) -> None:
        for command in runner.adds():
            self.assertNotIn("--private-target", command)
            self.assertNotIn("--plain-http-statement", command)

    def test_the_fingerprint_is_the_default_and_goes_to_plan_and_confirm(self) -> None:
        _code, text, runner = self.run_step({"tls_fingerprint": FINGERPRINT})
        plan, confirm = (command for command in runner.adds())
        self.assertEqual(["--fingerprint", FINGERPRINT], plan[plan.index("--fingerprint"):plan.index("--fingerprint") + 2])
        self.assertIn("--plan", plan)
        self.assertEqual(["--confirm", DIGEST], confirm[-2:])
        self.assertIn(FINGERPRINT, confirm)
        self.assertIn("openssl x509 -in CERTIFICATE_FILE -noout -fingerprint -sha256", text)
        self.assertEqual([f"https://{LAN}:8443/v1"], [row["url"] for row in runner.endpoints])
        self.assert_no_plain_http_flags(runner)

    def test_a_certificate_file_and_an_authority_file_are_passed_as_given(self) -> None:
        for answer, key, flag in (("pem", "tls_pem_file", "--pem"), ("ca-pem", "tls_ca_pem_file", "--ca-pem"), ("3", "tls_ca_pem_file", "--ca-pem")):
            with self.subTest(answer=answer):
                _code, _text, runner = self.run_step({"tls_trust": answer, key: "/srv/example/server.pem"})
                for command in runner.adds():
                    self.assertEqual("/srv/example/server.pem", command[command.index(flag) + 1])
                self.assertEqual(2, len(runner.adds()))
                self.assert_no_plain_http_flags(runner)

    def test_discover_without_the_typed_yes_plans_nothing(self) -> None:
        for inputs in ({"tls_trust": "discover"}, {"tls_trust": "discover", "tls_first_use": False}):
            with self.subTest(inputs=inputs):
                code, text, runner = self.run_step(inputs)
                self.assertNotEqual(0, code)
                self.assertEqual([], runner.adds())
                self.assertIn("not verified", text)
                self.assertIn("anyone on the network could answer", text)

    def test_discover_with_the_typed_yes_shows_the_notice_and_repeats_the_flags(self) -> None:
        _code, text, runner = self.run_step({"tls_trust": "discover", "tls_first_use": True})
        for command in runner.adds():
            self.assertIn("--discover", command)
            self.assertIn("--accept-first-use", command)
        self.assertIn(NOTICE, text)
        self.assert_no_plain_http_flags(runner)

    def test_the_certificate_is_shown_before_the_confirmation_is_applied(self) -> None:
        _code, text, runner = self.run_step({"tls_fingerprint": FINGERPRINT})
        for fact in ("CN=model.example.test", f"IP:{LAN}", "valid until: 2030-01-01T00:00:00", f"sha256: {FINGERPRINT}", "trust mode: pin this certificate"):
            self.assertIn(fact, text)
        self.assertLess(text.index("subject: CN=model.example.test"), text.index("Added."))
        self.assertEqual(2, len(runner.adds()))

    def test_a_pin_refusal_becomes_a_plain_failure_and_nothing_is_confirmed(self) -> None:
        message = "The server presents a certificate with another fingerprint. Check it on the server's own console."
        runner = PinRunner(plan_error={"code": "PIN_MISMATCH", "message": message})
        code, text, runner = self.run_step({"tls_fingerprint": FINGERPRINT}, runner=runner)
        self.assertNotEqual(0, code)
        self.assertIn("another fingerprint", text)
        self.assertEqual([], [command for command in runner.adds() if "--confirm" in command])

    def test_an_unreadable_trust_answer_is_refused_before_any_command(self) -> None:
        _code, text, runner = self.run_step({"tls_trust": "trust-all"})
        self.assertEqual([], runner.adds())
        self.assertIn("is not one of the ways to trust the server", text)

    def test_http_off_host_says_https_is_available_and_keeps_its_flags(self) -> None:
        _code, text, runner = self.run_step({"server": f"http://{LAN}:8000/v1", "plain_http_statement": STATEMENT})
        self.assertIn("https:// address is available and recommended", text)
        self.assertNotIn("no encryption (TLS)", text)
        plan = runner.adds()[0]
        self.assertEqual(LAN, plan[plan.index("--private-target") + 1])
        self.assertEqual(STATEMENT, plan[plan.index("--plain-http-statement") + 1])
        self.assertNotIn("--fingerprint", plan)


if __name__ == "__main__":
    unittest.main()
