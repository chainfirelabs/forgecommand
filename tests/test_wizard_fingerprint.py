"""the typed key-fingerprint check before the wizard-made telemetry grant, and the worker's own fingerprint (fake runner for the wizard; a real OpenSSL key for the worker)."""
from __future__ import annotations

import hashlib
import io
import subprocess
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from forgecommand.worker.identity import WorkerIdentity
from forgecommand.worker.setup import key_check_lines, local_key_fingerprint
from tests.test_wizard_enroll import Clock, EnrollRunner
from tests.test_fc46g_wizard_remote import INPUTS
from tests.test_setup_wizard_fleet import outcome

REAL = "12" * 24 + "89abcdef01234567"          # the fingerprint of the machine that enrolled
OTHER = "34" * 24 + "fedcba9876543210"         # a third machine's key


class GrantRunner(EnrollRunner):
    def __init__(self, home: str, *, state: str = "QUARANTINED", used: bool = False, absent: bool = False) -> None:
        super().__init__(home, pending_after=0, codes=[{"token_id": "t1", "machine_id": "model-server-1", "state": "USED"}] if used else [])
        self.state, self.absent, self.granted, self.grant_code = state, absent, False, 0
        self.passed: list[list[str]] = []

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        command = list(args)
        if command[:2] == ["machine", "show"]:
            if self.absent:
                return outcome(1, {"error": {"code": "NOT_FOUND", "message": "none"}})
            grant = {"endpoint_id": "local-1", "expires_at": "2030-02-01T00:00:00Z"} if self.granted else None
            return outcome(0, {"enrollment": {"machine_id": "model-server-1", "state": self.state, "telemetry_grant": grant, "self_test": {"sandbox": {"ok": False, "detail": "not needed"}},
                                              "certificates": [{"state": "REVOKED", "public_key_sha256": OTHER}, {"state": "CURRENT", "public_key_sha256": REAL}]}})
        if command[:2] == ["machine", "pending"]:
            return outcome(0, {"machines": [] if self.used_only else [{"machine_id": "model-server-1"}], "count": 0})
        return super().capture(args, secret=secret, answer_yes=answer_yes, as_json=as_json)

    used_only = False

    def passthrough(self, args: Sequence[str]) -> sw.CommandOutcome:
        self.passed.append(list(args))
        if list(args)[:2] == ["machine", "telemetry-grant"]:
            self.granted = self.grant_code == 0
        return sw.CommandOutcome(self.grant_code, "", "", None)


class WizardGrantTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)
        self.home = str(self.root / "home")

    def go(self, runner: GrantRunner, *, typed: str | None, answers: bool = False) -> tuple[int, str]:
        out, clock = io.StringIO(), Clock()
        asked: list[str] = []

        def reply(prompt: str) -> str:
            asked.append(prompt)
            if "16 digits" in prompt:
                return typed or ""
            if "Type yes" in prompt:
                return "yes"
            if "Restart the controller service" in prompt:      # FC-44m3a: asked when the listener was already on
                return "no"
            if "Choose" in prompt:
                return "3"
            for words, answer in (("Fleet", "fleet-1"), ("deployment", "deployment-1"), ("short name for", "local-1"), ("network address", "192.168.1.20"),
                                  ("service", "model-a"), ("machine ID", "model-server-1")):
                if words in prompt:
                    return answer
            return ""
        steps = [step for step in steps_module.fleet_steps(clock=clock, sleep=clock.sleep) if step.name == "qualification"]
        values = {**INPUTS["qualification"], "telemetry_machine": "model-server-1"}
        if answers:
            session = sw.Session(steps=steps, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root / "s", runner=runner,
                                 answers=sw.Answers(confirmations={"qualification": True}, inputs={"qualification": values}), interactive=False)
        else:
            session = sw.Session(steps=steps, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root / "s", runner=runner, interactive=True,
                                 read_line=reply)
        return sw.run_wizard(session), out.getvalue()

    def test_matching_digits_make_the_grant_by_the_existing_command_and_read_it_back(self) -> None:
        runner = GrantRunner(self.home)
        _code, text = self.go(runner, typed="  89AB CDEF 01234567 ")
        grants = [c for c in runner.passed if c[:2] == ["machine", "telemetry-grant"]]
        self.assertEqual(1, len(grants), text)
        self.assertEqual("model-server-1", grants[0][grants[0].index("--machine-id") + 1])
        self.assertEqual("local-1", grants[0][grants[0].index("--endpoint") + 1])
        self.assertIn("--actor", grants[0])
        self.assertIn("The digits match", text)
        self.assertIn("The grant is recorded", text)

    def test_a_third_machines_fingerprint_fails_and_nothing_is_granted(self) -> None:
        runner = GrantRunner(self.home)
        code, text = self.go(runner, typed=OTHER[-16:])
        self.assertNotEqual(0, code)
        self.assertEqual([], [c for c in runner.passed if c[:1] == ["machine"]])
        self.assertIn("may not be the one you set up", text)
        self.assertIn("machine revoke", text)

    def test_wrong_length_digits_also_grant_nothing(self) -> None:
        runner = GrantRunner(self.home)
        code, _text = self.go(runner, typed="89abcdef")
        self.assertNotEqual(0, code)
        self.assertEqual([], runner.passed)

    def test_a_grant_the_controller_does_not_show_afterwards_is_not_believed(self) -> None:
        runner = GrantRunner(self.home)
        runner.grant_code = 0
        original = runner.passthrough
        runner.passthrough = lambda args: (original(args), setattr(runner, "granted", False), sw.CommandOutcome(0, "", "", None))[-1]    # type: ignore[method-assign]
        code, text = self.go(runner, typed=REAL[-16:])
        self.assertNotEqual(0, code)
        self.assertIn("does not show a telemetry grant", text)

    def test_answers_mode_refuses_the_grant_in_plain_words(self) -> None:
        runner = GrantRunner(self.home)
        code, text = self.go(runner, typed=None, answers=True)
        self.assertNotEqual(0, code)
        self.assertEqual([], runner.passed)
        self.assertIn("answers file cannot make the telemetry grant", text)
        self.assertIn("Nothing was granted", text)

    def test_the_self_test_and_the_fingerprint_digits_are_shown_on_the_controller_screen_only_as_the_tail(self) -> None:
        runner = GrantRunner(self.home)
        _code, text = self.go(runner, typed=OTHER[-16:])
        self.assertIn("not needed", text)
        self.assertNotIn(REAL, text)
        self.assertNotIn(REAL[-16:], text)      # the digits are read at the model host, never printed for the administrator to copy

    def test_a_used_code_with_a_revoked_machine_is_not_enrolled_and_says_so(self) -> None:
        runner = GrantRunner(self.home, state="REVOKED", used=True)
        runner.used_only = True
        code, text = self.go(runner, typed=None)
        self.assertNotEqual(0, code)
        self.assertIn("is now revoked", text)
        self.assertIn("new name", text)
        self.assertEqual([], [c for c in runner.argv if c[:3] == ["machine", "code", "create"]])

    def test_a_used_code_with_no_record_leads_to_a_new_code(self) -> None:
        runner = GrantRunner(self.home, used=True, absent=True)
        runner.used_only = True
        _code, text = self.go(runner, typed=None)
        self.assertIn("a new code is needed", text)
        self.assertEqual(1, len([c for c in runner.argv if c[:3] == ["machine", "code", "create"]]))

    def test_a_used_code_with_a_live_machine_needs_no_new_code(self) -> None:
        runner = GrantRunner(self.home, used=True)
        runner.used_only = True
        _code, text = self.go(runner, typed=REAL[-16:])
        self.assertIn("the machine is enrolled", text)
        self.assertEqual([], [c for c in runner.argv if c[:3] == ["machine", "code", "create"]])


class WorkerFingerprintTests(unittest.TestCase):
    def test_the_worker_shows_the_tail_of_the_fingerprint_it_works_out_from_its_own_key(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            identity = WorkerIdentity(root / "identity")
            identity.make_request()
            der = subprocess.run(["openssl", "pkey", "-in", str(identity.key_path), "-pubout", "-outform", "DER"], capture_output=True, check=True).stdout
            expected = hashlib.sha256(der).hexdigest()            # what the controller stores: sha256 of the SPKI DER (machine_ca)
            self.assertEqual(expected, local_key_fingerprint(root))
            text = "\n".join(key_check_lines(root))
            self.assertIn(f"{expected[-16:-8]} {expected[-8:]}", text)
            self.assertIn("Read these 16 digits to the administrator", text)

    def test_no_key_says_so_instead_of_inventing_digits(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            self.assertIsNone(local_key_fingerprint(Path(directory)))
            self.assertIn("could not be worked out", key_check_lines(Path(directory))[0])


if __name__ == "__main__":
    unittest.main()
