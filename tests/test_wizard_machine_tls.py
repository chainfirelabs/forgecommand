"""ECO-D-071: the wizard offers the machine's secure front after the machine has reported (fake runner and clock; nothing is contacted)."""
from __future__ import annotations

import io
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps_module
from tests.test_fc46g_wizard_remote import INPUTS, RemoteRunner
from tests.test_setup_wizard_fleet import outcome

TLS_DIGEST = "c" * 64
FRONT = "10.42.0.10:8443"
FRONT_URL = "https://10.42.0.10:8443/v1"


class TlsRunner(RemoteRunner):
    """``setup endpoint tls`` answers per ``mode``: plan, or a refusal code.  After the apply the endpoint list shows the front address."""

    def __init__(self, home: str, mode: str = "PLAN", apply_code: int = 0) -> None:
        super().__init__(home=home)
        self.mode, self.tls_apply_code, self.switched, self.list_broken = mode, apply_code, False, False
        self.live_check, self.observe_failures, self.observed = False, 0, 0

    def capture(self, args: Sequence[str], *, secret: sw.Secret | None = None, answer_yes: bool = False, as_json: bool = True) -> sw.CommandOutcome:
        command = list(args)
        if command[:3] == ["setup", "endpoint", "tls"]:
            self.argv.append(command)
            if "--front" not in command:                # the verb needs the front's address whenever none is recorded yet
                return outcome(1, {"error": {"code": "SETUP_ENDPOINT_FRONT_MISSING", "message": "No front is given. Nothing was changed. Next: give --front."}})
            if "--plan" in command:
                if self.mode == "PLAN":
                    return outcome(4, {"status": "PLAN", "digest": TLS_DIGEST, "live_check": self.live_check, "changes": {"endpoints": {"before": {"url": self.url}, "after": {"url": FRONT_URL}}}})
                return outcome(1, {"error": {"code": f"SETUP_ENDPOINT_{self.mode}", "message": f"Refused {self.mode}. Nothing was changed. Next: do the next thing."}})
            if self.tls_apply_code == 0:
                self.switched = True
                return outcome(0, {"status": "TLS_SET"})
            return outcome(1, {"error": {"code": "SETUP_ENDPOINT_APPLY", "message": "The change was refused. Next: look."}})
        if command[:3] == ["setup", "endpoint", "list"] and self.switched and self.list_broken:
            return outcome(1, {"error": {"code": "SETUP_ENDPOINT_READ", "message": "The file could not be read. Next: check it."}})
        if command[:3] == ["setup", "endpoint", "list"] and self.switched:
            return outcome(0, {"endpoints": [{"endpoint_id": "local-1", "url": FRONT_URL, "served_model_id": "example-model"}]})
        if command[:2] == ["model", "observe"] and self.switched:         # the front has no certificate until the machine reports after the controller reloads
            self.observed += 1
            if self.observed <= self.observe_failures:
                self.argv.append(command)
                return outcome(1, {"endpoint_id": "local-1", "status": "UNREACHABLE", "observed": None, "problems": [{"source": "catalog", "reason": "the front gave no answer"}]})
        return super().capture(args, secret=secret, answer_yes=answer_yes, as_json=as_json)


class MachineTlsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)
        self.home = str(self.root / "home")

    def answers(self, runner: RemoteRunner, extra: dict | None, confirmed: bool = True) -> tuple[int, str]:
        out = io.StringIO()
        steps = [s for s in steps_module.fleet_steps() if s.name == "qualification"]
        inputs = {"qualification": {**INPUTS["qualification"], **(extra or {})}}
        session = sw.Session(steps=steps, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root / "a", runner=runner,
                             answers=sw.Answers(confirmations={"qualification": confirmed}, inputs=inputs), interactive=False)
        return sw.run_wizard(session), out.getvalue()

    def terminal(self, runner: RemoteRunner, front: str, clock=None, sleep=None) -> tuple[int, str, list[str]]:
        out, asked = io.StringIO(), []

        def reply(prompt: str) -> str:
            asked.append(prompt)
            if len(asked) > 40:
                raise AssertionError(out.getvalue()[-1500:])
            if "Choose R, C, X or S" in prompt:
                return "x"                                  # the fake run does not make a passing qualification: leave the step
            if "ADDRESS:PORT" in prompt:
                return FRONT
            if "(recommended)" in prompt:
                return front
            if "restart it only if reloads are paused" in prompt:
                return "no"
            if "Type yes" in prompt:
                return "yes"
            for words, answer in (("name for the machine", "example-machine"), ("Fleet", "fleet-1"), ("deployment", "deployment-1"), ("short name for", "local-1"), ("network address", "192.168.1.20"), ("machine ID", "example-machine")):
                if words in prompt:
                    return answer
            return ""
        extra = {} if clock is None else {"clock": clock, "sleep": sleep}
        steps = [s for s in steps_module.fleet_steps(**extra) if s.name == "qualification"]
        session = sw.Session(steps=steps, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.root / "t", runner=runner, read_line=reply, interactive=True)
        return sw.run_wizard(session), out.getvalue(), asked

    @staticmethod
    def of(runner: RemoteRunner, *prefix: str) -> list[list[str]]:
        return [c for c in runner.argv if c[: len(prefix)] == list(prefix)]

    def applies(self, runner: RemoteRunner) -> list[list[str]]:
        return [c for c in self.of(runner, "setup", "endpoint", "tls") if "--confirm" in c]

    def test_a_yes_at_a_terminal_switches_with_the_digest_and_later_steps_see_the_new_address(self) -> None:
        runner = TlsRunner(self.home)
        code, text, asked = self.terminal(runner, "yes")
        self.assertTrue(any("(recommended)" in a for a in asked))
        applied = self.applies(runner)
        self.assertEqual(1, len(applied), text)
        self.assertEqual(TLS_DIGEST, applied[0][applied[0].index("--confirm") + 1])
        self.assertEqual("example-machine", applied[0][applied[0].index("--machine") + 1])
        self.assertIn("--reason", applied[0])
        self.assertEqual(FRONT, applied[0][applied[0].index("--front") + 1])
        plans = [c for c in self.of(runner, "setup", "endpoint", "tls") if "--plan" in c]
        self.assertEqual(FRONT, plans[0][plans[0].index("--front") + 1])
        self.assertIn("now uses the machine's secure front", text)
        self.assertNotIn("plain HTTP", text)                     # the row was refreshed: the plain-HTTP warning does not name the old address
        self.assertLess(runner.argv.index(applied[0]), runner.argv.index(self.of(runner, "model", "observe")[0]))
        self.assertEqual(1, len(self.of(runner, "qualification", "run")), text)

    @staticmethod
    def fake_time() -> tuple:
        now, naps = [1000.0], []

        def sleep(seconds: float) -> None:
            naps.append(seconds)
            now[0] += seconds
        return (lambda: now[0]), sleep, naps

    def test_the_first_time_switch_waits_for_the_front_certificate_and_goes_on_when_the_probe_answers(self) -> None:
        runner = TlsRunner(self.home)
        runner.observe_failures = 3
        clock, sleep, naps = self.fake_time()
        code, text, _ = self.terminal(runner, "yes", clock, sleep)
        self.assertEqual([15.0, 15.0, 15.0], naps[-3:], text)
        self.assertEqual(4, len(self.of(runner, "model", "observe")), text)
        self.assertIn("waits (up to about 5 minutes)", text)
        self.assertEqual(1, len(self.of(runner, "qualification", "run")), text)

    def test_the_first_time_switch_times_out_with_a_plain_next_step(self) -> None:
        runner = TlsRunner(self.home)
        runner.observe_failures = 10_000
        clock, sleep, naps = self.fake_time()
        code, text, _ = self.terminal(runner, "yes", clock, sleep)
        self.assertNotEqual(0, code)
        self.assertLessEqual(sum(naps), 300.0)
        self.assertGreaterEqual(sum(naps), 285.0)
        for words in ("is switched to the machine's secure front", "no certificate yet", "needs no restart", "choose retry",
                      "run the command shown above again with the right address"):       # S5: points at the one concrete command that puts a mistyped front right
            self.assertIn(words, text)
        self.assertNotIn("restart it only", text)
        self.assertIn("setup endpoint tls local-1 --machine example-machine --front RIGHT-ADDRESS:PORT --plan", text)
        self.assertEqual([], self.of(runner, "qualification", "run"))

    def test_a_switch_whose_plan_has_a_live_check_probes_at_once(self) -> None:
        runner = TlsRunner(self.home)
        runner.live_check = True
        runner.observe_failures = 1
        clock, sleep, naps = self.fake_time()
        code, text, _ = self.terminal(runner, "yes", clock, sleep)
        self.assertEqual([], [n for n in naps if n == 15.0])
        self.assertIn("could not confirm that the model server", text)

    def test_a_host_name_is_refused_before_the_verb_runs(self) -> None:
        for given in ("front.example.test:8443", "10.42.0.10", "::1:8443", "10.42.0.10:0"):
            with self.subTest(given):
                runner = TlsRunner(self.home)
                code, text = self.answers(runner, {"use_secure_front": True, "front": given})
                self.assertNotEqual(0, code)
                self.assertIn("10.42.0.10:8443", text)
                self.assertEqual([], self.of(runner, "setup", "endpoint", "tls"))

    def test_a_front_with_a_bad_form_is_the_verbs_own_refusal_and_not_fatal(self) -> None:
        runner = TlsRunner(self.home, "FRONT_FORM")
        code, text, _ = self.terminal(runner, "yes")
        self.assertIn("Refused FRONT_FORM.", text)
        self.assertEqual([], self.applies(runner))

    def test_a_no_at_a_terminal_changes_nothing_and_names_the_command(self) -> None:
        runner = TlsRunner(self.home)
        code, text, _ = self.terminal(runner, "no")
        self.assertEqual([], self.applies(runner))
        self.assertIn("forgecommand setup endpoint tls local-1 --machine example-machine --front ADDRESS:PORT --plan", text)
        self.assertIn("plain HTTP", text)
        self.assertEqual(1, len(self.of(runner, "qualification", "run")), text)

    def test_a_front_not_yet_reported_is_said_plainly_and_setup_goes_on(self) -> None:
        for refusal in ("FRONT_MISSING", "FRONT_GRANT"):      # (an older verb; the current one with --front plans)
            with self.subTest(refusal):
                runner = TlsRunner(self.home, refusal)
                code, text, asked = self.terminal(runner, "yes")
                self.assertIn("has not yet reported a secure front", text)
                self.assertIn("keeps its pinned https or plain http address", text)
                self.assertIn("forgecommand setup endpoint tls local-1 --machine example-machine --front 10.42.0.10:8443 --plan", text)
                self.assertEqual([], self.applies(runner))
                self.assertEqual(1, len(self.of(runner, "qualification", "run")), text)

    def test_unchanged_means_already_done(self) -> None:
        runner = TlsRunner(self.home, "UNCHANGED")
        code, text, _ = self.terminal(runner, "yes")
        self.assertIn("already uses the machine's secure front", text)
        self.assertEqual([], self.applies(runner))

    def test_an_unreadable_list_after_the_switch_stops_before_any_check_uses_the_old_address(self) -> None:
        runner = TlsRunner(self.home)
        runner.list_broken = True
        code, text, _ = self.terminal(runner, "yes")
        self.assertEqual(1, len(self.applies(runner)), text)
        self.assertIn("could test the old one", text)
        self.assertEqual([], self.of(runner, "model", "observe"))
        self.assertEqual([], self.of(runner, "qualification", "run"))

    def test_a_front_that_does_not_match_the_record_is_shown_and_not_fatal(self) -> None:
        runner = TlsRunner(self.home, "FRONT_MISMATCH")
        code, text, _ = self.terminal(runner, "yes")
        self.assertIn("Refused FRONT_MISMATCH.", text)
        self.assertEqual([], self.applies(runner))
        self.assertEqual(1, len(self.of(runner, "qualification", "run")), text)

    def test_a_malformed_front_answer_is_refused_before_the_verb_runs(self) -> None:
        runner = TlsRunner(self.home)
        code, text = self.answers(runner, {"use_secure_front": True, "front": "192.0.2.5"})
        self.assertNotEqual(0, code)
        self.assertIn("is not an ADDRESS:PORT", text)
        self.assertEqual([], self.of(runner, "setup", "endpoint", "tls"))

    def test_another_refusal_is_shown_with_its_own_next_step_and_is_not_fatal(self) -> None:
        runner = TlsRunner(self.home, "POLICY")
        code, text, _ = self.terminal(runner, "yes")
        self.assertIn("Refused POLICY. Nothing was changed. Next: do the next thing.", text)
        self.assertEqual([], self.applies(runner))
        self.assertEqual(1, len(self.of(runner, "qualification", "run")), text)

    def test_a_refused_apply_is_not_fatal_and_the_address_stays(self) -> None:
        runner = TlsRunner(self.home, apply_code=1)
        code, text, _ = self.terminal(runner, "yes")
        self.assertIn("The change was refused", text)
        self.assertIn("plain HTTP", text)
        self.assertEqual(1, len(self.of(runner, "qualification", "run")), text)

    def test_answers_file_true_switches(self) -> None:
        runner = TlsRunner(self.home)
        code, text = self.answers(runner, {"use_secure_front": True, "front": FRONT})
        self.assertEqual(1, len(self.applies(runner)), text)
        self.assertTrue(runner.switched)

    def test_answers_file_false_does_not_switch_and_does_not_ask_the_verb(self) -> None:
        runner = TlsRunner(self.home)
        code, text = self.answers(runner, {"use_secure_front": False})
        self.assertEqual([], self.of(runner, "setup", "endpoint", "tls"))
        self.assertIn("as the answers file says", text)
        self.assertEqual(1, len(self.of(runner, "qualification", "run")), text)

    def test_answers_file_without_the_key_does_not_switch_and_says_how(self) -> None:
        runner = TlsRunner(self.home)
        code, text = self.answers(runner, None)
        self.assertEqual([], self.of(runner, "setup", "endpoint", "tls"))
        self.assertIn("use_secure_front", text)
        self.assertIn("forgecommand setup endpoint tls local-1 --machine example-machine --front ADDRESS:PORT --plan", text)
        self.assertEqual(1, len(self.of(runner, "qualification", "run")), text)

    def test_a_key_that_is_not_true_or_false_is_refused(self) -> None:
        runner = TlsRunner(self.home)
        code, text = self.answers(runner, {"use_secure_front": "yes"})
        self.assertNotEqual(0, code)
        self.assertIn("exactly true or false", text)
        self.assertEqual([], self.of(runner, "setup", "endpoint", "tls"))


if __name__ == "__main__":
    unittest.main()
