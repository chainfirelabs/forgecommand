"""RC-WIZARD-NEXT-STEPS (issues 163 and 165): the words of the posture line, the activation box, the qualification run inside the wizard and the summary."""
from __future__ import annotations

import io
import os
import re
import tempfile
import unittest
from pathlib import Path

from forgecommand import setup_wizard as sw
from forgecommand import setup_wizard_steps as steps
from tests import wizard_fakes as fakes

ROOT = Path(__file__).resolve().parent.parent


class PostureWordsTests(unittest.TestCase):
    def test_the_default_posture_is_said_in_plain_words(self) -> None:
        text = steps.posture_words({"network": "LOOPBACK", "tls": False, "auth": "LOCAL_ADMIN"})
        self.assertEqual("this computer only (loopback), not encrypted, sign-in: local administrator", text)

    def test_no_raw_boolean_or_enum_name_is_shown(self) -> None:
        for posture in ({"network": "LOOPBACK", "tls": False, "auth": "LOCAL_ADMIN"}, {"network": "PRIVATE", "tls": True, "auth": "SOME_SIGN_IN"}, {}):
            text = steps.posture_words(posture)
            self.assertNotRegex(text, r"\b(True|False|LOOPBACK|PRIVATE|LOCAL_ADMIN|SOME_SIGN_IN)\b")
            self.assertNotIn("encryption ", text)
            self.assertIsNone(re.search(r"[A-Z]+_[A-Z]+", text), text)

    def test_a_private_network_with_encryption(self) -> None:
        self.assertEqual("your private network, encrypted, sign-in: some sign in", steps.posture_words({"network": "PRIVATE", "tls": True, "auth": "SOME_SIGN_IN"}))


class ActivationWordsTests(unittest.TestCase):
    def test_the_no_work_sentence_is_said_once_in_the_step(self) -> None:
        source = (ROOT / "src" / "forgecommand" / "setup_wizard_steps.py").read_text(encoding="utf-8")
        self.assertEqual(1, source.count("Activating starts no work"), "the confirmation words say it; the line after the switch sentence does not")
        self.assertIn("Activating starts no work by itself and does not pause or resume the controller.", source)

    def test_the_new_fleet_reason_says_qualified_but_not_active(self) -> None:
        self.assertEqual("is qualified but not active yet.", steps.NEW_FLEET_NOT_ACTIVE)


class WizardRunnerEnvironmentTests(unittest.TestCase):
    def test_only_a_qualification_run_carries_the_wizard_marker(self) -> None:
        runner = sw.CommandRunner({"PATH": "/usr/bin"})
        self.assertEqual("1", runner.child_env(["qualification", "run", "--endpoint", "example"])["FORGECOMMAND_SETUP_WIZARD"])
        self.assertNotIn("FORGECOMMAND_SETUP_WIZARD", runner.child_env(["fleet", "list"]))
        self.assertNotIn("FORGECOMMAND_SETUP_WIZARD", runner.environment)


class SummarySkippedTests(unittest.TestCase):
    """Issue 165: a step skipped this run says so in "Done this run"; one that was done and only checked again does not."""

    def run_summary(self, styled: bool) -> list[str]:
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            world = base / "world"
            world.mkdir()
            (world / "fail-last").write_text("")             # the run stops at the last step, so the summary prints
            first = fakes.simple_step(world, "first", "prerequisites")
            optional = sw.Step(name="optional", title="Set up optional", phase="models", check=lambda _context: sw.FactResult(True, "Skipped by your choice.", nothing_found=True),
                               act=lambda _context: None)
            done = fakes.simple_step(world, "done", "models")
            last = fakes.simple_step(world, "last", "models")
            out = io.StringIO()
            session = sw.Session(steps=[first, optional, done, last], look=sw.Look(styled, False, width=70, rows=24), out=out, err=io.StringIO(), state_root=base / "state",
                                 runner=sw.CommandRunner({"HOME": folder, "PATH": "/usr/bin"}), interactive=True, read_line=lambda _prompt: "x")
            (world / "done-first").write_text("")            # already done: only checked again
            (world / "done-done").write_text("")
            if styled:
                master, slave = os.openpty()
                session.out = os.fdopen(slave, "w", buffering=1)
                try:
                    sw.run_wizard(session)
                    session.out.flush()
                    os.set_blocking(master, False)
                    data = b""
                    try:
                        while chunk := os.read(master, 65536):
                            data += chunk
                    except (BlockingIOError, OSError):
                        pass
                finally:
                    session.out.close()
                    os.close(master)
                text = data.decode("utf-8", "replace").replace("\r\n", "\n")
            else:
                sw.run_wizard(session)
                session.print_summary()
                text = out.getvalue()
        start = text.rindex("Done this run:")
        return [line.strip() for line in text[start:].splitlines()[1:4]]

    def test_only_the_skipped_optional_step_is_marked(self) -> None:
        lines = self.run_summary(False)
        self.assertIn("- Step 2: Set up optional (skipped)", lines)
        self.assertIn("- Step 1: Set up first", lines)
        self.assertNotIn("(skipped)", " ".join(line for line in lines if "optional" not in line))

    def test_the_styled_and_plain_summaries_agree(self) -> None:
        self.assertEqual(self.run_summary(False), self.run_summary(True))


if __name__ == "__main__":
    unittest.main()
