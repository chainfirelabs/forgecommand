"""FC-49b: the wizard runs its own program through the running interpreter, and Remove and start over ends the run."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import setup_existing
from forgecommand import setup_wizard as sw
from tests.test_setup_existing import FakeRunner, World

SRC = str(Path(__file__).resolve().parents[1] / "src")


class ProgramTests(unittest.TestCase):
    def test_a_forgecommand_on_path_is_never_used(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            sentinel = Path(raw) / "forgecommand"
            sentinel.write_text(f"#!/bin/sh\ntouch {raw}/ran\n")
            sentinel.chmod(0o755)
            for path in ("", raw):
                runner = sw.CommandRunner({"PATH": path})
                self.assertEqual([sys.executable, "-P", "-m", "forgecommand.entry", "models", "list"], runner._argv(["models", "list"]))  # noqa: SLF001
            self.assertFalse((Path(raw) / "ran").exists())

    def test_the_module_runs_with_an_empty_path(self) -> None:
        done = subprocess.run([sys.executable, "-P", "-m", "forgecommand.entry", "--help"], env={"HOME": os.environ["HOME"], "PATH": "", "PYTHONPATH": SRC, "PYTHONDONTWRITEBYTECODE": "1"},
                              capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(0, done.returncode, done.stderr)


class RemoveEndsTests(World):
    def test_remove_ends_the_run_with_the_restart_sentence_and_runs_no_step(self) -> None:
        self.install()
        runner = FakeRunner()
        session, _prompts, out = self.session(["r", "yes"], runner=runner)
        with mock.patch.object(sw, "run_wizard") as steps:
            self.assertEqual(sw.EXIT_COMPLETE, self.offer(session, runner=runner))
        steps.assert_not_called()
        text = out.getvalue()
        self.assertIn("Start again with `./install.sh` from the folder you installed from (or `./install.sh --bundle \"<path-to-bundle>\" --expected-sha256 \"<digest>\"`)", text)
        self.assertIn("kept", text.split("digest:")[-1])
        self.assertNotIn("starts from step 1", text)
        self.assertTrue(hasattr(setup_existing, "offer"))


if __name__ == "__main__":
    unittest.main()
