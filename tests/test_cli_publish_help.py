"""FUN-09: `forgecommand publish` says what it does today, and its refusal names the working path without telling anyone to stop the controller."""
from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli

OLD_PHRASE = "publish an approved result"


def run_main(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            status = cli.main(list(argv))
        except SystemExit as exit_:
            status = int(exit_.code or 0)
    return status, out.getvalue(), err.getvalue()


class PublishHelpTests(unittest.TestCase):
    def test_top_level_help_drops_the_old_phrase_and_names_the_real_command(self) -> None:
        _status, out, err = run_main("--help")
        text = out + err
        self.assertNotIn(OLD_PHRASE, text)
        line = next(line for line in text.splitlines() if line.strip().startswith("publish "))
        self.assertIn("publication publish", line)

    def test_publish_help_drops_the_old_phrase_and_names_the_real_command(self) -> None:
        _status, out, err = run_main("publish", "--help")
        text = out + err
        self.assertNotIn(OLD_PHRASE, text)
        self.assertIn("forgecommand publication publish INTENT_ID", text)
        self.assertIn("forgecommand task show TASK_ID", text)

    def test_refusal_names_the_next_command_and_does_not_say_stop_the_controller(self) -> None:
        # A running service holds the lock: taking it would raise the old CONTROLLER_BUSY refusal, so the answer must come before that.
        def busy(*_args: object, **_kwargs: object) -> None:
            raise AssertionError("publish must answer before it asks for the controller lock")

        with tempfile.TemporaryDirectory() as tmp, patch.object(cli, "_acquire_command_lock", busy):
            status, out, err = run_main("--root", str(Path(tmp) / "root"), "publish", "task-1")
        text = out + err
        self.assertEqual(1, status)
        self.assertIn("publication publish INTENT_ID", text)
        self.assertIn("task show TASK_ID", text)
        self.assertNotIn("stop `serve`", text)
        self.assertNotIn("CONTROLLER_BUSY", text)
        self.assertNotIn("stop the controller", text.lower())

    def test_refusal_is_the_same_with_no_controller_running(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            status, out, err = run_main("--root", str(Path(tmp) / "root"), "publish")
        text = out + err
        self.assertEqual(1, status)
        self.assertIn("publication publish INTENT_ID", text)


if __name__ == "__main__":
    unittest.main()
