"""FC-49f (D9): the styled setup wizard draws in the alternate screen and leaves it once on every exit, then prints a short summary on the normal screen."""
from __future__ import annotations

import io
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import setup_wizard as sw
from tests import wizard_fakes as fakes

ENTER, LEAVE = "\x1b[?1049h", "\x1b[?1049l"
BORDER = re.compile(r"[│┃║┌┐└┘╭╮╰╯─━═]")
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[78]")


class AlternateScreenTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.base = Path(self._temporary.name)
        self.world = self.base / "world"
        self.world.mkdir()

    def run_on_terminal(self, replies: list[object], *, state_root: Path | None = None, patch: object = None) -> tuple[str, int | None, BaseException | None]:
        master, slave = os.openpty()
        out = os.fdopen(slave, "w", buffering=1)
        queue = list(replies)

        def read_line(_prompt: str) -> str:
            reply = queue.pop(0)
            if isinstance(reply, BaseException):
                raise reply
            return str(reply)
        (self.world / "fail-second").write_text("")
        steps = [fakes.simple_step(self.world, "first", "prerequisites"), fakes.simple_step(self.world, "second", "models")]
        session = sw.Session(steps=steps, look=sw.Look(True, False, width=70, rows=24), out=out, err=io.StringIO(), state_root=state_root or self.base / "state",
                             runner=sw.CommandRunner({"HOME": str(self.base), "PATH": "/usr/bin"}), interactive=True, read_line=read_line)
        code: int | None = None
        error: BaseException | None = None
        try:
            if patch is not None:
                with patch:  # type: ignore[attr-defined]
                    code = sw.run_wizard(session)
            else:
                code = sw.run_wizard(session)
        except Exception as exc:  # noqa: BLE001 - the test inspects what the wizard printed before the error left it
            error = exc
        out.flush()
        os.set_blocking(master, False)
        data = b""
        try:
            while chunk := os.read(master, 65536):
                data += chunk
        except (BlockingIOError, OSError):
            pass
        os.close(master)
        out.close()
        return data.decode("utf-8", "replace"), code, error

    def check_screen(self, text: str) -> str:
        self.assertEqual(1, text.count(ENTER))
        self.assertEqual(1, text.count(LEAVE), "the alternate screen is left exactly once")
        self.assertLess(text.index(ENTER), text.index("STEP 1 OF 2"), "entered before any frame")
        after = text[text.rindex(LEAVE) + len(LEAVE):]
        self.assertIsNone(BORDER.search(ANSI.sub("", after)), "no frame is drawn after leaving")
        self.assertIn("setup wizard", after, "the resume command")
        self.assertIn("Stopped at step 2 of 2.", after)
        self.assertIn("Done this run:\n  - Step 1: Set up first\n", after.replace("\r\n", "\n"))
        return after

    def test_x_at_the_menu(self) -> None:
        text, code, _error = self.run_on_terminal(["x"])
        self.assertEqual(sw.EXIT_NOT_COMPLETE, code)
        self.check_screen(text)

    def test_ctrl_c(self) -> None:
        text, code, _error = self.run_on_terminal([KeyboardInterrupt()])
        self.assertEqual(sw.EXIT_INTERRUPTED, code)
        after = self.check_screen(text)
        self.assertTrue(after.lstrip().startswith("Stopped: you pressed Ctrl-C. Nothing is undone."))
        self.assertEqual("To continue, run:", after.rstrip().splitlines()[-2].strip(), "the command comes last")

    def test_end_of_input(self) -> None:
        text, code, _error = self.run_on_terminal([EOFError()])
        self.assertEqual(sw.EXIT_NOT_COMPLETE, code)
        self.check_screen(text)

    def test_a_wizard_error(self) -> None:
        blocker = self.base / "blocker"
        blocker.write_text("")
        text, code, _error = self.run_on_terminal([], state_root=blocker / "state")
        self.assertEqual(sw.EXIT_NOT_COMPLETE, code)
        self.assertEqual(1, text.count(LEAVE))
        after = text[text.rindex(LEAVE) + len(LEAVE):]
        self.assertIsNone(BORDER.search(ANSI.sub("", after)))
        self.assertIn("Stopped at step 1 of 2.", after)
        self.assertIn("setup wizard", after)
        self.assertIn("Stopped: The resume record could not be saved in", after, "the cause survives the screen switch")
        self.assertIn("setup wizard", after.rstrip().splitlines()[-1], "the command is last")

    def test_a_stop_for_a_person_names_the_reason_on_the_normal_screen(self) -> None:
        master, slave = os.openpty()
        out = os.fdopen(slave, "w", buffering=1)
        step = fakes.simple_step(self.world, "first", "prerequisites", never=True)
        session = sw.Session(steps=[step], look=sw.Look(True, False, width=70, rows=24), out=out, err=io.StringIO(), state_root=self.base / "state",
                             runner=sw.CommandRunner({"HOME": str(self.base), "PATH": "/usr/bin"}), interactive=True, read_line=lambda _p: "x")
        session.answers = sw.Answers(confirmations={}, inputs={})
        self.assertEqual(sw.EXIT_NOT_COMPLETE, sw.run_wizard(session))
        out.flush()
        os.set_blocking(master, False)
        data = b""
        try:
            while chunk := os.read(master, 65536):
                data += chunk
        except (BlockingIOError, OSError):
            pass
        os.close(master)
        out.close()
        text = data.decode("utf-8", "replace")
        self.assertEqual(1, text.count(LEAVE))
        after = text[text.rindex(LEAVE) + len(LEAVE):]
        self.assertIn("Stopped: this step is never run from an answers file", after)

    def test_an_unexpected_exception_still_leaves_once(self) -> None:
        text, code, error = self.run_on_terminal([], patch=mock.patch.object(sw, "_persist", side_effect=RuntimeError("boom")))
        self.assertIsNone(code)
        self.assertIsInstance(error, RuntimeError)
        self.assertEqual(1, text.count(LEAVE))
        self.assertIn("setup wizard", text[text.rindex(LEAVE):])

    def test_plain_output_has_no_screen_switch_and_is_unchanged(self) -> None:
        out = io.StringIO()
        (self.world / "fail-second").write_text("")
        steps = [fakes.simple_step(self.world, "first", "prerequisites"), fakes.simple_step(self.world, "second", "models")]
        session = sw.Session(steps=steps, look=sw.Look(styled=False), out=out, err=io.StringIO(), state_root=self.base / "state",
                             runner=sw.CommandRunner({"HOME": str(self.base), "PATH": "/usr/bin"}), interactive=True, read_line=lambda _p: "x")
        self.assertEqual(sw.EXIT_NOT_COMPLETE, sw.run_wizard(session))
        text = out.getvalue()
        self.assertNotIn("\x1b", text)
        self.assertIn("Stopped at step 2 of 2. Nothing was undone.", text)
        self.assertNotIn("Done this run", text)
        self.assertTrue(text.rstrip().endswith("Not complete: setup is not complete."))


if __name__ == "__main__":
    unittest.main()
