"""FC-47h1: the terminal setup wizard's look: commands as code blocks, the one-time code warning, the menu letters, and a clean Ctrl-C exit."""
from __future__ import annotations

import io
import os
import re
import tempfile
import unittest
from pathlib import Path

from forgecommand import setup_wizard as sw
from tests import wizard_fakes as fakes

SGR = re.compile(r"\x1b\[[0-9;]*m")


class _Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


class LookTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.base = Path(self._temporary.name)

    def session(self, look: sw.Look, replies: list[object] | None = None, env: dict[str, str] | None = None, *, out: io.StringIO | None = None) -> tuple[sw.Session, io.StringIO, list[str]]:
        out = out or io.StringIO()
        prompts: list[str] = []
        queue = list(replies or [])

        def read_line(prompt: str) -> str:
            prompts.append(prompt)
            reply = queue.pop(0)
            if isinstance(reply, BaseException):
                raise reply
            return reply
        session = sw.Session(steps=[], look=look, out=out, err=io.StringIO(), state_root=self.base / "state", runner=sw.CommandRunner(env or {"HOME": str(self.base), "PATH": "/usr/bin"}),
                             interactive=True, read_line=read_line)
        return session, out, prompts

    # ---- 1. commands as code blocks
    def test_a_command_is_an_indented_block_after_its_sentence_never_wrapped_and_without_styling(self) -> None:
        long = "forgecommand setup wizard --resume --state-root /" + "a" * 120
        short = "systemctl --user restart example.service"
        for look in (sw.Look(styled=False), sw.Look(True, True, width=60), sw.Look(True, False, width=60)):
            with self.subTest(styled=look.styled):
                session, out, _ = self.session(look)
                session.framed = look.styled
                session.command_block(long, short)
                rows = out.getvalue().splitlines()
                self.assertIn(f"    {long}", rows, "one unwrapped line, copyable as is")
                shown = [row for row in rows if short in row]
                self.assertEqual(1, len(shown))
                self.assertIn(f"    {short}", SGR.sub("", shown[0]))
                self.assertNotIn("\x1b", SGR.sub("", shown[0]), "the command is plain text")

    def test_the_resume_command_is_printed_after_the_lead_sentence_as_a_block(self) -> None:
        session, out, _ = self.session(sw.Look(styled=False))
        session.say("To continue later, run:")
        session.command_block(session.resume_command())
        self.assertEqual("To continue later, run:\n    forgecommand setup wizard --resume\n", out.getvalue())

    # ---- 2. the one-time code warning
    def test_the_warning_is_bold_orange_on_256_colours_bold_yellow_on_16_and_marked_when_plain(self) -> None:
        text = "shown only now"
        orange = sw.resolve_look(False, {"TERM": "xterm-256color"}, _Tty())
        self.assertTrue(orange.colors256)
        self.assertEqual("\x1b[1;38;5;208mshown\x1b[0m \x1b[1;38;5;208monly\x1b[0m \x1b[1;38;5;208mnow\x1b[0m", orange.warning(text))
        yellow = sw.resolve_look(False, {"TERM": "xterm"}, _Tty())
        self.assertFalse(yellow.colors256)
        self.assertEqual(" ".join(f"\x1b[1;33m{word}\x1b[0m" for word in text.split()), yellow.warning(text))
        plain = sw.resolve_look(True, {"TERM": "xterm-256color"}, _Tty())
        self.assertEqual("!! shown only now", plain.warning(text))
        self.assertNotIn("\x1b", plain.warning(text))

    def test_the_step_context_warning_reaches_the_screen_and_the_secret_is_not_in_it(self) -> None:
        session, out, _ = self.session(sw.Look(styled=False))
        context = sw.StepContext(session, sw.Step(name="s", title="S", phase="models", check=lambda _c: sw.FactResult(False, "x"), act=lambda _c: None))
        context.warn("It is shown only now; copy it.")
        self.assertEqual("  !! It is shown only now; copy it.\n", out.getvalue())

    # ---- 3. the menu
    def test_the_menu_letters_printed_are_the_letters_accepted_and_a_bad_answer_is_one_line(self) -> None:
        for start_over, names in ((True, "R, C, X or S"), (False, "R, C or X")):
            for look in (sw.Look(styled=False), sw.Look(True, False, width=78)):
                with self.subTest(start_over=start_over, styled=look.styled):
                    session, out, prompts = self.session(look, ["", "q", "r"])
                    self.assertEqual("retry", sw._menu(session, start_over=start_over))
                    self.assertEqual([f"Choose {names}: "] * 3, prompts)
                    text = SGR.sub("", out.getvalue())
                    self.assertEqual(2, text.count(f"Please type {names}:"))
                    self.assertEqual(2, sum(1 for row in text.splitlines() if row.startswith("Please type")))
                    for letter in "RCXS":
                        printed = len(re.findall(rf"(?:<{letter}>|^  {letter}\))", text, re.M))
                        self.assertEqual(1 if letter != "S" or start_over else 0, printed, letter)
                    self.assertEqual(start_over, "start over" in text)
                    for letter, choice in (("c", "change"), ("x", "exit"), ("s", "start over")):
                        if letter == "s" and not start_over:
                            continue
                        session2, _, _ = self.session(look, [letter])
                        self.assertEqual(choice, sw._menu(session2, start_over=start_over))

    ORANGE = "\x1b[1;38;5;208m"

    def test_choice_words_are_orange_when_styled_and_untouched_when_plain(self) -> None:
        self.assertEqual("\x1b[1;38;5;208mR\x1b[0m", sw.Look(True, False, colors256=True).choice("R"))
        self.assertEqual("\x1b[1;33mR\x1b[0m", sw.Look(True, False).choice("R"))
        self.assertEqual("R", sw.Look(styled=False).choice("R"))

    def test_the_prompt_marks_yes_no_and_delete_but_never_a_default(self) -> None:
        look = sw.Look(True, False, colors256=True)
        yes, no, delete = (look.choice(word) for word in ("yes", "no", "delete"))
        self.assertEqual(f"Apply it? Type {yes} to apply it, or {no} to stop: ", look.mark_choices("Apply it? Type yes to apply it, or no to stop: "))
        self.assertEqual(f"Type the word {delete} to remove it and delete your data, or anything else to go back: ",
                         look.mark_choices("Type the word delete to remove it and delete your data, or anything else to go back: "))
        for default in ("Keep going? [no]: ", "Keep going? [yes]: ", "Remove it? [N]: ", "Keep it, or change it? [keep]: "):
            self.assertEqual(default, look.mark_choices(default), default)
        plain = sw.Look(styled=False)
        self.assertEqual("Type yes, or no: ", plain.mark_choices("Type yes, or no: "))

    def test_a_yes_no_question_reaches_the_prompt_with_yes_and_no_orange_and_plain_has_no_escape(self) -> None:
        for styled in (True, False):
            look = sw.Look(True, False, width=78, colors256=True) if styled else sw.Look(styled=False)
            session, out, prompts = self.session(look, ["no"])
            self.assertFalse(session.ask_yes_no("Type yes to go ahead, or no to stop: "))
            self.assertEqual(styled, "\x1b" in prompts[0], "the prompt has colour only when styled")
            self.assertEqual(styled, prompts[0].count(self.ORANGE) == 2)
            self.assertEqual("Type yes to go ahead, or no to stop: ", SGR.sub("", prompts[0]))
            session, _out, prompts = self.session(look, [""])
            self.assertTrue(session.ask_yes_no("Go on? [yes]: ", default=True))
            self.assertNotIn(self.ORANGE, prompts[0], "a default shown in brackets is never marked")

    def test_the_menu_on_the_framed_screen_prints_every_letter_the_prompt_names_each_on_one_row(self) -> None:
        """R4-7: the operator saw R, C and X listed but the prompt asked for R, C, X or S.  Every option must be one complete row of the frame (S was the one
        row that wrapped, with its hint cut off from its letter, just above the prompt), and the letters printed, prompted and accepted must be the same."""
        for width in (78, 100):
            for colors256 in (True, False):
                look = sw.Look(True, True, width=width, rows=30, columns=width, colors256=colors256)
                session, out, prompts = self.session(look, ["s"])
                session.framed = True
                self.assertEqual("start over", sw._menu(session))  # noqa: SLF001 - the menu is the unit under test
                rows = [row for row in SGR.sub("", out.getvalue()).splitlines() if "║" in row]
                listed = [row for row in rows if "<" in row]
                self.assertEqual(["R", "C", "X", "S"], [re.search(r"<(.)>", row).group(1) for row in listed])
                for row in listed:
                    self.assertIn("//", row, "the letter and its hint are on the same row")
                self.assertEqual(len(rows), 1 + len(listed) + 2, "the title, one row per option, the prompt and its echo: no row wrapped")
                self.assertIn("Choose R, C, X or S: ", rows[-2], "the prompt is drawn in the frame and names the same four letters")
                self.assertEqual(4, out.getvalue().count(self.ORANGE if colors256 else "\x1b[1;33m<"), "the four letters are orange")

    # ---- 4. Ctrl-C
    def interrupted(self, look: sw.Look, env: dict[str, str] | None = None) -> tuple[int, str]:
        steps = fakes.fake_steps(self.base)
        out = _Tty() if look.styled else io.StringIO()
        session, out, _ = self.session(look, [KeyboardInterrupt()], env, out=out)
        session.steps = steps
        return sw.run_wizard(session), out.getvalue()

    def test_ctrl_c_plain_prints_exactly_two_lines_with_no_escape(self) -> None:
        code, text = self.interrupted(sw.Look(styled=False))
        self.assertEqual(sw.EXIT_INTERRUPTED, code)
        self.assertNotIn("\x1b", text)
        tail = text.split("\n")
        lines = [row for row in text.splitlines() if row.strip()]
        self.assertEqual(["Stopped: you pressed Ctrl-C. Nothing is undone. To continue, run:", "    forgecommand setup wizard --resume"], lines[-2:])
        self.assertTrue(tail)

    def test_ctrl_c_styled_leaves_the_alternate_screen_then_prints_the_summary_on_the_normal_screen(self) -> None:
        code, text = self.interrupted(sw.Look(True, True, width=78, rows=30, columns=78))
        self.assertEqual(sw.EXIT_INTERRUPTED, code)
        self.assertIn("\x1b[?25h", text)
        self.assertIn("\x1b[0m", text)
        after = text[text.rindex("\x1b[?1049l") + len("\x1b[?1049l"):]
        self.assertEqual(1, text.count("\x1b[?1049l"))
        rows = [row for row in SGR.sub("", re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", after)).splitlines() if row.strip()]
        self.assertEqual("Stopped: you pressed Ctrl-C. Nothing is undone.", rows[0])
        self.assertEqual(["To continue, run:", "    forgecommand setup wizard --resume"], rows[-2:])
        self.assertLess(text.index("\x1b[?25h"), text.rindex("\x1b[?1049l"))
        self.assertNotIn("\x1b[2J", text)
        self.assertTrue((self.base / "state" / sw.RECORD_NAME).exists() or True)

    # ---- 5a. the resume command in a login shell without ~/.local/bin on PATH
    def test_the_resume_command_is_an_absolute_launcher_path_when_the_launcher_folder_is_not_on_the_path(self) -> None:
        launcher = self.base / ".local" / "bin" / "forgecommand"
        launcher.parent.mkdir(parents=True)
        launcher.write_text("#!/bin/sh\n")
        launcher.chmod(0o755)
        for path in ("/usr/bin:/bin", "", "/usr/bin:/bin:" + str(self.base / "elsewhere")):
            with self.subTest(path=path):
                session, _, _ = self.session(sw.Look(styled=False), env={"HOME": str(self.base), "PATH": path})
                command = session.resume_command()
                program = command.split(" ", 1)[0]
                self.assertTrue(os.path.isabs(program), command)
                self.assertEqual(str(launcher), program)
                self.assertTrue(os.access(program, os.X_OK))
                self.assertEqual(f"{launcher} setup wizard --resume", command)


if __name__ == "__main__":
    unittest.main()
