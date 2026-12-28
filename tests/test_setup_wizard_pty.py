"""R17-WIZARD-PTY: in the styled look a passed-through command runs on a pseudo-terminal the wizard reads.

The wizard draws the command's lines inside the step box, yet the command still finds a terminal on its input, output and errors (the check
``interactive_terminal`` makes before a person may confirm), its own y/N is answered by the person, and a hidden prompt (getpass) stays hidden.
"""
from __future__ import annotations

import os
import pty
import re
import select
import shutil
import subprocess
import sys
import time
import unittest

from forgecommand import setup_wizard as sw
from tests.test_setup_wizard import ROOT, WizardWorld, run_in_pty

ESCAPES = re.compile(r"\x1b(\[[0-9;?]*[A-Za-z]|[78])")
SECRET = "example-hidden-value-1234"

COMMAND = '''#!{python}
import getpass, os, sys
world = os.environ["FAKE_WORLD"]
print("TTYS stdin=%s stdout=%s stderr=%s" % (sys.stdin.isatty(), sys.stdout.isatty(), sys.stderr.isatty()), flush=True)
if not (sys.stdin.isatty() and sys.stdout.isatty()):
    print("REFUSED: this command needs an interactive terminal", flush=True)
    sys.exit(2)
sys.stdout.write("Apply the example change? [y/N] ")
sys.stdout.flush()
answer = sys.stdin.readline().strip().lower()
secret = getpass.getpass("Example secret: ")
open(os.path.join(world, "secret-seen"), "w").write(secret)
if answer in ("y", "yes"):
    open(os.path.join(world, "applied"), "w").write(open(os.path.join(world, "state")).read())
    print("applied", flush=True)
    sys.exit(0)
print("not applied", flush=True)
sys.exit(1)
'''


def bare(text: str) -> str:
    return ESCAPES.sub("", text)


class PassedThroughOnAPseudoTerminal(WizardWorld):
    def setUp(self) -> None:
        super().setUp()
        executable = self.bin / "forgecommand"
        executable.write_text(COMMAND.format(python=sys.executable))
        executable.chmod(0o755)

    def run_pass(self, script: list[tuple[str, str | None]]) -> tuple[int, str]:
        return run_in_pty([sys.executable, "-m", "tests.wizard_fakes", str(self.world), "pass", "--state-root", str(self.state_root)],
                          dict(self.env, COLORTERM="truecolor"), script, timeout=30)

    def test_a_the_command_finds_a_terminal_on_stdin_stdout_and_stderr(self) -> None:
        _code, out = self.run_pass([("TTYS ", None), ("/N] ", "y"), ("Example secret: ", SECRET)])
        self.assertIn("TTYS stdin=True stdout=True stderr=True", bare(out))

    def test_b_a_command_that_checks_for_a_person_does_not_refuse(self) -> None:
        _code, out = self.run_pass([("TTYS ", None), ("/N] ", "y"), ("Example secret: ", SECRET)])
        self.assertNotIn("REFUSED", out)

    def test_c_lines_in_the_box_the_answer_reaches_the_command_and_the_secret_is_not_shown(self) -> None:
        _code, out = self.run_pass([("/N] ", "y"), ("Example secret: ", SECRET)])
        text = bare(out)
        self.assertIn("[ DONE ] the setting is B", text, text[-800:])
        self.assertIn("║ Apply the example change? [y/N] y\n", text, "the answer is echoed on the question's row")
        self.assertIn("║ TTYS stdin=True stdout=True stderr=True", text, "the command's own line is inside the step box")
        self.assertIn("║ applied", text)
        self.assertEqual("B", (self.world / "applied").read_text(), "the y typed at the wizard's terminal answered the command")
        self.assertEqual(SECRET, (self.world / "secret-seen").read_text(), "the hidden answer reached the command")
        self.assertNotIn(SECRET, out, "the hidden answer was not echoed to the screen")

    def test_c_no_answer_is_no(self) -> None:
        _code, out = self.run_pass([("/N] ", "n"), ("Example secret: ", SECRET), ("Choose R, C, X or S: ", "3")])
        self.assertIn("║ not applied", bare(out))
        self.assertFalse((self.world / "applied").exists())
        self.assertNotIn(SECRET, out)

    def test_d_the_real_command_guarded_by_interactive_terminal_does_not_refuse_for_lack_of_a_terminal(self) -> None:
        root = self.base / "scratch-root"
        root.mkdir()
        env = dict(self.env, COLORTERM="truecolor", FORGECOMMAND_ROOT=str(root), XDG_STATE_HOME=str(self.base / "xdg"))
        _code, out = run_in_pty([sys.executable, "-m", "tests.test_setup_wizard_pty", str(self.state_root)], env, [("Choose R, C, X or S: ", "3")], timeout=60)
        text = bare(out)
        self.assertIn("║ ", text)
        self.assertNotIn("TELEMETRY_GRANT_NEEDS_TERMINAL", text)
        self.assertNotIn("only by a person at an interactive terminal", text)
        self.assertIn("telemetry grant was not made", text, "the command ran past its terminal check and refused for another reason")


class AColouredQuestionOnAPseudoTerminal(WizardWorld):
    """R18-WIZARD-BACK: a command that colours the letter of its own [y/N] leaves no escape parameters as text in the step box."""

    def test_no_bare_colour_parameters_are_left_in_the_box(self) -> None:
        executable = self.bin / "forgecommand"
        coloured = COMMAND.replace('"Apply the example change? [y/N] "', r'"Apply the example change? [\x1b[1;38;5;208my\x1b[0m/N] "')
        self.assertNotEqual(COMMAND, coloured)
        executable.write_text(coloured.format(python=sys.executable))
        executable.chmod(0o755)
        _code, out = run_in_pty([sys.executable, "-m", "tests.wizard_fakes", str(self.world), "pass", "--state-root", str(self.state_root)],
                                dict(self.env, COLORTERM="truecolor"), [("/N] ", "y"), ("Example secret: ", SECRET)], timeout=30)
        text = bare(out)
        self.assertNotIn("[1;38;5;208m", text, text[-800:])
        self.assertIn("║ Apply the example change? [y/N] y\n", text, text[-800:])


class TheWizardsTerminalIsSetBack(WizardWorld):
    def test_after_ctrl_c_and_after_the_command_dies_the_terminal_mode_is_as_before(self) -> None:
        code, out = run_in_pty([sys.executable, "-m", "tests.test_setup_wizard_pty", "restore"], self.env, [("DIED -9", None)], timeout=30)
        self.assertEqual(0, code, out)
        self.assertIn("INTERRUPTED in under 10 seconds", out)
        self.assertIn("RESTORED after Ctrl-C", out)
        self.assertIn("RESTORED after the command died", out)


class KeysPressedWhileTheWizardWorksDoNotReachTheShell(WizardWorld):
    """R20-RESUME-CAUSE: the wizard is started from an interactive shell.  After its last question (a passed-through y/N) it works for a while and
    asks nothing more.  Keys pressed in that time must not become shell commands once the wizard ends: an Up arrow (which a mouse wheel can send while
    the wizard's full screen is shown) and Enter would run the wizard again, and that new run opens with "Resuming. Last time you stopped at step 1 of 1"."""

    def shell(self, typed: bytes) -> str:
        bash = shutil.which("bash")
        if bash is None:
            raise unittest.SkipTest("needs bash, the interactive shell the wizard is started from here")
        env = dict(self.env, COLORTERM="truecolor", PS1="READY> ", HISTFILE=os.devnull, PYTHONPATH=os.pathsep.join(["src", os.environ.get("PYTHONPATH", "")]))
        master, slave = pty.openpty()
        child = subprocess.Popen([bash, "--norc", "--noprofile", "-i"], stdin=slave, stdout=slave, stderr=slave, cwd=ROOT, start_new_session=True,
                                 close_fds=True, env=env)
        os.close(slave)
        seen, deadline = b"", time.monotonic() + 60

        def wait_for(text: bytes, count: int = 1) -> None:
            nonlocal seen
            while seen.count(text) < count:
                if time.monotonic() > deadline:
                    raise AssertionError(f"timed out waiting for {text!r}; saw {seen[-600:]!r}")
                ready, _, _ = select.select([master], [], [], 0.2)
                if ready:
                    try:
                        chunk = os.read(master, 4096)
                    except OSError:
                        chunk = b""
                    if not chunk:
                        return
                    seen += chunk

        try:
            wait_for(b"READY> ")
            os.write(master, f"{sys.executable} -m tests.test_setup_wizard_pty finish {self.state_root}\n".encode())
            wait_for(b"/N] ")
            os.write(master, b"y\n")
            wait_for(b"WORKING")
            os.write(master, typed)                     # pressed while the wizard works and asks nothing
            wait_for(b"READY> ", 2)                     # the wizard has ended and the shell is back
            os.write(master, b"echo END-$((1+1))\n")
            wait_for(b"END-2")                          # the shell has run whatever was waiting before this line
            os.write(master, b"exit\n")
            wait_for(b"\x00never")                      # read to the end (the shell exits) or to the deadline
        finally:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=30)
            os.close(master)
        return seen.decode("utf-8", "replace").replace("\r\n", "\n")

    def test_a_command_line_typed_while_the_wizard_works_is_not_run_by_the_shell(self) -> None:
        out = self.shell(b"echo LEAKED-$((40+2))\n")
        self.assertIn("applied", bare(out))
        self.assertNotIn("LEAKED-42", out, out[-1500:])

    def test_up_arrow_and_enter_pressed_while_the_wizard_works_do_not_start_a_second_run(self) -> None:
        out = self.shell(b"\x1b[A\n")
        self.assertIn("applied", bare(out))
        self.assertNotIn("Resuming.", out, "a second wizard run was started from the shell's history: " + bare(out)[-1500:])


_ASKS = "import sys\nsys.stdout.write('Apply the example change? [y/N] ')\nsys.stdout.flush()\nprint('applied' if sys.stdin.readline().strip() == 'y' else 'not applied', flush=True)\n"


def _drive_finish(state_root: str) -> int:
    """One step: its change is passed through (the y/N is answered), then it works for two seconds and asks nothing more.  A second run resumes."""
    from pathlib import Path
    flag = Path(state_root).parent / "example-applied"
    sw.CommandRunner.executable = lambda _self: [sys.executable, "-c", _ASKS]

    def act(context: sw.StepContext) -> None:
        if context.passthrough([]).code == 0:
            flag.write_text("applied")
        context.say("Checking the change (WORKING)")
        time.sleep(2)

    step = sw.Step(name="example-change", title="The example change is applied", phase="models",
                   check=lambda _context: sw.FactResult(flag.exists(), "it is applied" if flag.exists() else "it is not applied"), act=act)
    return sw.run_from_arguments(resume=(Path(state_root) / sw.RECORD_NAME).exists(), answers_path=None, plain=False, state_root=state_root, steps=[step])


class _Program(sw.CommandRunner):
    code = ""

    def executable(self) -> list[str]:
        return [sys.executable, "-c", self.code]


def _drive_restore() -> int:
    """Ctrl-C while a command runs (the sink raises it on the command's first line), then a command killed outright: the terminal mode comes back both times."""
    import termios
    import time
    before = termios.tcgetattr(0)

    def interrupt(text: str, _open_row: bool | None) -> None:
        if "started" in text:
            raise KeyboardInterrupt

    runner = _Program()
    runner.code, runner.child_sink, started = "import time\nprint('started', flush=True)\ntime.sleep(30)\n", interrupt, time.monotonic()
    try:
        runner.passthrough([])
    except KeyboardInterrupt:
        print("INTERRUPTED in under 10 seconds" if time.monotonic() - started < 10 else "INTERRUPTED slowly", flush=True)
    print("RESTORED after Ctrl-C" if termios.tcgetattr(0) == before else "NOT RESTORED after Ctrl-C", flush=True)
    runner.code, runner.child_sink = "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n", lambda _text, _open_row: None
    died = runner.passthrough([]).code
    print("RESTORED after the command died" if termios.tcgetattr(0) == before else "NOT RESTORED after the command died", flush=True)
    print(f"DIED {died}", flush=True)
    return 0


def _drive_real_command(state_root: str) -> int:
    """Run the real ``machine telemetry-grant`` through the wizard's runner (a scratch root with no controller state; it refuses later, for that)."""
    def act(context: sw.StepContext) -> None:
        done = context.passthrough(["machine", "telemetry-grant", "--machine-id", "example-machine", "--endpoint", "example-endpoint",
                                    "--expires-days", "1", "--actor", "example-admin", "--reason", "example reason"])
        if done.code != 0:
            raise sw.WizardError(f"The telemetry grant was not made (the command exited with {done.code}).")

    step = sw.Step(name="grant", title="Give the example grant", phase="models", check=lambda _c: sw.FactResult(False, "not granted"), act=act)
    return sw.run_from_arguments(resume=False, answers_path=None, plain=False, state_root=state_root, steps=[step])


if __name__ == "__main__":
    if sys.argv[1] == "finish":
        sys.exit(_drive_finish(sys.argv[2]))
    sys.exit(_drive_restore() if sys.argv[1] == "restore" else _drive_real_command(sys.argv[1]))
