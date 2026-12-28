"""R21-WIZARD-INPUT: at a real terminal a wizard answer has line editing, and the prompt cannot be edited away.

The wizard runs on a pseudo-terminal here, and a small screen model reads what it draws, so a test sees what the person would see: the
rows of the step box, the prompt, and the answer after Left, Right, Home, End, Backspace and the history keys.  Without a terminal (a
pipe, an injected reader) nothing is loaded and nothing changes.
"""
from __future__ import annotations

import codecs
import fcntl
import io
import json
import os
import pty
import re
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

from forgecommand import setup_wizard as sw

ROOT = Path(__file__).resolve().parents[1]
# Makes the pseudo-terminal this process's controlling terminal, then runs the given program.
TAKE_THE_TERMINAL = "import fcntl, os, sys, termios\nfcntl.ioctl(0, termios.TIOCSCTTY, 0)\nos.execvp(sys.argv[1], sys.argv[1:])\n"
SGR = re.compile(r"\x1b\[[0-9;]*m")
LEFT, RIGHT, UP, DOWN = b"\x1b[D", b"\x1b[C", b"\x1b[A", b"\x1b[B"
HOME, END, ENTER, BACKSPACE = b"\x1b[H", b"\x1b[F", b"\r", b"\x7f"
WIDTH = 60
OUTPUT_LIMIT = 1024 * 1024

# The program a passed-through command runs here: it asks one line, then says how wide its terminal is.
PASSED = ("import os, sys\n"
          "sys.stdout.write('child question? ')\n"
          "sys.stdout.flush()\n"
          "sys.stdin.readline()\n"
          "print('child size %d' % os.get_terminal_size().columns, flush=True)\n")


class Screen:
    """What a terminal ``cols`` wide shows: enough of a VT100 for line editing (cursor moves, erase, insert, delete, deferred wrap)."""

    def __init__(self, cols: int) -> None:
        self.cols = cols
        self.rows: list[list[str]] = [[]]
        self.row = self.col = 0
        self.wrap = False
        self.escape = ""

    def lines(self) -> list[str]:
        return ["".join(row).rstrip() for row in self.rows]

    def _line(self) -> list[str]:
        while len(self.rows) <= self.row:
            self.rows.append([])
        return self.rows[self.row]

    def feed(self, text: str) -> None:
        for char in text:
            if self.escape:
                self.escape += char
                if len(self.escape) == 2 and char != "[":
                    self.escape = ""
                elif len(self.escape) > 2 and "@" <= char <= "~":
                    self._control(self.escape[2:-1], char)
                    self.escape = ""
            elif char == "\x1b":
                self.escape = char
            elif char == "\r":
                self.col, self.wrap = 0, False
            elif char == "\n":
                self.row, self.wrap = self.row + 1, False
                self._line()
            elif char == "\b":
                self.col, self.wrap = max(0, self.col - 1), False
            elif char == "\t":
                self.col = min(self.cols - 1, (self.col // 8 + 1) * 8)
            elif char >= " ":
                self._print(char)

    def _print(self, char: str) -> None:
        if self.wrap:
            self.row, self.col, self.wrap = self.row + 1, 0, False
        line = self._line()
        line.extend(" " * (self.col + 1 - len(line)))
        line[self.col] = char
        if self.col >= self.cols - 1:
            self.wrap = True
        else:
            self.col += 1

    def _control(self, parameters: str, final: str) -> None:
        if parameters.startswith("?") or final == "m":
            return
        number = int(parameters.split(";")[0] or 0)
        count = max(1, number)
        line = self._line()
        if final == "A":
            self.row = max(0, self.row - count)
        elif final == "B":
            self.row += count
        elif final == "C":
            self.col = min(self.cols - 1, self.col + count)
        elif final == "D":
            self.col = max(0, self.col - count)
        elif final == "G":
            self.col = count - 1
        elif final == "K":
            if number == 0:
                del line[self.col:]
            elif number == 2:
                line.clear()
        elif final == "J":
            if number == 0:
                del line[self.col:]
                del self.rows[self.row + 1:]
        elif final == "P":
            del line[self.col:self.col + count]
        elif final == "@":
            line[self.col:self.col] = [" "] * count
        else:
            raise AssertionError(f"the screen model does not know ESC [ {parameters} {final}")
        self.wrap = False
        self._line()


class Live:
    """The child wizard on a pseudo-terminal it controls (so Ctrl-C and a window size change reach it); every wait has a deadline."""

    def __init__(self, base: Path, actions: list[list[str]], *, framed: bool = True, cols: int = WIDTH, env: dict[str, str] | None = None) -> None:
        self.results = base / "results.jsonl"
        home = base / "home"
        home.mkdir(exist_ok=True)
        spec = {"framed": framed, "results": str(self.results), "state": str(base / "state"), "do": actions}
        environment = {key: value for key, value in os.environ.items() if not key.startswith("LC_") and key not in ("COLUMNS", "LINES")}
        environment.update(HOME=str(home), TERM="xterm-256color", LANG="C.UTF-8", INPUTRC=os.devnull,
                           PYTHONPATH=os.pathsep.join([str(ROOT / "src"), str(ROOT), os.environ.get("PYTHONPATH", "")]))
        environment.update(env or {})
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, cols, 0, 0))
        self.child = subprocess.Popen([sys.executable, "-I", "-c", TAKE_THE_TERMINAL, sys.executable, "-m", "tests.test_setup_wizard_input", "child", json.dumps(spec)],
                                      stdin=slave, stdout=slave, stderr=slave, cwd=ROOT, env=environment, start_new_session=True, close_fds=True)
        os.close(slave)
        self.master = master
        self.screen = Screen(cols)
        self.raw = b""
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")

    def _read(self, wait: float) -> bool:
        """Read what is there; False once the child's terminal is closed."""
        if not select.select([self.master], [], [], wait)[0]:
            return True
        try:
            chunk = os.read(self.master, 4096)
        except OSError:
            return False
        self.raw += chunk
        if len(self.raw) > OUTPUT_LIMIT:
            raise AssertionError("the program wrote more than the test allows")
        self.screen.feed(self.decoder.decode(chunk))
        return bool(chunk)

    def until(self, done: Callable[[], bool], what: str, timeout: float = 20.0) -> None:
        deadline = time.monotonic() + timeout
        while not done():
            if time.monotonic() > deadline or (not self._read(0.1) and not done()):
                raise AssertionError(f"never saw {what}; the screen:\n" + "\n".join(self.screen.lines()[-15:]))

    def shows(self, text: str) -> None:
        self.until(lambda: any(text in line for line in self.screen.lines()), repr(text))

    def cursor_line(self, expected: str) -> None:
        """Wait until the line the cursor is on reads ``expected``."""
        self.until(lambda: self.screen.row < len(self.screen.rows) and self.screen.lines()[self.screen.row] == expected, f"the cursor's line {expected!r}")

    def send(self, *keys: bytes) -> None:
        os.write(self.master, b"".join(keys))

    def resize(self, cols: int) -> None:
        self.screen.cols = cols
        fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack("HHHH", 40, cols, 0, 0))

    def finish(self) -> dict[str, list]:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and self._read(0.1) and self.child.poll() is None:
            pass
        code = self.child.wait(timeout=20)
        while select.select([self.master], [], [], 0)[0] and self._read(0):
            pass
        if code != 0:
            raise AssertionError(f"the child ended with {code}:\n" + "\n".join(self.screen.lines()[-20:]))
        found: dict[str, list] = {}
        for line in self.results.read_text().splitlines():
            name, value = json.loads(line)
            found.setdefault(name, []).append(value)
        return found

    def close(self) -> None:
        if self.child.poll() is None:
            self.child.kill()
            self.child.wait()
        os.close(self.master)


class PtyCase(unittest.TestCase):
    def setUp(self) -> None:
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        self.base = Path(held.name)

    def start(self, actions: list[list[str]], **options) -> Live:
        live = Live(self.base, actions, **options)
        self.addCleanup(live.close)
        return live

    def box(self, live: Live) -> list[str]:
        """The screen's lines between the lines holding ABOVE and BELOW."""
        lines = live.screen.lines()
        first = next(index for index, line in enumerate(lines) if "ABOVE" in line)
        last = next(index for index, line in enumerate(lines) if "BELOW" in line)
        return lines[first + 1:last]


def framed_rows(prompt: str, answer: str) -> list[str]:
    """The complete rows the step box shows once ``answer`` was given to ``prompt``."""
    look = sw.Look(styled=True, width=WIDTH, columns=WIDTH)
    rows, last, trailing = look.prompt_rows(prompt)
    shown = rows.split("\n")[:-1] + look.answered_rows(last, trailing, answer).split("\n")
    return [SGR.sub("", row).rstrip() for row in shown]


class EditingAtATerminal(PtyCase):
    def test_arrows_home_end_and_backspace_edit_the_answer_in_the_step_box(self) -> None:
        live = self.start([["say", "ABOVE"], ["ask", "Name: "], ["say", "BELOW"]])
        live.shows("║ Name:")
        live.send(b"helo", LEFT, b"l", HOME, b">", END, b"!!", LEFT, BACKSPACE, RIGHT, b"?")
        live.cursor_line("║ Name: >hello!?")
        live.send(ENTER)
        found = live.finish()
        self.assertEqual([">hello!?"], found["answer"])
        self.assertEqual(framed_rows("Name: ", ">hello!?"), self.box(live))

    def test_backspace_and_home_stop_at_the_prompt(self) -> None:
        live = self.start([["say", "ABOVE"], ["ask", "Name: "], ["say", "BELOW"]])
        live.shows("║ Name:")
        live.send(b"ab", BACKSPACE * 9, HOME, LEFT * 5, BACKSPACE * 3, b"z")
        live.cursor_line("║ Name: z")
        live.send(ENTER)
        self.assertEqual(["z"], live.finish()["answer"])
        self.assertEqual(framed_rows("Name: ", "z"), self.box(live))

    def test_history_recall_within_the_run_keeps_the_prompt(self) -> None:
        long = "a value that is much longer than the row of the box, so that it wraps onto a second row"
        live = self.start([["say", "ABOVE"], ["ask", "First: "], ["ask", "Second: "], ["ask", "Third: "], ["say", "BELOW"]])
        live.shows("║ First:")
        live.send(b"short one", ENTER)
        live.shows("║ Second:")
        live.send(long.encode(), ENTER)
        live.shows("║ Third:")
        live.send(b"typed", UP, UP, DOWN, UP, HOME, b">")
        live.cursor_line("║ Third: >short one")
        live.send(ENTER)
        self.assertEqual(["short one", long, ">short one"], live.finish()["answer"])
        self.assertEqual(framed_rows("First: ", "short one") + framed_rows("Second: ", long) + framed_rows("Third: ", ">short one"), self.box(live))

    def test_a_prompt_of_several_rows_is_whole_after_editing(self) -> None:
        prompt = "Give the full path of the folder that holds the example project, starting with a slash, and nothing else: "
        live = self.start([["say", "ABOVE"], ["ask", prompt], ["say", "BELOW"]])
        live.shows("nothing else:")
        live.send(b"x" * 70, HOME, b"/", END, BACKSPACE * 71, b"/example", ENTER)
        self.assertEqual(["/example"], live.finish()["answer"])
        self.assertEqual(framed_rows(prompt, "/example"), self.box(live))

    def test_answers_that_end_at_the_edge_of_the_terminal_leave_a_whole_box(self) -> None:
        used = len("║ Name: ")
        lengths = [WIDTH - used - 1, WIDTH - used, WIDTH - used + 1, 2 * WIDTH - used]
        for length in lengths:
            for keys in ((), (HOME,)):
                with self.subTest(length=length, home=bool(keys)):
                    answer = "".join(chr(ord("a") + index % 26) for index in range(length))
                    live = self.start([["say", "ABOVE"], ["ask", "Name: "], ["say", "BELOW"]])
                    live.shows("║ Name:")
                    live.send(answer.encode(), *keys)
                    live.send(ENTER)
                    self.assertEqual(answer, live.finish()["answer"][-1])
                    self.assertEqual(framed_rows("Name: ", answer), self.box(live))
                    live.results.unlink()

    def test_a_colored_yes_or_no_prompt_can_be_edited(self) -> None:
        live = self.start([["say", "ABOVE"], ["mark", "Type yes or no: "], ["say", "BELOW"]])
        live.shows("║ Type yes or no:")
        live.send(b"es", HOME, b"y")
        live.cursor_line("║ Type yes or no: yes")
        live.send(ENTER)
        self.assertEqual(["yes"], live.finish()["answer"])
        self.assertEqual(framed_rows("Type yes or no: ", "yes"), self.box(live))

    def test_the_plain_look_edits_too_and_types_no_escape_byte_of_its_own(self) -> None:
        live = self.start([["ask", "\nChoose one of these.\nName: "], ["ask", "Again: "]], framed=False)
        live.shows("Name:")
        live.send(b"typed straight", ENTER)
        live.shows("Again:")
        self.assertNotIn(b"\x1b", live.raw, "nothing but editing keys may bring an escape byte into the plain look")
        live.send(b"bc", HOME, b"a")
        live.cursor_line("Again: abc")
        live.send(ENTER)
        self.assertEqual(["typed straight", "abc"], live.finish()["answer"])
        lines = live.screen.lines()
        self.assertEqual(["", "Choose one of these.", "Name: typed straight", "Again: abc"], lines[:4])

    def test_the_plain_prompt_cannot_be_erased(self) -> None:
        live = self.start([["ask", "Name: "], ["ask", "Other: "]], framed=False)
        live.shows("Name:")
        live.send(b"one", ENTER)
        live.shows("Other:")
        live.send(UP, BACKSPACE * 10, HOME, BACKSPACE, b"two")
        live.cursor_line("Other: two")
        live.send(ENTER)
        self.assertEqual(["one", "two"], live.finish()["answer"])

    def test_a_secret_never_enters_the_history_and_no_history_file_is_written(self) -> None:
        live = self.start([["ask", "First: "], ["secret", "Secret: "], ["ask", "Next: "]])
        live.shows("First:")
        live.send(b"alpha", ENTER)
        live.shows("Secret:")
        live.until(lambda: not termios.tcgetattr(live.master)[3] & termios.ECHO, "echo turned off for the secret")     # getpass flushes what came earlier
        live.send(b"hidden-example-9182", ENTER)
        live.shows("Next:")
        live.send(UP)
        live.cursor_line("║ Next: alpha")
        live.send(UP, UP)
        live.send(ENTER)
        found = live.finish()
        self.assertEqual(["alpha", "alpha"], found["answer"])
        self.assertEqual(["hidden-example-9182"], found["secret"])
        self.assertNotIn(b"hidden-example-9182", live.raw)
        self.assertEqual([], os.listdir(self.base / "home"), "no history file, and nothing else, is written")

    def test_bracketed_paste_stays_off_so_a_pasted_line_answers_as_before(self) -> None:
        settings = self.base / "inputrc"
        settings.write_text("set enable-bracketed-paste on\n")
        live = self.start([["ask", "First: "], ["ask", "Second: "]], env={"INPUTRC": str(settings)})
        live.shows("First:")
        live.send(b"pasted line\r")
        live.shows("Second:")
        live.send(b"a\tb", ENTER)
        self.assertEqual(["pasted line", "a\tb"], live.finish()["answer"])
        self.assertNotIn(b"\x1b[?2004", live.raw)

    def test_end_of_input_and_ctrl_c_are_as_before_and_the_terminal_is_set_back(self) -> None:
        for key, name in ((b"\x04", "EOF"), (b"\x03", "CTRLC")):
            with self.subTest(name):
                live = self.start([["ask", "Name: "]])
                live.shows("║ Name:")
                if name == "CTRLC":
                    live.send(b"half")
                    live.cursor_line("║ Name: half")
                live.send(key)
                found = live.finish()
                self.assertEqual([name], found["ended"])
                self.assertEqual([True], found["modes_set_back"])
                live.results.unlink()

    def test_keys_typed_before_the_prompt_are_still_thrown_away(self) -> None:
        live = self.start([["busy", "1.0"], ["ask", "Name: "]])
        live.shows("BUSY")
        live.send(b"early\r")
        live.shows("║ Name:")
        live.send(b"later", ENTER)
        self.assertEqual(["later"], live.finish()["answer"])

    def test_a_locale_that_is_not_utf8_is_read_as_before(self) -> None:
        live = self.start([["say", "ABOVE"], ["ask", "Name: "], ["say", "BELOW"]], env={"LC_ALL": "C", "LANG": "C"})
        live.shows("Name:")
        live.send("caf\u00e9".encode(), ENTER)
        found = live.finish()
        self.assertEqual(["caf\u00e9"], found["answer"])
        self.assertEqual([False], found["editor_loaded"])
        self.assertEqual(framed_rows("Name: ", "caf\u00e9"), self.box(live))


class AWindowThatChangesSize(PtyCase):
    """Loading the line editor installs its own handler for a window size change; a passed-through command must not take it away."""

    def edit_a_long_line_after(self, live: Live) -> None:
        live.shows("Second:")
        time.sleep(0.5)
        live.send(b"b" * 50, HOME, b"a")
        live.until(lambda: live.screen.lines()[-2:] == ["Second: a" + "b" * 31, "b" * 19] or live.screen.lines()[-3:-1] == ["Second: a" + "b" * 31, "b" * 19],
                   "the line wrapped at the new width, with the typed letter at its start")
        live.send(ENTER)
        self.assertEqual("a" + "b" * 50, live.finish()["answer"][-1])

    def test_at_a_prompt_after_a_passed_through_command(self) -> None:
        live = self.start([["ask", "First: "], ["pass", ""], ["ask", "Second: "]], framed=False)
        live.shows("First:")
        live.send(b"one", ENTER)
        live.shows("child question?")
        live.send(ENTER)
        live.shows("Second:")
        time.sleep(0.3)
        live.resize(40)
        self.edit_a_long_line_after(live)

    def test_during_a_passed_through_command_which_is_told_the_new_size(self) -> None:
        live = self.start([["ask", "First: "], ["pass", ""], ["ask", "Second: "]], framed=False)
        live.shows("First:")
        live.send(b"one", ENTER)
        live.shows("child question?")
        live.resize(40)
        time.sleep(1.0)
        live.send(ENTER)
        live.shows("child size 40")
        self.edit_a_long_line_after(live)


class WithoutATerminal(unittest.TestCase):
    def run_child(self, actions: list[list[str]], typed: bytes, env: dict[str, str] | None = None) -> tuple[dict[str, list], bytes]:
        with tempfile.TemporaryDirectory() as held:
            results = Path(held) / "results.jsonl"
            spec = {"framed": False, "results": str(results), "state": str(Path(held) / "state"), "do": actions}
            environment = dict(os.environ, TERM="xterm", **(env or {}))
            environment["PYTHONPATH"] = os.pathsep.join([str(ROOT / "src"), str(ROOT), os.environ.get("PYTHONPATH", "")])
            done = subprocess.run([sys.executable, "-m", "tests.test_setup_wizard_input", "child", json.dumps(spec)], input=typed, capture_output=True, cwd=ROOT,
                                  env=environment, timeout=30, check=True)
            found: dict[str, list] = {}
            for line in results.read_text().splitlines():
                name, value = json.loads(line)
                found.setdefault(name, []).append(value)
            return found, done.stdout

    def test_a_pipe_is_read_as_before_and_the_line_editor_is_not_loaded(self) -> None:
        found, written = self.run_child([["ask", "Name: "], ["ask", "Other: "]], b"al\x1b[Dpha\nbeta\n")
        self.assertEqual(["al\x1b[Dpha", "beta"], found["answer"])
        self.assertEqual([False], found["editor_loaded"])
        self.assertEqual(b"Name: Other: FINISHED\n", written)

    def session(self, **fields) -> sw.Session:
        return sw.Session(steps=[], look=sw.Look(styled=False), out=fields.pop("out", sys.stdout), err=io.StringIO(), state_root=Path("/nonexistent"),
                          runner=sw.CommandRunner({}), **fields)

    def test_an_injected_reader_is_the_only_reader(self) -> None:
        out = io.StringIO()
        session = self.session(out=out, read_line=lambda prompt: "given")
        with mock.patch("builtins.input", side_effect=AssertionError("input() must not be used")), mock.patch.object(sw, "discard_typed_ahead"):
            self.assertEqual("given", session.ask("Name: "))
        self.assertEqual("", out.getvalue())

    def test_a_dumb_terminal_is_read_as_before(self) -> None:
        with tempfile.TemporaryDirectory() as held:
            live = Live(Path(held), [["ask", "Name: "]], framed=False, env={"TERM": "dumb"})
            try:
                live.shows("Name:")
                live.send(b"plain\r")
                found = live.finish()
            finally:
                live.close()
        self.assertEqual(["plain"], found["answer"])
        self.assertEqual([False], found["editor_loaded"])


def _child(spec: dict) -> int:
    """The wizard's side: a real Session on this process's own input and output, doing the listed things."""

    class Runner(sw.CommandRunner):
        def executable(self) -> list[str]:
            return [sys.executable, "-I", "-c", PASSED]

    def record(name: str, value: object) -> None:
        with open(spec["results"], "a", encoding="utf-8") as handle:
            handle.write(json.dumps([name, value]) + "\n")

    framed = spec["framed"]
    try:
        columns = os.get_terminal_size(1).columns
    except OSError:
        columns = 0
    session = sw.Session(steps=[], look=sw.Look(styled=framed, width=WIDTH, columns=columns), out=sys.stdout, err=sys.stderr, state_root=Path(spec["state"]),
                         runner=Runner(dict(os.environ)))
    session.framed = framed
    before = termios.tcgetattr(0) if os.isatty(0) else None
    try:
        for kind, text in spec["do"]:
            if kind == "say":
                session.say(text)
            elif kind in ("ask", "mark"):
                record("answer", session.ask(text, mark=kind == "mark"))
            elif kind == "secret":
                record("secret", session.ask_secret(text))
            elif kind == "busy":
                print("BUSY", flush=True)
                time.sleep(float(text))
            elif kind == "pass":
                session.runner.child_sink = session.show_child
                session.runner.passthrough([])
                session.runner.child_sink = None
    except EOFError:
        record("ended", "EOF")
    except KeyboardInterrupt:
        record("ended", "CTRLC")
    if before is not None:
        record("modes_set_back", termios.tcgetattr(0) == before)
    record("editor_loaded", "readline" in sys.modules)
    print("FINISHED", flush=True)
    return 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["child"]:
        sys.exit(_child(json.loads(sys.argv[2])))
    unittest.main()
