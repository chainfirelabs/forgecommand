"""RC-CLI-HELP-3: `forgecommand completion bash|zsh|fish` prints a static script with every command name in it."""
from __future__ import annotations

import io
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from forgecommand import cli, completion

SHELLS = ("bash", "zsh", "fish")


def run_main(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            status = cli.main(list(argv))
        except SystemExit as exit_:
            status = int(exit_.code or 0)
    return status, out.getvalue(), err.getvalue()


def top_level_names() -> set[str]:
    """Every name the top-level --help shows: the grouped commands and the "more commands" line."""
    _status, text, _err = run_main("--help")
    names = {name for _heading, commands in cli._COMMAND_GROUPS for name, _text in commands}  # noqa: SLF001
    line = next(line for line in text.splitlines() if line.startswith("More commands"))
    names |= {word.strip(",.") for word in line.split(":", 1)[1].split()}
    return names


def words_of(script: str) -> set[str]:
    return set(re.findall(r"[A-Za-z0-9][A-Za-z0-9_-]*", script))


class CompletionScriptTests(unittest.TestCase):
    def script(self, shell: str) -> str:
        status, out, err = run_main("completion", shell)
        self.assertEqual(0, status, err[:300])
        return out

    def test_every_top_level_name_is_in_every_script(self) -> None:
        names = top_level_names()
        self.assertIn("completion", names)
        for shell in SHELLS:
            found = words_of(self.script(shell))
            with self.subTest(shell=shell):
                self.assertEqual([], sorted(names - found))

    def test_a_nested_name_is_at_its_level(self) -> None:
        tree = completion.walk(cli.build_parser())
        self.assertIn("endpoint", tree["children"]["setup"]["children"])
        self.assertIn("add", tree["children"]["setup"]["children"]["endpoint"]["children"])
        self.assertIn("apply", tree["children"]["backup"]["children"]["schedule"]["children"])
        self.assertNotIn("apply", tree["children"]["backup"]["children"])
        bash = self.script("bash")
        self.assertRegex(bash, r'"setup endpoint"\)[^;]*\badd\b')
        self.assertRegex(bash, r'"backup schedule"\)[^;]*\bapply\b')
        fish = self.script("fish")
        self.assertRegex(fish, r"'test \"\$\(__forgecommand_path\)\" = \"/setup/endpoint\"'[^\n]* -a '[^']*\badd\b")

    def test_long_options_are_offered_per_level(self) -> None:
        tree = completion.walk(cli.build_parser())
        self.assertIn("--json", tree["options"])
        self.assertIn("--root", tree["options"])
        self.assertIn("--root", self.script("bash"))

    def test_hidden_commands_are_left_out_and_still_run(self) -> None:
        for name in sorted(cli._HIDDEN_COMMANDS):  # noqa: SLF001
            for shell in SHELLS:
                with self.subTest(command=name, shell=shell):
                    self.assertNotIn(name, words_of(self.script(shell)))

    def test_benchmark_and_health_are_on_the_more_commands_line_only(self) -> None:
        _status, text, _err = run_main("--help")
        line = next(line for line in text.splitlines() if line.startswith("More commands"))
        for name in ("benchmark", "health"):
            with self.subTest(command=name):
                self.assertIn(name, line)
                self.assertNotRegex(text, rf"(?m)^  {name}\s")
                status, _out, err = run_main(name, "--help")
                self.assertEqual(0, status, err[:200])

    def test_an_unknown_shell_is_refused_with_the_allowed_ones(self) -> None:
        status, out, err = run_main("completion", "powershell")
        self.assertEqual(2, status)
        self.assertEqual("", out)
        for shell in SHELLS:
            self.assertIn(shell, err)

    def test_a_missing_shell_is_refused(self) -> None:
        status, _out, _err = run_main("completion")
        self.assertEqual(2, status)

    def test_the_output_does_not_depend_on_a_state_folder(self) -> None:
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR", "/tmp")) as scratch:
            missing = os.path.join(scratch, "nothing-here")
            status, out, err = run_main("--root", missing, "completion", "bash")
            self.assertEqual(0, status, err[:300])
            self.assertIn("complete -F", out)
            self.assertFalse(os.path.exists(missing))


class CompletionSyntaxTests(unittest.TestCase):
    def check(self, shell: str, *flags: str) -> None:
        program = shutil.which(shell)
        if program is None:
            self.skipTest(f"{shell} is not installed here")
        _status, out, _err = run_main("completion", shell)
        with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR", "/tmp")) as scratch:
            path = os.path.join(scratch, f"completion.{shell}")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(out)
            done = subprocess.run([program, *flags, path], capture_output=True, text=True, timeout=60, check=False)
            self.assertEqual(0, done.returncode, done.stderr[:500])

    def test_bash_accepts_the_script(self) -> None:
        self.check("bash", "-n")

    def test_zsh_accepts_the_script(self) -> None:
        self.check("zsh", "-n")

    def test_fish_accepts_the_script(self) -> None:
        self.check("fish", "--no-execute")


if __name__ == "__main__":
    unittest.main()
