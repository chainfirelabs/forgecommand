"""FUN-08: a closed stdout pipe (`forgecommand task list --json | head -1`) ends both entry points with exit 0 and nothing on stderr.

A real pipe, a real child interpreter; the child's ``main`` is replaced by a stand-in that prints many lines.  The installed launcher is never run."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CHILD = """\
import sys

import forgecommand.cli
import forgecommand.worker.main
import forgecommand.entry as entry

def main():
    for number in range(20000):
        print("line " + str(number) * 8)
    return 0

forgecommand.cli.main = main
forgecommand.worker.main.main = main
raise SystemExit(getattr(entry, sys.argv[1])())
"""


class EntryBrokenPipeTests(unittest.TestCase):
    def run_entry(self, name: str) -> tuple[int, bytes, bytes]:
        with tempfile.TemporaryDirectory() as folder:
            script = Path(folder) / "child.py"
            script.write_text(CHILD, encoding="utf-8")
            env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
            child = subprocess.Popen([sys.executable, "-B", str(script), name], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            assert child.stdout is not None
            first = child.stdout.read(1)
            child.stdout.close()
            _out, err = child.communicate(timeout=60)
            self.assertEqual(b"l", first)
            return child.returncode, first, err

    def test_cli_exits_zero_quietly(self) -> None:
        code, _first, err = self.run_entry("cli")
        self.assertEqual((0, b""), (code, err))

    def test_worker_exits_zero_quietly(self) -> None:
        code, _first, err = self.run_entry("worker")
        self.assertEqual((0, b""), (code, err))


if __name__ == "__main__":
    unittest.main()
