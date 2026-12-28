"""FR-40: the test-speed fixtures change how scratch databases are created, never what production does."""
from __future__ import annotations

import ast
import contextlib
import io
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand.database import CURRENT_SCHEMA_VERSION, Database
from scripts import run_tests_parallel as runner
from tests import fast_fixtures

ROOT = Path(__file__).resolve().parents[1]


def shape(path: Path) -> list[tuple]:
    with closing(sqlite3.connect(path)) as connection:
        return [tuple(row) for row in connection.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name")]


class ScratchDatabaseTests(unittest.TestCase):
    def test_production_synchronous_default_is_full_and_nothing_in_src_lowers_it(self) -> None:
        """Checked in a clean interpreter, so no test-module patch can mask the production default."""
        code = (
            "import sys, tempfile, pathlib\n"
            "from forgecommand.database import Database\n"
            "assert Database.synchronous == 'FULL', Database.synchronous\n"
            "with tempfile.TemporaryDirectory() as d:\n"
            "    db = Database(pathlib.Path(d) / 'state' / 'controller.sqlite3'); db.migrate()\n"
            "    connection = db.connect()\n"
            "    print(connection.execute('PRAGMA synchronous').fetchone()[0]); connection.close()\n"
        )
        environment = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
        result = subprocess.run([sys.executable, "-c", code], env=environment, capture_output=True, text=True, check=True)
        self.assertEqual("2", result.stdout.strip(), "PRAGMA synchronous must report FULL (2) for a production database")
        offenders = []
        for path in sorted((ROOT / "src" / "forgecommand").rglob("*.py")):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Constant) and isinstance(node.value, str) and "synchronous" in node.value.lower() and "pragma" in node.value.lower():
                    offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}")
        self.assertEqual({"src/forgecommand/database.py"}, {item.split(":")[0] for item in offenders}, "only Database.connect sets synchronous")

    def test_unsupported_synchronous_mode_is_refused(self) -> None:
        class Reckless(Database):
            synchronous = "OFF"

        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(Exception, "unsupported SQLite synchronous mode"):
                Reckless(Path(directory) / "state" / "controller.sqlite3").connect()

    def test_scratch_mode_is_a_patch_that_ends_with_its_cleanups(self) -> None:
        self.assertEqual("FULL", Database.synchronous)
        real_migrate = Database._migrate_unlocked
        case = unittest.TestCase()
        fast_fixtures.use_scratch_databases(case)
        try:
            self.assertEqual("NORMAL", Database.synchronous)
            with tempfile.TemporaryDirectory() as directory:
                scratch = Database(Path(directory) / "state" / "controller.sqlite3")
                scratch.migrate()
                with closing(scratch.connect()) as connection:
                    self.assertEqual(1, connection.execute("PRAGMA synchronous").fetchone()[0])
        finally:
            case.doCleanups()
        self.assertEqual("FULL", Database.synchronous)
        self.assertIs(real_migrate, Database._migrate_unlocked)
        with tempfile.TemporaryDirectory() as directory:
            production = Database(Path(directory) / "state" / "controller.sqlite3")
            production.migrate()
            with closing(production.connect()) as connection:
                self.assertEqual(2, connection.execute("PRAGMA synchronous").fetchone()[0])

    def test_template_copy_is_a_complete_current_schema_database_without_sidecars(self) -> None:
        template = fast_fixtures.template_database()
        self.assertEqual([], [path.name for path in template.parent.iterdir() if path.name.startswith(template.name) and path != template],
                         "the template must have no WAL, shared-memory or journal sidecar")
        with closing(sqlite3.connect(template)) as connection:
            self.assertEqual(CURRENT_SCHEMA_VERSION, connection.execute("PRAGMA user_version").fetchone()[0])
            self.assertEqual("delete", connection.execute("PRAGMA journal_mode").fetchone()[0])
        with tempfile.TemporaryDirectory() as directory:
            real = Database(Path(directory) / "real" / "controller.sqlite3")
            real.migrate()  # the real 40-script replay
            case = unittest.TestCase()
            fast_fixtures.use_scratch_databases(case)
            try:
                copied = Database(Path(directory) / "copied" / "controller.sqlite3")
                copied.migrate()  # seeded from the template, then verified by the real runner
            finally:
                case.doCleanups()
            self.assertEqual(sorted(path.name for path in real.path.parent.iterdir()), sorted(path.name for path in copied.path.parent.iterdir()),
                             "a seeded database leaves the same files (including the migrate lock file) as a real fresh migration")
            self.assertEqual(shape(real.path), shape(copied.path), "a template-seeded database must be structurally identical to a freshly migrated one")
            with closing(copied.connect()) as connection:  # the normal open path verifies the copy completely
                self.assertEqual("ok", connection.execute("PRAGMA integrity_check").fetchone()[0])

    def test_existing_databases_are_never_replaced_by_the_template(self) -> None:
        case = unittest.TestCase()
        fast_fixtures.use_scratch_databases(case)
        try:
            with tempfile.TemporaryDirectory() as directory:
                scratch = Database(Path(directory) / "state" / "controller.sqlite3")
                scratch.migrate()
                with closing(scratch.connect()) as connection:
                    connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('marker','kept','now')")
                scratch.migrate()
                with closing(scratch.connect()) as connection:
                    self.assertEqual("kept", connection.execute("SELECT value FROM controller_metadata WHERE key='marker'").fetchone()[0])
        finally:
            case.doCleanups()

    def test_template_repository_copy_is_an_independent_one_commit_repository(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            first, second = Path(directory) / "a", Path(directory) / "b"
            fast_fixtures.make_repository(first)
            fast_fixtures.make_repository(second, readme="other\n")
            def git(repo, *args):
                return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()
            self.assertEqual("base", git(first, "log", "-1", "--format=%s"))
            self.assertEqual("1", git(first, "rev-list", "--count", "HEAD"))
            self.assertEqual("main", git(first, "symbolic-ref", "--short", "HEAD"))
            self.assertEqual("test@example.invalid", git(first, "config", "user.email"))
            self.assertEqual("", git(first, "status", "--porcelain"))
            self.assertEqual("other\n", (second / "README.md").read_text())
            (first / "extra.txt").write_text("x")
            git(first, "add", "extra.txt")
            git(first, "commit", "-qm", "more")
            self.assertEqual("1", git(second, "rev-list", "--count", "HEAD"), "copies never share state with each other or the template")


class ParallelRunnerTests(unittest.TestCase):
    def test_slow_tag_is_read_without_importing_the_module(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tagged, plain, false_tag = (Path(directory) / name for name in ("test_a.py", "test_b.py", "test_c.py"))
            tagged.write_text("raise RuntimeError('never imported')\nSLOW_END_TO_END = True\n")
            plain.write_text("x = 1\n")
            false_tag.write_text("SLOW_END_TO_END = False\n")
            self.assertEqual([True, False, False], [runner.is_slow(path) for path in (tagged, plain, false_tag)])
        self.assertTrue(runner.is_slow(ROOT / "tests" / "test_final_validation.py"))
        self.assertFalse(runner.is_slow(ROOT / "tests" / "test_states.py"))

    def test_a_module_names_its_own_timeout_when_it_is_longer_than_the_runner_default(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            long_one, plain, shorter = (Path(directory) / name for name in ("test_a.py", "test_b.py", "test_c.py"))
            long_one.write_text("raise RuntimeError('never imported')\nMODULE_TIMEOUT_SECONDS = 7200\n")
            plain.write_text("x = 1\n")
            shorter.write_text("MODULE_TIMEOUT_SECONDS = 10\n")
            self.assertEqual([7200.0, 1800.0, 1800.0], [runner.module_timeout(path, 1800.0) for path in (long_one, plain, shorter)])
        self.assertEqual(1800.0, runner.module_timeout(ROOT / "tests" / "test_guide_commands.py", 600.0))
        self.assertEqual(1800.0, runner.module_timeout(ROOT / "tests" / "test_guide_commands_rest.py", 600.0))

    def test_every_discovered_module_is_a_real_test_file_and_the_end_to_end_set_is_tagged(self) -> None:
        modules = runner.discover_modules()
        self.assertGreater(len(modules), 100)
        self.assertEqual({"test_final_validation", "test_guide_commands", "test_guide_commands_access", "test_guide_commands_administer", "test_guide_commands_assessmentruns",
                          "test_guide_commands_assessments", "test_guide_commands_rest", "test_rc_e3b_review_stop_ledger", "test_rc_f3_folders_proof", "test_rc_f3_loss_proof", "test_slice6_environment_advance"},
                         {path.stem for path in modules if runner.is_slow(path)})

    def test_a_passing_module_succeeds_and_a_failing_or_empty_one_fails(self) -> None:
        slot = tempfile.TemporaryDirectory()
        self.addCleanup(slot.cleanup)
        outcome = runner.run_module(ROOT / "tests" / "test_states.py", Path(slot.name), 120, runner.Registry())
        self.assertTrue(outcome.ok, outcome.output)
        self.assertGreater(outcome.tests, 0)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(0, runner.main(["test_states", "--workers", "2"]))
        failing = runner.Outcome(module="x", returncode=1, tests=3)
        empty = runner.Outcome(module="x", returncode=0, tests=0)
        timed_out = runner.Outcome(module="x", returncode=0, tests=3, timed_out=True)
        self.assertEqual([False, False, False, True], [failing.ok, empty.ok, timed_out.ok, runner.Outcome(module="x", returncode=0, tests=1).ok])

    def test_workers_get_their_own_cache_and_runtime_directories(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "tests").mkdir()
            module = Path(directory) / "tests" / "test_probe.py"
            module.write_text(
                "import os, unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_env(self):\n"
                "        print('PREFIX=' + os.environ['PYTHONPYCACHEPREFIX']); print('RUNTIME=' + os.environ['XDG_RUNTIME_DIR'])\n"
                "        self.assertEqual(0o700, os.stat(os.environ['XDG_RUNTIME_DIR']).st_mode & 0o777)\n"
            )
            original = (runner.ROOT, runner.TESTS)
            runner.ROOT, runner.TESTS = Path(directory), Path(directory) / "tests"
            try:
                slots = [Path(tempfile.mkdtemp(dir=directory)) for _ in range(2)]
                outcomes = [runner.run_module(module, slot, 60, runner.Registry()) for slot in slots]
            finally:
                runner.ROOT, runner.TESTS = original
            for outcome, slot in zip(outcomes, slots):
                self.assertTrue(outcome.ok, outcome.output)
                self.assertIn(f"PREFIX={slot / 'pycache'}", outcome.output)
                runtime = re.search(r"RUNTIME=(\S+)", outcome.output).group(1)
                self.assertFalse(runtime.startswith(str(slot)), runtime)       # a short private directory, not under the long slot (B5)
                self.assertLessEqual(len(runtime), len("/tmp/x" + "0" * 8), runtime)
                self.assertFalse(os.path.exists(runtime), runtime)             # the runner removed it after the module


if __name__ == "__main__":
    unittest.main()
