"""F-056: the quick suite judges the test-writing and repair cases by behaviour, not by the wording of the code.

The checks run through the controller's own check runner (``verification.run_checks``); here its sandbox argv is the deterministic
test double used by the other end-to-end tests.  The candidate tree is only ever read: the mutation runs on a throwaway copy.
"""
from __future__ import annotations

import hashlib
import io
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import qualification_run as run
from forgecommand import qualification_suite as suite
from forgecommand import verification
from tests.check_sandbox_double import passthrough_check_argv

TEST_PATH = "tests/test_calc_extra.py"
IMPORT_MODULE_STYLE = (
    "import unittest\n\nimport calc\n\n\nclass Extra(unittest.TestCase):\n    def test_add_negative(self):\n        self.assertEqual(calc.add(-1, 1), 0)\n")
FROM_IMPORT_STYLE = (
    "import unittest\nfrom calc import add\n\n\nclass TestCalcExtra(unittest.TestCase):\n    def test_add_negative(self):\n        self.assertEqual(add(-1, 1), 0)\n")
TRIVIAL = "import unittest\n\n\nclass Extra(unittest.TestCase):\n    def test_add_negative(self):\n        self.assertTrue(True)\n"
WRONG_EXPECTATION = "import unittest\nfrom calc import add\n\n\nclass Extra(unittest.TestCase):\n    def test_add_negative(self):\n        self.assertEqual(add(-1, 1), 5)\n"
WRONG_NAME = IMPORT_MODULE_STYLE.replace("test_add_negative", "test_negative_numbers")
MODULE_LEVEL = "import calc\n\n\ndef test_add_negative():\n    assert calc.add(-1, 1) == 0\n"
BROKEN_SYNTAX = "def test_add_negative(:\n"
# The words the old check required are present, the behaviour is not.
WORDING_ONLY = "import unittest\n\n\nclass Extra(unittest.TestCase):\n    def test_add_negative(self):\n        self.assertTrue(True)  # calc.add(-1, 1) == 0\n"


def tree_archive(root: Path) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for path in sorted(root.rglob("*")):
            relative = path.relative_to(root)
            if "__pycache__" not in relative.parts and ".git" not in relative.parts:
                archive.add(path, arcname=str(relative), recursive=False)
    return buffer.getvalue()


def tree_digest(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        if "__pycache__" in path.parts:
            continue
        digest.update(str(path.relative_to(root)).encode())
        if path.is_file():
            digest.update(path.read_bytes())
    return digest.hexdigest()


class CandidateWorld(unittest.TestCase):
    role = ""

    def setUp(self) -> None:
        patcher = patch("forgecommand.verification.check_argv_factory", passthrough_check_argv)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.case = suite.case_for_role(self.role)
        self.repository = Path(self.temp.name) / "candidate"
        run.build_throwaway_repository(self.repository, self.case)

    def behaviour(self, run_checks=None) -> list[str]:
        return suite.behaviour_failures(self.case, archive=lambda: tree_archive(self.repository), run_checks=run_checks or verification.run_checks)


class TestCaseBehaviour(CandidateWorld):
    role = "test"

    def judge(self, test_source: str | None) -> list[str]:
        """Every failure the suite reports for a candidate that holds ``test_source`` as its new test file."""
        if test_source is not None:
            (self.repository / TEST_PATH).write_text(test_source, encoding="utf-8")
        failures = suite.candidate_failures(self.case, lambda path: (self.repository / path).read_text() if (self.repository / path).exists() else None)
        return failures or self.behaviour()

    def test_both_import_styles_pass(self) -> None:
        for name, source in (("import calc; calc.add(...)", IMPORT_MODULE_STYLE), ("from calc import add; add(...)", FROM_IMPORT_STYLE)):
            with self.subTest(style=name):
                self.assertEqual([], self.judge(source))

    def test_a_test_that_does_not_exercise_add_is_rejected_with_a_plain_reason(self) -> None:
        for source in (TRIVIAL, WORDING_ONLY):
            self.assertEqual(["the test still passes when add is broken, so it does not test add"], self.judge(source))

    def test_a_test_that_fails_on_the_real_code_is_rejected(self) -> None:
        failures = self.judge(WRONG_EXPECTATION)
        self.assertEqual(1, len(failures))
        self.assertIn("test_add_negative does not pass on the real code", failures[0])

    def test_the_named_test_must_exist_found_by_parsing(self) -> None:
        for source in (WRONG_NAME, MODULE_LEVEL, BROKEN_SYNTAX):
            failures = self.judge(source)
            self.assertEqual(1, len(failures), source)
            self.assertIn("test_add_negative", failures[0])
        (self.repository / TEST_PATH).unlink()
        self.assertEqual(["tests/test_calc_extra.py is missing from the verified candidate"], self.judge(None))

    def test_wording_alone_no_longer_decides(self) -> None:
        # The F-056 evidence: a correct test that never writes the text `calc.add(` passes the suite.
        self.assertNotIn("calc.add(", FROM_IMPORT_STYLE)
        self.assertEqual([], self.judge(FROM_IMPORT_STYLE))

    def test_the_mutation_never_touches_the_candidate_tree(self) -> None:
        (self.repository / TEST_PATH).write_text(FROM_IMPORT_STYLE, encoding="utf-8")
        before = tree_digest(self.repository)
        seen: list[Path] = []

        def spying(directory: Path, commands: list[str]):
            seen.append(Path(directory))
            return verification.run_checks(directory, commands)

        self.assertEqual([], self.behaviour(spying))
        self.assertEqual(2, len(seen))
        self.assertTrue(all(directory != self.repository and self.repository not in directory.parents for directory in seen))
        self.assertEqual(before, tree_digest(self.repository))
        self.assertEqual("def add(a, b):\n    return a + b\n", (self.repository / "calc.py").read_text())
        self.assertTrue(all(not directory.exists() for directory in seen), "the throwaway copies are removed afterwards")

    def test_the_mutation_really_breaks_add_in_the_copy_only(self) -> None:
        seen: dict[str, str] = {}

        def spying(directory: Path, commands: list[str]):
            seen[directory.name] = (directory / "calc.py").read_text()
            return verification.run_checks(directory, commands)

        (self.repository / TEST_PATH).write_text(IMPORT_MODULE_STYLE, encoding="utf-8")
        self.behaviour(spying)
        self.assertEqual({"real": "def add(a, b):\n    return a + b\n", "broken": "def add(a, b):\n    return a - b\n"}, seen)

    def test_a_sandbox_that_did_not_run_proves_nothing(self) -> None:
        (self.repository / TEST_PATH).write_text(TRIVIAL, encoding="utf-8")

        def unavailable(_directory: Path, commands: list[str]):
            return [verification.CheckResult(commands[0], False, 126, "controller check sandbox unavailable: no bubblewrap")]

        failures = self.behaviour(unavailable)
        self.assertEqual(1, len(failures))
        self.assertIn("sandbox was unavailable", failures[0])
        calls: list[list[str]] = []

        def second_run_crashes(_directory: Path, commands: list[str]):
            calls.append(commands)
            if len(calls) == 1:
                return [verification.CheckResult(commands[0], True, 0, "Ran 1 test in 0.001s\n\nOK\n")]
            return [verification.CheckResult(commands[0], False, 1, "ImportError: boom\n\nFAILED (errors=1)\n")]

        failures = self.behaviour(second_run_crashes)
        self.assertEqual(1, len(failures))
        self.assertIn("stopped for another reason", failures[0])

    def test_an_unreadable_candidate_or_unsafe_archive_fails_closed(self) -> None:
        self.assertEqual(["the verified candidate could not be read to check its behavior"],
                         suite.behaviour_failures(self.case, archive=lambda: None, run_checks=verification.run_checks))
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            info = tarfile.TarInfo("../escape.txt")
            info.size = 1
            archive.addfile(info, io.BytesIO(b"x"))
        failures = suite.behaviour_failures(self.case, archive=buffer.getvalue, run_checks=verification.run_checks)
        self.assertEqual(1, len(failures))
        self.assertIn("could not be checked", failures[0])


class RepairBehaviour(CandidateWorld):
    """The repair case no longer rejects a correct fix for being written differently from `a + b`."""

    role = "bounded_repair"

    def judge(self, calc_source: str) -> list[str]:
        (self.repository / "calc.py").write_text(calc_source, encoding="utf-8")
        return self.behaviour()

    def test_different_correct_fixes_pass_and_a_hard_coded_answer_does_not(self) -> None:
        self.assertEqual([], self.judge("def add(a, b):\n    return a + b\n"))
        self.assertEqual([], self.judge("def add(a, b):\n    return b + a\n"))
        self.assertEqual([], self.judge("def add(a, b):\n    return -(-a - b)\n"))
        self.assertTrue(self.judge("def add(a, b):\n    return 5\n"))
        self.assertTrue(self.judge("def add(a, b):\n    return a - b\n"))


class SuiteVersion(unittest.TestCase):
    def test_the_suite_is_version_five_with_the_same_identity(self) -> None:
        # Stage 17b.1: version 3 adds the planner, reviewer and approval-advice job cases; an older pass stays valid for what it covered but not for the new roles.
        self.assertEqual(("forgecommand-quick", "5"), (suite.SUITE_ID, suite.SUITE_VERSION))
        self.assertEqual({"5"}, {item["suite_version"] for item in suite.required_suites("capability-one", list(suite.KNOWN_ROLES))})


if __name__ == "__main__":
    unittest.main()
