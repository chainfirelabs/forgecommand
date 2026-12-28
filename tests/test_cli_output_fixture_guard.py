"""Package guard (row 133, rest): no test fixture and no module level code calls ``cli.main`` in this process.

``tests/__init__.py`` restores the process-wide CLI output state around every test, through ``TestCase.run``.  Fixtures such as ``setUpClass`` and
module level code run outside ``TestCase.run``, so a ``cli.main --json`` call there would leave JSON mode on for whatever runs next.  This module scans
the test modules and fails on such a call, and proves the scan on small trees written here."""
import ast
import tempfile
import textwrap
import unittest
from collections.abc import Iterator
from pathlib import Path

from forgecommand import cli

TESTS = Path(__file__).resolve().parent
FIXTURES = frozenset({"setUpClass", "tearDownClass", "setUpModule", "tearDownModule"})
CLEANUP_ADDERS = frozenset({"addClassCleanup", "addModuleCleanup"})
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


class _Names:
    """The names a module binds to the CLI: ``main`` itself, the ``cli`` module, and the ``forgecommand`` package."""

    def __init__(self, tree: ast.AST) -> None:
        self.main: set[str] = set()
        self.cli: set[str] = set()
        self.package: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level == 0:
                for item in node.names:
                    bound = item.asname or item.name
                    if node.module == "forgecommand.cli" and item.name == "main":
                        self.main.add(bound)
                    elif node.module == "forgecommand" and item.name == "cli":
                        self.cli.add(bound)
            elif isinstance(node, ast.Import):
                for item in node.names:
                    if item.name == "forgecommand.cli" and item.asname:
                        self.cli.add(item.asname)
                    elif item.name in ("forgecommand", "forgecommand.cli") and not item.asname:
                        self.package.add("forgecommand")
                    elif item.name == "forgecommand":
                        self.package.add(item.asname)

    def is_main(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self.main
        if isinstance(node, ast.Attribute) and node.attr == "main":
            value = node.value
            if isinstance(value, ast.Name):
                return value.id in self.cli
            return isinstance(value, ast.Attribute) and value.attr == "cli" and isinstance(value.value, ast.Name) and value.value.id in self.package
        return False


def _executed(node: ast.AST) -> Iterator[ast.AST]:
    """The nodes that run when ``node`` is imported: class bodies and statements, not function bodies, lambdas or the ``__main__`` block."""
    yield node
    if isinstance(node, (*FUNCTIONS, ast.Lambda)):
        return
    if isinstance(node, ast.If) and ast.unparse(node.test).replace("'", '"') in ('__name__ == "__main__"', '"__main__" == __name__'):
        return
    for child in ast.iter_child_nodes(node):
        yield from _executed(child)


def _main_lines(names: _Names, nodes: list[ast.AST]) -> list[int]:
    return [sub.lineno for node in nodes for sub in ast.walk(node) if names.is_main(sub)]


def find_fixture_calls(folder: Path) -> list[tuple[str, str, int]]:
    """Every use of ``cli.main`` in the ``*.py`` files of ``folder`` that runs outside a test method: (file, where, line).

    That is a fixture (``setUpClass``, ``tearDownClass``, ``setUpModule``, ``tearDownModule``), a function handed to ``addClassCleanup`` or
    ``addModuleCleanup``, and module or class level code outside the ``__main__`` block.  Only names bound by importing the CLI count."""
    found: set[tuple[str, str, int]] = set()
    for path in sorted(folder.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        names = _Names(tree)
        functions = [node for node in ast.walk(tree) if isinstance(node, FUNCTIONS)]
        for function in functions:
            if function.name in FIXTURES:
                found.update((path.name, function.name, line) for line in _main_lines(names, [function]))
        for call in (node for node in ast.walk(tree) if isinstance(node, ast.Call)):
            adder = call.func.attr if isinstance(call.func, ast.Attribute) else call.func.id if isinstance(call.func, ast.Name) else ""
            if adder not in CLEANUP_ADDERS or not call.args:
                continue
            target = call.args[0]
            if names.is_main(target):
                found.add((path.name, adder, target.lineno))
            elif isinstance(target, ast.Lambda):
                found.update((path.name, adder, line) for line in _main_lines(names, [target]))
            else:
                called = target.attr if isinstance(target, ast.Attribute) else target.id if isinstance(target, ast.Name) else ""
                for function in (item for item in functions if item.name == called):
                    found.update((path.name, f"cleanup {called}", line) for line in _main_lines(names, [function]))
        found.update((path.name, "module level", node.lineno) for node in _executed(tree) if names.is_main(node))
    return sorted(found)

LEAKY_SOURCES = {
    "set_up_class": """
        import unittest
        from forgecommand import cli

        class Case(unittest.TestCase):
            @classmethod
            def setUpClass(cls):
                cli.main(["--json", "sample", "list"])
        """,
    "tear_down_class": """
        import unittest
        from forgecommand import cli

        class Case(unittest.TestCase):
            @classmethod
            def tearDownClass(cls):
                cli.main(["--json", "sample", "list"])
        """,
    "set_up_module": """
        from forgecommand.cli import main

        def setUpModule():
            main(["--json", "sample", "list"])
        """,
    "tear_down_module": """
        from forgecommand.cli import main as run_command

        def tearDownModule():
            run_command(["--json", "sample", "list"])
        """,
    "alias_of_the_module": """
        import unittest
        from forgecommand import cli as command_line

        class Case(unittest.TestCase):
            @classmethod
            def setUpClass(cls):
                command_line.main(["--json", "sample", "list"])
        """,
    "full_dotted_name": """
        import unittest
        import forgecommand.cli

        class Case(unittest.TestCase):
            @classmethod
            def setUpClass(cls):
                forgecommand.cli.main(["--json", "sample", "list"])
        """,
    "class_cleanup_method": """
        import unittest
        from forgecommand import cli

        class Case(unittest.TestCase):
            @classmethod
            def setUpClass(cls):
                cls.addClassCleanup(cls.finish)

            @classmethod
            def finish(cls):
                cli.main(["--json", "sample", "list"])
        """,
    "module_cleanup_function": """
        import unittest
        from forgecommand import cli

        def finish():
            cli.main(["--json", "sample", "list"])

        def setUpModule():
            unittest.addModuleCleanup(finish)
        """,
    "main_handed_to_a_cleanup": """
        import unittest
        from forgecommand import cli

        class Case(unittest.TestCase):
            @classmethod
            def setUpClass(cls):
                cls.addClassCleanup(cli.main, ["sample", "list"])
        """,
    "module_level": """
        from forgecommand import cli

        RESULT = cli.main(["--json", "sample", "list"])
        """,
    "class_body": """
        import unittest
        from forgecommand import cli

        class Case(unittest.TestCase):
            RESULT = cli.main(["--json", "sample", "list"])
        """,
}

CLEAN_SOURCES = {
    "test_method_and_set_up": """
        import unittest
        from forgecommand import cli
        from forgecommand.cli import main

        class Case(unittest.TestCase):
            def setUp(self):
                cli.main(["sample", "list"])

            def test_one(self):
                main(["--json", "sample", "list"])

            def test_two(self):
                self.addCleanup(cli.main, ["sample", "list"])
        """,
    "run_as_a_script": """
        import sys
        import unittest
        from forgecommand.cli import main

        if __name__ == "__main__":
            sys.exit(main(sys.argv[1:]))
        """,
    "a_main_that_is_not_the_cli": """
        import unittest

        def main(argv):
            return 0

        RESULT = main(["sample"])

        class Case(unittest.TestCase):
            @classmethod
            def setUpClass(cls):
                main(["sample"])
        """,
    "another_module_with_a_main": """
        import unittest
        from sample import cli

        class Case(unittest.TestCase):
            @classmethod
            def setUpClass(cls):
                cli.main(["sample"])
        """,
}


def _write_tree(root: Path, sources: dict[str, str]) -> None:
    for name, source in sources.items():
        (root / f"test_{name}.py").write_text(textwrap.dedent(source).lstrip(), encoding="utf-8")


def _leaky_pair() -> list[type[unittest.TestCase]]:
    """Two cases run in order: the first leaves JSON mode on from inside a test, the second looks at the state (built here so the loader does not collect them)."""

    class First(unittest.TestCase):
        def test_leaves_json_mode_on(self) -> None:
            cli.output_state().reset(json_mode=True, command=("sample", "list"), argv=["--json", "sample", "list"])

    class Second(unittest.TestCase):
        def test_sees_plain_words(self) -> None:
            self.assertFalse(cli.output_state().json, "JSON mode was still on")

    return [First, Second]


class FixtureGuardTests(unittest.TestCase):
    def test_a_fixture_or_module_level_call_is_flagged(self) -> None:
        for name, source in LEAKY_SOURCES.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as folder:
                _write_tree(Path(folder), {name: source})
                found = find_fixture_calls(Path(folder))
                self.assertTrue(found, f"no call found in {name}")
                self.assertTrue(all(path == f"test_{name}.py" for path, _, _ in found))

    def test_calls_inside_tests_and_set_up_are_clean(self) -> None:
        for name, source in CLEAN_SOURCES.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as folder:
                _write_tree(Path(folder), {name: source})
                self.assertEqual(find_fixture_calls(Path(folder)), [])

    def test_the_real_tests_are_clean(self) -> None:
        found = find_fixture_calls(TESTS)
        self.assertEqual(found, [], "cli.main is called outside a test: " + "; ".join(f"{path} {where} line {line}" for path, where, line in found))

    def test_the_state_stays_plain_for_the_case_that_runs_after_a_leaky_one(self) -> None:
        loader = unittest.defaultTestLoader
        suite = unittest.TestSuite(loader.loadTestsFromTestCase(case) for case in _leaky_pair())
        outcome = unittest.TestResult()
        suite.run(outcome)
        self.assertEqual(outcome.testsRun, 2)
        self.assertTrue(outcome.wasSuccessful(), str(outcome.failures + outcome.errors))


if __name__ == "__main__":
    unittest.main()
