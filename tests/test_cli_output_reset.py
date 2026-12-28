"""Package guard (row 133): the in-process CLI output state never leaks from one test to the next.

``cli.main`` leaves the process-wide output state in JSON mode after ``--json``, and code that reads that state without going through
``cli.main`` first (a listener, a fixture) then behaves differently depending on which module ran before it.  ``tests/__init__.py`` restores
the state after every test; this module proves it for every module in the package, with a test case run the way any other is."""
import unittest

from forgecommand import cli


def _leaky_case() -> type[unittest.TestCase]:
    """A stand-in for any module whose test runs the CLI in this process with --json and never puts the output state back (built here so the loader does not collect it)."""

    class Leaky(unittest.TestCase):
        def test_leaves_json_mode_on(self) -> None:
            cli.output_state().reset(json_mode=True, command=("sample", "command"), argv=["sample"])
            cli.output_state().records.append({"result": "left behind"})

    return Leaky


class OutputStateResetTests(unittest.TestCase):
    def test_state_is_restored_after_a_test_that_leaves_json_mode_on(self) -> None:
        state = cli.output_state()
        before = (state.json, state.command, list(state.records), list(state.argv))
        outcome = unittest.TestResult()
        unittest.defaultTestLoader.loadTestsFromTestCase(_leaky_case()).run(outcome)
        self.assertEqual(outcome.testsRun, 1)
        self.assertTrue(outcome.wasSuccessful())
        self.assertEqual((state.json, state.command, list(state.records), list(state.argv)), before, "the output state leaked out of a finished test")

    def test_the_state_object_itself_is_the_one_the_commands_use(self) -> None:
        self.assertIs(cli.output_state(), getattr(cli, "_OUTPUT"))  # noqa: B009


if __name__ == "__main__":
    unittest.main()
