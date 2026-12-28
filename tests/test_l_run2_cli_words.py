"""L-RUN-2: plain words where a person reads them: an empty `repo list`, a certificate list with no machine authority yet, and `agent-tool status`
without the process exit code or an internal reason code in its body."""
from __future__ import annotations

from forgecommand import render
from tests import fast_fixtures
from tests.test_operations import OperationsWorld, run_cli


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class PlainWordsTests(OperationsWorld):
    def test_an_empty_repo_list_says_none_is_registered_and_when_the_controller_reads_it(self) -> None:
        code, value = run_cli(self.root, "repo", "list")
        self.assertIsInstance(value, list, value)          # (the real command gives a list; this world has one repository)
        self.assertTrue(render.render(("repo", "list"), value).startswith("- "), "a list with one entry is that one line, with no heading")
        text = render.render(("repo", "list"), [])
        self.assertEqual(0, code, text)
        self.assertIn("No repository is registered yet", str(text))
        self.assertIn("forgecommand repo add", str(text))
        self.assertIn("reads the registry when it starts", str(text))

    def test_certificates_list_without_a_machine_authority_has_no_none_row(self) -> None:
        code, value = run_cli(self.root, "certificates", "list")
        text = render.render(("certificates", "list"), value)
        self.assertEqual(0, code, text)
        self.assertNotIn("path none; subject none", str(text))
        self.assertNotIn("more fields in the log", str(text))
        self.assertIn("no machine authority yet", str(text))
        self.assertIn("machine-ca", str(text))      # the id `certificates renew` and `doctor` name stays on the line

    def test_agent_tool_status_body_has_no_exit_code_and_no_internal_code(self) -> None:
        code, value = run_cli(self.root, "agent-tool", "status")
        text = render.render(("agent-tool", "status"), value)
        self.assertNotIn("Exit code:", str(text))
        self.assertNotIn("NO_ACTIVE_FLEET_EPOCH", str(text))
        self.assertIn("No Fleet is active", str(text))

        self.assertIn("exit_code", value)                     # the JSON keeps its shape
        self.assertEqual(code, value["exit_code"])
