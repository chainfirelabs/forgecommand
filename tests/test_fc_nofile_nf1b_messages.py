"""FC-NOFILE NF1b: remaining F3 code messages name no configuration file to edit where a guided path exists."""
from __future__ import annotations

import inspect
import unittest

from forgecommand import model_change, verification_flow


class NF1bMessageTests(unittest.TestCase):
    def test_no_identity_sources_names_flags_only(self) -> None:
        source = inspect.getsource(model_change)
        self.assertNotIn("or add identity_sources to the endpoint in config/controller.json", source)
        self.assertIn("--harness-container NAME --engine docker | --harness-file PATH --build TEXT, and --config-file PATH", source)

    def test_unchecked_result_refusal_names_the_check_not_the_file(self) -> None:
        source = inspect.getsource(verification_flow)
        self.assertIn("forgecommand run \\\"PROMPT\\\" --repo REPOSITORY_ID --check COMMAND", source)
        self.assertNotIn("task add TASK_ID", source)
        self.assertNotIn("allow_unchecked_results to true in controller.json", source)


if __name__ == "__main__":
    unittest.main()
