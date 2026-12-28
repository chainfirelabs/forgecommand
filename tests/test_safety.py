import tempfile
import unittest
from pathlib import Path

from forgecommand.errors import RemoteDivergence
from forgecommand.integration import evaluate_lineage
from forgecommand.remote import reconcile_remote_operation
from forgecommand.security import scan_publication
from forgecommand.verification import documentation_impact


class SafetyTests(unittest.TestCase):
    def test_remote_timeout_reconciliation(self):
        self.assertEqual(reconcile_remote_operation(expected_old_sha="a", intended_new_sha="b", actual_sha="b").status, "SUCCEEDED")
        self.assertTrue(reconcile_remote_operation(expected_old_sha="a", intended_new_sha="b", actual_sha="a").retry_allowed)
        with self.assertRaises(RemoteDivergence):
            reconcile_remote_operation(expected_old_sha="a", intended_new_sha="b", actual_sha="c")

    def test_clean_stale_merge_still_requires_verification(self):
        result = evaluate_lineage("a", "b", True)
        self.assertEqual(result.outcome, "STALE_COMPATIBILITY_CHECK")
        self.assertTrue(result.verification_required)

    def test_seeded_secret_blocks_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".env").write_text("TOKEN=x\n")
            (root / "sample.txt").write_text("github_pat_abcdefghijklmnopqrstuvwxyz123456\n")
            rules = {finding.rule for finding in scan_publication(root, [".env", "sample.txt"])}
            self.assertIn("forbidden-env-file", rules)
            self.assertIn("github-token", rules)

    def test_documentation_impact(self):
        self.assertEqual(documentation_impact(["src/cli.py"]), "DOC_UPDATE_EXISTING")
        self.assertEqual(documentation_impact(["tests/test_math.py"]), "DOC_NONE")


if __name__ == "__main__":
    unittest.main()

