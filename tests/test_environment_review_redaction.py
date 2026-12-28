"""B-X3: the environment review preview (which a cloud reviewer may be given) has secrets removed from the whole diff before it is cut."""
from __future__ import annotations

import hashlib
import json
import unittest
from types import SimpleNamespace

from forgecommand.environment_saga import EnvironmentSagaMixin


class FakeController(EnvironmentSagaMixin):
    MAX_REVIEW_DIFF_PREVIEW_BYTES = 300

    def __init__(self, diff: bytes) -> None:
        self.diff = diff
        scan = {"sha256": hashlib.sha256(diff).hexdigest()}
        verification = {"status": "VERIFIED", "candidate_sha": "b" * 40, "changed_files": ["docs/a.md"], "checks": [{"passed": True}], "secret_scan": scan}
        row = {"base_sha": "a" * 40, "result_commit_sha": "b" * 40, "verification_json": json.dumps(verification), "worktree_path": "/nowhere"}
        self.db = SimpleNamespace(query=lambda sql, params=(): [row])
        self.git = SimpleNamespace(review_diff_bytes=lambda *args: self.diff)

    def _record_environment_secret_gate(self, attempt_id: str) -> None:
        return None


class EnvironmentReviewPreviewTests(unittest.TestCase):
    def test_a_secret_is_removed_before_the_preview_is_cut_and_the_digest_still_describes_the_real_diff(self) -> None:
        key = "sk-" + "Z9y8X7w6" * 4
        diff = ("+" + "padding line\n+" * 18 + f"token {key}\n+password=hunter2hunter2\n+more\n").encode()
        # the secret starts just before the cut, so a cut-then-redact preview would keep a fragment of it
        controller = FakeController(diff)
        evidence = controller._environment_review_evidence("attempt")
        shown = json.dumps(evidence)
        self.assertNotIn(key, shown)
        self.assertNotIn(key[:20], shown)
        self.assertNotIn("hunter2", shown)
        self.assertIn("[redacted]", evidence["diff"]["preview"])
        self.assertEqual(hashlib.sha256(diff).hexdigest(), evidence["diff"]["sha256"])
        self.assertEqual(len(diff), evidence["diff"]["byte_count"])

    def test_a_diff_without_secrets_is_shown_unchanged(self) -> None:
        diff = b"+plain words only\n"
        evidence = FakeController(diff)._environment_review_evidence("attempt")
        self.assertEqual("+plain words only\n", evidence["diff"]["preview"])
        self.assertFalse(evidence["diff"]["truncated"])


if __name__ == "__main__":
    unittest.main()
