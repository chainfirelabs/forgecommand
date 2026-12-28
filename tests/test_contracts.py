import json
import tempfile
import unittest
from pathlib import Path

from forgecommand.contracts import TaskBrief
from forgecommand.errors import ConfigurationError


def brief_body():
    return {
        "schema_version": "1.0",
        "brief_id": "brief-1",
        "title": "Add capability selection",
        "goal": "Select the cheapest eligible worker.",
        "acceptance_criteria": ["Selection is deterministic"],
        "non_goals": ["Remote writes"],
        "context_sources": ["src/forgecommand/scheduler.py"],
        "documentation_references": ["docs/architecture/README.md"],
        "asset_references": [],
        "open_questions": [],
        "submitter_identity": "test-user",
        "created_at": "2026-09-18T12:00:00+00:00",
        "repository_id": "owner/repo",
        "requested_write_scope": ["src/**", "tests/**"],
        "requested_checks": ["python3 -m unittest"],
    }


class TaskBriefTests(unittest.TestCase):
    def test_hash_is_canonical_across_json_key_order(self):
        first = TaskBrief.from_object(brief_body())
        reordered = dict(reversed(list(brief_body().items())))
        second = TaskBrief.from_object(reordered)

        self.assertEqual(first.canonical_bytes(), second.canonical_bytes())
        self.assertEqual(first.digest, second.digest)
        self.assertEqual(len(first.digest), 64)

    def test_unknown_and_invalid_input_fail_closed(self):
        body = brief_body()
        body["unexpected"] = "value"
        with self.assertRaisesRegex(ConfigurationError, "unknown fields"):
            TaskBrief.from_object(body)

        body = brief_body()
        body["created_at"] = "2026-09-18T12:00:00"
        with self.assertRaisesRegex(ConfigurationError, "timezone"):
            TaskBrief.from_object(body)

    def test_file_load_does_not_dereference_references(self):
        body = brief_body()
        body["context_sources"] = ["https://example.invalid/private", "/does/not/exist"]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "brief.json"
            path.write_text(json.dumps(body), encoding="utf-8")
            brief = TaskBrief.from_path(path)

        self.assertEqual(brief.context_sources, tuple(body["context_sources"]))

    def test_legacy_submission_becomes_valid_brief(self):
        brief = TaskBrief.legacy(
            task_id="T-1",
            repository_id="owner/repo",
            objective="Change one file",
            write_scope=["value.txt"],
            checks=["true"],
            created_at="2026-09-18T12:00:00+00:00",
        )

        self.assertEqual(brief.brief_id, "brief-T-1")
        self.assertEqual(brief.requested_write_scope, ("value.txt",))
        self.assertTrue(brief.digest)

    def test_legacy_task_ids_are_safely_translated(self):
        brief = TaskBrief.legacy(
            task_id="feature/with spaces/" + "x" * 200,
            repository_id="owner/repo", objective="Do the work",
            write_scope=["src/**"], checks=[],
            created_at="2026-09-18T12:00:00+00:00",
        )

        self.assertLessEqual(len(brief.brief_id), 128)
        self.assertRegex(brief.brief_id, r"^[A-Za-z0-9][A-Za-z0-9._-]+$")


if __name__ == "__main__":
    unittest.main()
