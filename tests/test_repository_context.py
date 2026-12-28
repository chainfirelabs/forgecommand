import json
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from forgecommand.database import Database
from forgecommand.environment_contracts import canonical_json_bytes
from forgecommand.repository_context import (
    CONTEXT_COLLECTION_LIMIT,
    get_or_scan_context,
    scan_repository,
)


class RepositoryContextTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.repo = self.root / "repo"
        subprocess.run(["git", "init", "-q", "-b", "main", self.repo], check=True)
        subprocess.run(["git", "-C", self.repo, "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", self.repo, "config", "user.email", "test@example.invalid"], check=True)
        (self.repo / "README.md").write_text("hello\n")
        subprocess.run(["git", "-C", self.repo, "add", "README.md"], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "base"], check=True)
        self.db = Database(self.root / "state.sqlite3")
        self.db.migrate()
        with self.db.transaction() as connection:
            connection.execute(
                "INSERT INTO policy_profiles VALUES('default','1.0','1','{}','now')"
            )
            connection.execute(
                """INSERT INTO repositories
                   (repository_id,schema_version,provider,owner_or_namespace,remote_url,
                    authoritative_remote,local_checkout,default_branch,visibility,
                    network_requirement,credential_profile,policy_profile,integration_strategy,
                    publication_targets_json,created_at,updated_at)
                   VALUES('owner/repo','1.0','github','owner','local','origin',?,'main',
                          'private','none','none','default','ff-only','[]','now','now')""",
                (str(self.repo),),
            )

    def tearDown(self):
        self.temp.cleanup()

    def test_context_is_reused_until_stale(self):
        now = datetime(2026, 9, 18, 12, tzinfo=UTC)
        first = get_or_scan_context(
            self.db, repository_id="owner/repo", repository=self.repo,
            default_ref="main", now=now,
        )
        second = get_or_scan_context(
            self.db, repository_id="owner/repo", repository=self.repo,
            default_ref="main", now=now + timedelta(seconds=30),
        )

        self.assertEqual(first.context_id, second.context_id)
        self.assertEqual(first.summary["tracked_file_count"], 1)
        self.assertNotIn("hello", json.dumps(first.summary))

    def test_new_commit_invalidates_cached_context(self):
        now = datetime(2026, 9, 18, 12, tzinfo=UTC)
        first = get_or_scan_context(
            self.db, repository_id="owner/repo", repository=self.repo,
            default_ref="main", now=now,
        )
        (self.repo / "feature.py").write_text("x = 1\n")
        subprocess.run(["git", "-C", self.repo, "add", "feature.py"], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "feature"], check=True)
        second = get_or_scan_context(
            self.db, repository_id="owner/repo", repository=self.repo,
            default_ref="main", now=now + timedelta(seconds=30),
        )

        self.assertNotEqual(first.context_id, second.context_id)
        self.assertEqual(second.summary["tracked_file_count"], 2)

    def test_large_repository_summary_is_bounded_for_assistant_requests(self):
        for index in range(150):
            folder = self.repo / f"component-{index:03d}"
            folder.mkdir()
            (folder / f"test_{index:03d}.py").write_text("value = 1\n")
        tests_dir = self.repo / "tests"
        tests_dir.mkdir()
        for index in range(80):
            (tests_dir / f"test_case_{index:03d}.py").write_text("value = 1\n")
        subprocess.run(["git", "-C", self.repo, "add", "."], check=True)
        subprocess.run(["git", "-C", self.repo, "commit", "-qm", "large tree"], check=True)

        _base_sha, summary = scan_repository(
            "owner/repo", self.repo, "main", file_preview_limit=200,
        )

        canonical_json_bytes({"repository_context": summary})
        self.assertEqual(len(summary["tracked_files_preview"]), CONTEXT_COLLECTION_LIMIT)
        self.assertEqual(len(summary["top_level_paths"]), CONTEXT_COLLECTION_LIMIT)
        self.assertEqual(len(summary["landmark_paths"]), CONTEXT_COLLECTION_LIMIT)
        self.assertTrue(summary["tracked_files_truncated"])


if __name__ == "__main__":
    unittest.main()
