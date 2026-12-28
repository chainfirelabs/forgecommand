"""Small security repairs found by the final review: redaction of cluster text kept as stop proof, secret ids, a hard-coded host name, the enrolment command and key-name echo."""
from __future__ import annotations

import re
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from forgecommand import security
from forgecommand.kube_adapter import KubeAdapter
from tests import fast_fixtures

REPO = Path(__file__).resolve().parents[1]
SECRET = "sk-" + "Q9w8E7r6" * 4


class SensitiveKeyTests(unittest.TestCase):
    def test_a_client_secret_and_its_secret_id_are_secrets_although_the_key_ends_in_id(self) -> None:
        for key in ("secret_id", "secretId", "client_secret", "clientSecret", "client_secret_id", "oidc.client_secret_id"):
            with self.subTest(key):
                self.assertTrue(security.sensitive_key(key), key)
        for key in ("session_id", "token_id", "request_id", "secrets_count", "key_digest"):
            with self.subTest(key):
                self.assertFalse(security.sensitive_key(key), key)
        self.assertNotIn(SECRET, security.redact_text("clientSecretId=" + SECRET))

    def test_no_pattern_names_a_particular_host(self) -> None:
        self.assertNotIn("example-corp", " ".join(pattern.pattern for pattern in security.PATTERNS.values()))
        self.assertNotIn("example-corp", security._INTERNAL_HOST.pattern)  # noqa: SLF001 - the hostname rule is checked like the patterns
        self.assertTrue(security.internal_hostname("HOST = 'build.internal'"))


class NewDatabaseIsPrivateTests(unittest.TestCase):
    def test_a_new_database_file_and_its_journal_files_are_not_readable_by_others(self) -> None:
        import os
        import stat
        from forgecommand.database import Database
        old = os.umask(0o022)       # a common umask: SQLite alone would make the file 0644
        try:
            with tempfile.TemporaryDirectory() as directory:
                database = Database(Path(directory) / "controller.sqlite3")
                database.migrate()
                database.query("SELECT 1")
                for suffix in ("", "-wal", "-shm"):
                    path = Path(str(database.path) + suffix)
                    if path.exists():
                        self.assertEqual(0, stat.S_IMODE(path.stat().st_mode) & 0o077, f"{path.name} is private")
                self.assertEqual(0o600, stat.S_IMODE(database.path.stat().st_mode))
        finally:
            os.umask(old)

    def test_an_existing_database_keeps_the_mode_it_has(self) -> None:
        import os
        import stat
        from forgecommand.database import Database
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "controller.sqlite3"
            Database(path).migrate()
            os.chmod(path, 0o640)
            Database(path).query("SELECT 1")
            self.assertEqual(0o640, stat.S_IMODE(path.stat().st_mode))


class KeyRulesDoNotEchoTests(unittest.TestCase):
    def test_a_rejected_key_name_purpose_or_host_is_never_repeated_in_the_message(self) -> None:
        from forgecommand import key_rules
        pasted = "Sk_" + "L1m2N3o4" * 4
        for call, argument in ((key_rules.checked_name, pasted), (key_rules.checked_purpose, pasted), (key_rules.checked_hosts, [pasted])):
            with self.subTest(call.__name__), self.assertRaises(key_rules.KeyInvalid) as caught:
                call(argument)
            self.assertNotIn(pasted[:12], str(caught.exception))
            self.assertIn("Nothing was changed", str(caught.exception))


class StopProofRedactionTests(unittest.TestCase):
    def test_cluster_text_kept_as_a_stop_proof_has_secrets_removed(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        from forgecommand.database import Database
        database = Database(Path(temp.name) / "controller.sqlite3")
        database.migrate()
        raw = sqlite3.connect(database.path)
        self.addCleanup(raw.close)
        raw.execute("PRAGMA foreign_keys=OFF")
        raw.execute("PRAGMA ignore_check_constraints=ON")
        for job, state in (("job-a", "OFFERED"), ("job-b", "ACCEPTED")):
            raw.execute("INSERT INTO worker_jobs(job_id,kind,machine_id,task_id,attempt_id,dispatch_id,runner_id,lease_id,state,endpoint_name,base_sha,packet_sha256,offered_at) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (job, "STEP", "m", "t-" + job, "a-" + job, job, "r-" + job, "l-" + job, state, "e", "a" * 40, "b" * 64, "2026-01-01T00:00:00+00:00"))
        raw.commit()
        adapter = object.__new__(KubeAdapter)
        adapter.db, adapter.tokens, adapter._stamp = database, None, lambda offset=0.0: "2026-01-01T00:00:00+00:00"
        adapter._withdraw("job-a", f"the cluster said: image pull failed with token {SECRET} and password=hunter2hunter2")
        adapter._stop_row("job-b", f"the pod was ended by the cluster (OOMKilled: Authorization: Bearer abc.def.ghi {SECRET})", "failed")
        proofs = " ".join(str(row[0]) for row in database.query("SELECT stop_proof FROM worker_jobs"))
        for leaked in (SECRET, "hunter2", "abc.def.ghi"):
            self.assertNotIn(leaked, proofs)
        self.assertIn("[redacted]", proofs)
        self.assertIn("image pull failed", proofs)


if __name__ == "__main__":
    unittest.main()
