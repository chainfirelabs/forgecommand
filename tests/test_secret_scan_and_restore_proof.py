"""The candidate secret scan, display redaction forms, the internal-hostname rule, and what a restore proves (DATA-01..04, REL-07)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from forgecommand import backups
from forgecommand.errors import ConfigurationError, ConfirmationRequired
from forgecommand.evidence import bounded_redacted
from forgecommand.security import redact_text, scan_candidate_diff, scan_publication
from tests.test_operations import OperationsWorld


# The nine secret lines the four-pattern scan used to let through; the product's own redaction catches each of them.
NINE_SECRET_LINES = (
    "ANTHROPIC = 'sk-ant-api03-AbCdEfGhIjKlMnOpQrStUv'",
    "SLACK = 'xoxb-123456789012-abcdefABCDEF'",
    "STRIPE = 'sk_live_AbCdEfGhIjKlMnOpQrSt'",
    "GOOGLE = 'AIzaSyA1234567890abcdefghijklmnopqrstu'",
    'password = "hunter2hunter2"',
    "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    "TOKEN = 'gho_" + "Ab12" * 9 + "'",
)


class CandidateSecretScanTests(unittest.TestCase):
    def test_each_secret_line_the_redaction_catches_is_a_scan_finding(self) -> None:
        diff = "".join(f"+{line}\n" for line in NINE_SECRET_LINES)
        findings = scan_candidate_diff(["app/settings.py"], diff)
        self.assertEqual(list(range(1, 10)), sorted({item.line for item in findings}), findings)
        for item in findings:
            self.assertEqual("candidate-diff", item.path)
            self.assertNotIn("hunter2", item.rule)

    def test_the_publication_scan_reads_file_text_the_same_way(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "settings.py").write_text("\n".join(NINE_SECRET_LINES) + "\n", encoding="utf-8")
            findings = scan_publication(root, ["settings.py"])
        self.assertEqual(list(range(1, 10)), sorted({item.line for item in findings}))

    def test_env_files_at_any_depth_and_key_files_are_findings(self) -> None:
        changed = ["config/.env", "services/api/.env.production", "id_rsa", "deploy/id_ed25519", "certs/server.pem", "tls/site.key", "store.p12", ".env"]
        flagged = {item.path for item in scan_candidate_diff(changed, "")}
        self.assertEqual(set(changed), flagged)
        self.assertEqual([], scan_candidate_diff(["docs/env.md", "src/keyboard.py", "id_rsa.pub", ".envrc.example.md"], ""))

    def test_ordinary_code_that_names_a_secret_is_not_a_finding(self) -> None:
        lines = ("password = getpass.getpass()", "token = load_token(path)", "api_key = os.environ['API_KEY']", "secret = None",
                 "KEY = 'harmless'", "if password is None:", "def rotate_token(self):", "DB_PASS=${DB_PASS}")
        self.assertEqual([], scan_candidate_diff(["a.py"], "".join(f"+{line}\n" for line in lines)))

    def test_a_removed_secret_line_does_not_refuse_the_change_that_removes_it(self) -> None:
        self.assertEqual([], scan_candidate_diff(["a.py"], '-password = "hunter2hunter2"\n+password = getpass.getpass()\n'))


# (label, text, fragment that must not survive)
LEAKED_FORMS = (
    ("flag-token", "tool --token=abcdef1234567890", "abcdef1234567890"),
    ("flag-api-key", "tool --api-key=abcdef1234567890", "abcdef1234567890"),
    ("flag-password", "psql --password=hunter2", "hunter2"),
    ("flag-password-space", "tool --password hunter2", "hunter2"),
    ("env-db-pass", "DB_PASS=hunter2", "hunter2"),
    ("env-mysql-pwd", "MYSQL_PWD=hunter2", "hunter2"),
    ("env-app-key", "APP_KEY=base64:Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA==", "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA"),
    ("env-master-key", "MASTER_KEY=0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef"),
    ("npmrc-authtoken", "//registry.example.test/:_authToken=0f8fad5b-d9cb-469f-a165-70867728950e", "0f8fad5b-d9cb"),
    ("npmrc-password", "//registry.example.test/:_password=aHVudGVyMmh1bnRlcjI=", "aHVudGVyMmh1bnRlcjI"),
    ("kubeconfig-key-data", "client-key-data: LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQo=", "LS0tLS1CRUdJTiBSU0Eg"),
    ("netrc", "machine example.test login bob password hunter2", "hunter2"),
    ("netrc-own-line", "  password hunter2", "hunter2"),
    ("redis-requirepass", "requirepass hunter2redis", "hunter2redis"),
    ("azure-account-key", "DefaultEndpointsProtocol=https;AccountName=x;AccountKey=abcdefghijklmnop==", "abcdefghijklmnop"),
    ("sas-sig", "https://x.example.test/c?sv=2020&sig=AbCdEf123456%3D", "AbCdEf123456"),
    ("url-token-only", "git push https://tokenonly1234567890abcdef@example.test/r.git", "tokenonly1234567890abcdef"),
    ("curl-user", "curl -u admin:hunter2pass https://example.test", "hunter2pass"),
    ("gitlab-runner", "glrt-" + "Ab1_" * 6, "Ab1_Ab1_"),
    ("gitlab-deploy", "gldt-" + "Cd2_" * 6, "Cd2_Cd2_"),
    ("vault-token", "hvs." + "Ef3G" * 6, "Ef3GEf3G"),
    ("sendgrid", "SG." + "Gh4i" * 6 + "." + "Jk5l" * 8, "Gh4iGh4i"),
    ("pypi", "pypi-" + "Mn6o" * 16, "Mn6oMn6o"),
    ("docker-pat", "dckr_pat_" + "Pq7r" * 7, "Pq7rPq7r"),
)

# Ordinary text the wider rules must leave alone.
UNCHANGED = (
    "mkdir -p build", "ssh -p 2222 host", "the password is required", "ssh://git@example.test/r.git", "sort key=name",
    "primary_key=True", "passed=3 failed=0", "pinned=true", "tool --token-file /run/token", "host.docker.internal:8080",
    "from pkg.internal import helper", "https://example.test/path?page=2", "bypass=1", "compass: north",
    'configure --secret "file:<secret-directory>/client-secret"', "The pin is an authority pin: a file with the authority", "certificates replace pin:SHA256 --plan", 'tool --password "$DB_PASS"',
)


class RedactionFormTests(unittest.TestCase):
    def test_each_leaked_form_is_redacted(self) -> None:
        for label, text, fragment in LEAKED_FORMS:
            with self.subTest(label):
                self.assertNotIn(fragment, redact_text(text), label)

    def test_ordinary_text_is_left_alone(self) -> None:
        for text in UNCHANGED:
            with self.subTest(text):
                self.assertEqual(text, redact_text(text))

    def test_structured_evidence_redacts_argv_flags_and_short_secret_keys(self) -> None:
        value = {"argv": ["mysql", "--password=hunter2", "-u", "root"], "argv2": ["tool", "--password", "hunter3", "--verbose"],
                 "env": {"DB_PASS": "hunter4", "API_TOKEN": "x"}, "pwd": "hunter5", "pass": "hunter6", "pin": "1234",
                 "client-key-data": "LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVk=", "key": "0123456789abcdef0123456789abcdef"}
        shown = json.dumps(bounded_redacted(value))
        for fragment in ("hunter2", "hunter3", "hunter4", "hunter5", "hunter6", "1234", "LS0t", "0123456789abcdef"):
            self.assertNotIn(fragment, shown, fragment)
        self.assertIn("--verbose", shown)
        self.assertEqual({"key": "repo-name", "passed": 3}, bounded_redacted({"key": "repo-name", "passed": 3}))


class InternalHostnameRuleTests(unittest.TestCase):
    def test_code_that_says_internal_is_not_a_finding(self) -> None:
        diff = "+from pkg.internal import helper\n+import com.example.internal.Util;\n+self.internal = 1\n+x = obj.internal.value\n+URL = 'http://host.docker.internal:8080'\n"
        self.assertEqual([], scan_candidate_diff(["a.py"], diff, hostnames=True))

    def test_an_internal_hostname_is_a_finding_only_for_the_public_safety_scan(self) -> None:
        for line in ("DB = 'db.corp.internal'", "HOST = 'build.internal'", "url: https://vault.internal/v1"):
            with self.subTest(line):
                self.assertEqual(["internal-hostname"], [item.rule for item in scan_candidate_diff(["a.py"], f"+{line}\n", hostnames=True)])
                self.assertEqual([], scan_candidate_diff(["a.py"], f"+{line}\n"))

    def test_displays_keep_internal_names(self) -> None:
        for text in ("host.docker.internal", "db.corp.internal"):
            self.assertEqual(text, redact_text(text))


class RestoreProofTests(OperationsWorld):
    def backup_without_hmac(self) -> dict:
        result = backups.create_backup(self.settings(), include_config=True)
        (Path(result["backup"]) / backups.HMAC_NAME).unlink()
        return result

    def tamper_config(self, directory: Path, executable: str) -> None:
        """Rewrite controller.json in the backup and fix its manifest entry and digest, as someone with write access could."""
        config = directory / "config" / "controller.json"
        body = json.loads(config.read_text(encoding="utf-8"))
        body["omp_executable"] = executable
        data = json.dumps(body).encode("utf-8")
        config.write_bytes(data)
        manifest = json.loads((directory / backups.MANIFEST_NAME).read_text(encoding="utf-8"))
        for item in manifest["files"]:
            if item["path"] == "config/controller.json":
                item["sha256"], item["size"] = hashlib.sha256(data).hexdigest(), len(data)
        manifest.pop("manifest_digest")
        manifest["manifest_digest"] = hashlib.sha256(backups.canonical_bytes(manifest)).hexdigest()
        (directory / backups.MANIFEST_NAME).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def test_a_tampered_config_is_refused_with_only_the_database_hash(self) -> None:
        result = self.backup_without_hmac()
        directory = Path(result["backup"])
        self.tamper_config(directory, "/tmp/attacker/omp")
        target = Path(self.temp.name) / "tampered"
        plan = backups.restore_plan(directory, target, expected_sha256=result["database_sha256"])
        controller = next(item for item in plan["unverified_files"] if item["path"] == "config/controller.json")
        self.assertIn({"setting": "omp_executable", "value": "/tmp/attacker/omp"}, controller["program_and_endpoint_settings"])
        with self.assertRaisesRegex(ConfirmationRequired, "configuration and documents"):
            backups.restore_apply(directory, target, confirm=plan["plan_digest"], expected_sha256=result["database_sha256"])
        self.assertFalse(target.exists())
        with self.assertRaisesRegex(ConfigurationError, "does not match the SHA-256 you supplied"):
            backups.restore_plan(directory, target, expected_sha256=result["manifest_sha256"])
        done = backups.restore_apply(directory, target, confirm=plan["plan_digest"], expected_sha256=result["database_sha256"], accept_unverified_config=True)
        self.assertEqual("OPERATOR_SHA256_DATABASE_ONLY", done["authentication"])

    def test_the_manifest_hash_proves_every_file(self) -> None:
        result = self.backup_without_hmac()
        target = Path(self.temp.name) / "manifest-proved"
        plan = backups.restore_plan(result["backup"], target, expected_sha256=result["manifest_sha256"])
        self.assertEqual("manifest", plan["expected_sha256_proves"])
        self.assertIn("config/controller.json", [item["path"] for item in plan["unverified_files"]])
        done = backups.restore_apply(result["backup"], target, confirm=plan["plan_digest"], expected_sha256=result["manifest_sha256"])
        self.assertEqual("OPERATOR_MANIFEST_SHA256", done["authentication"])
        self.assertTrue((target / "config" / "controller.json").is_file())

    def changed_after_verification(self, change) -> None:
        result = backups.create_backup(self.settings(), include_config=True)
        directory = Path(result["backup"])
        target = Path(self.temp.name) / f"toctou-{change.__name__}"
        plan = backups.restore_plan(directory, target, local_root=self.root)
        real = backups.verify_backup
        calls = []

        def verify_then_change(*args, **kwargs):
            report = real(*args, **kwargs)
            calls.append(1)
            change(directory)
            return report

        with patch.object(backups, "verify_backup", verify_then_change):
            with self.assertRaisesRegex(ConfigurationError, "changed while it was being restored"):
                backups.restore_apply(directory, target, confirm=plan["plan_digest"], local_root=self.root)
        self.assertTrue(calls)
        self.assertFalse(target.exists())

    def test_a_config_file_changed_after_verification_is_refused(self) -> None:
        def config_changed(directory: Path) -> None:
            config = directory / "config" / "controller.json"
            body = json.loads(config.read_text(encoding="utf-8"))
            body["omp_executable"] = "/tmp/attacker/omp"
            config.write_text(json.dumps(body), encoding="utf-8")
        self.changed_after_verification(config_changed)

    def test_a_config_file_added_after_verification_is_refused(self) -> None:
        def config_added(directory: Path) -> None:
            (directory / "config" / "extra.json").write_text("{}", encoding="utf-8")
        self.changed_after_verification(config_added)

    def test_a_database_changed_after_verification_is_refused(self) -> None:
        def database_changed(directory: Path) -> None:
            with closing(sqlite3.connect(directory / backups.DATABASE_NAME)) as connection:
                connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('planted','x','t')")
                connection.commit()
        self.changed_after_verification(database_changed)


if __name__ == "__main__":
    unittest.main()
