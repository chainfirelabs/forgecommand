"""Table-driven regression tests for display redaction (finding F-015)."""

from __future__ import annotations

import json
import unittest

from forgecommand.evidence import bounded_redacted, sensitive_key
from forgecommand.security import redact_text


JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
OPERATOR = "fct1." + "0123456789abcdef" + "." + "ab" * 32
PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAxyz\nabc123\n-----END RSA PRIVATE KEY-----"

# (label, text, fragment that must not survive)
SECRET_VALUES = (
    ("authorization-bearer", "Authorization: Bearer abc123SECRETvalue", "abc123SECRETvalue"),
    ("authorization-basic", "authorization=Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
    ("authorization-json", '{"Authorization": "Bearer zzTOPSECRETzz"}', "zzTOPSECRETzz"),
    ("bearer-bare", "sent Bearer tok_ABC.def-ghi to server", "tok_ABC.def-ghi"),
    ("openai-key", "key sk-abcdefghijklmnopqrstuvwx1234", "abcdefghijklmnopqrstuvwx1234"),
    ("anthropic-key", "key sk-ant-api03-AbCdEfGhIjKlMnOp", "AbCdEfGhIjKlMnOp"),
    ("github-ghp", "ghp_" + "A1" * 18, "A1A1A1A1"),
    ("github-gho", "gho_" + "B2" * 18, "B2B2B2B2"),
    ("github-ghu", "ghu_" + "C3" * 18, "C3C3C3C3"),
    ("github-ghs", "ghs_" + "D4" * 18, "D4D4D4D4"),
    ("github-ghr", "ghr_" + "E5" * 18, "E5E5E5E5"),
    ("github-pat", "github_pat_" + "F6" * 20, "F6F6F6F6"),
    ("slack-bot", "xoxb-123456789012-abcdefABCDEF", "abcdefABCDEF"),
    ("slack-user", "xoxp-123456789012-abcdefABCDEF", "abcdefABCDEF"),
    ("slack-a-o-s-r", "xoxa-1234567890-ZZ xoxo-1234567890-YY xoxs-1234567890-XX xoxr-1234567890-WW", "1234567890"),
    ("aws-access-key-id", "id AKIAIOSFODNN7EXAMPLE end", "AKIAIOSFODNN7EXAMPLE"),
    ("jwt", "token " + JWT, "dBjftJeZ4CVPmB92K27uhbUJU1p1r"),
    ("pem-block", "before\n" + PEM + "\nafter", "MIIEowIBAAKCAQEAxyz"),
    ("pem-unterminated", "x -----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBg", "MIIBVQIBADANBg"),
    ("url-userinfo", "clone https://alice:hunter2pw@example.test/repo.git", "hunter2pw"),
    ("operator-token", "header " + OPERATOR, "ab" * 32),
    ("operator-token-partial", "cut " + OPERATOR[:40], "0123456789abcdef.ab"),
    ("gitlab-token", "glpat-" + "x" * 22, "xxxxxxxx"),
    # FR-13: key/value forms keyed on the sensitive vocabulary, and further provider prefixes.
    ("kv-password", "password=hunter2pw", "hunter2pw"),
    ("kv-colon", "db_password: s3cretValue9", "s3cretValue9"),
    ("kv-aws-env", "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIK7MDENG", "wJalrXUtn"),
    ("kv-token", "token=tok9Abc12345", "tok9Abc12345"),
    ("kv-json", '{"password":"hunter2json","n":1}', "hunter2json"),
    ("kv-cookie", "Cookie: sid=cookieValue123; theme=dark", "cookieValue123"),
    ("kv-set-cookie-late", "response header set-cookie: sid=lateCookie777; Path=/", "lateCookie777"),
    ("query-access-token", "https://api.test/v1?access_token=Zq9Xw8Vv7Uu&y=1", "Zq9Xw8Vv7Uu"),
    ("kv-passphrase", "passphrase=correct-horse-battery", "correct-horse"),
    ("kv-signing-key", "signing_key: MIIabcSIGNVALUE", "MIIabcSIGN"),
    ("kv-hmac-key", "HMAC_KEY=deadbeefcafe1234", "deadbeefcafe"),
    ("kv-dsn", "dsn=sentryDSNvalue99", "sentryDSNvalue99"),
    ("kv-otp", "otp=482913", "482913"),
    ("google-api-key", "key AIza" + "Sy" * 18, "SySySySy"),
    ("huggingface", "hf_" + "aB3" * 12, "aB3aB3aB3"),
    ("npm-token", "npm_" + "x9" * 20, "x9x9x9x9"),
    ("slack-webhook", "post https://hooks.slack.com/services/T0001/B0002/abcdEFGH1234", "abcdEFGH1234"),
    ("openai-project-key", "sk-proj-AbCdEf123456_uvwxyzQRST", "AbCdEf123456"),
    ("encrypted-private-key", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFHDBOBgkqhkiG9w0BBQ0wQTApBgkq\n-----END ENCRYPTED PRIVATE KEY-----", "MIIFHDBOBgkqhkiG9w0"),
)

# Non-secret text that must remain intact.
VISIBLE_TEXT = (
    "task-force-alpha completed", "the author wrote authority notes",
    "https://example.test/path@x", "http://host:8080/path", "sha256 " + "a" * 64,
    "skipping sk- prefix", "ask-me-anything-please",
    "footprint=5 tokens_input: 5 session_id=abc", "environment: production", "max_output_tokens=4096 token_digest: abcdef12",
    "key_count=3 hmac_key_id: 0123abcd", "wordsnippet=1 keywords: a,b",
)

SENSITIVE_KEYS = (
    "api_key", "apiKey", "api-key", "APIKEY", "access_key", "secret", "client_secret", "token", "access_token",
    "authToken", "authtoken", "password", "passwd", "db_password", "authorization", "Authorization", "auth", "oauth",
    "auth_header", "cookie", "set-cookie", "Set-Cookie", "bearer", "private_key", "privateKey", "credential",
    "credentials", "session", "session_token", "sessionKey", "environment", "AWS_SECRET_ACCESS_KEY",
    "passphrase", "signing_key", "ssh_key", "hmac_key", "encryption_key", "signingKey", "DATABASE_DSN", "dsn", "otp", "one_time_otp",
)
# Identifiers, digests and counters stay visible: they are not secrets.
VISIBLE_KEYS = (
    "tokens_input", "tokens_output", "input_tokens", "output_tokens", "max_output_tokens", "token_digest",
    "token_sha256", "token_id", "session_id", "session_digest", "secret_digest", "credential_id", "author",
    "authority", "task_id", "repository_id", "commit_sha", "key_count", "summary", "status",
    "footprint", "keywords", "hmac_key_id", "otp_id", "dsn_digest",
)
# password material is never exempted by an identifier suffix.
ALWAYS_SENSITIVE_KEYS = ("password_hash", "passwd_digest", "db_password_id")


class RedactionTests(unittest.TestCase):
    def test_secret_value_forms_are_redacted(self) -> None:
        for label, text, fragment in SECRET_VALUES:
            with self.subTest(label=label):
                self.assertNotIn(fragment, redact_text(text))
                self.assertNotIn(fragment, json.dumps(bounded_redacted(text)))
                self.assertIn("[redacted]", bounded_redacted(text))

    def test_key_value_rule_keeps_the_key_and_the_neighbouring_text(self) -> None:
        self.assertEqual("login password=[redacted] done", redact_text("login password=hunter2 done"))
        self.assertEqual("GET /x?access_token=[redacted]&y=1", redact_text("GET /x?access_token=abcd&y=1"))
        self.assertEqual("a=1 token=[redacted] b=2", redact_text("a=1 token=zzz b=2"))
        self.assertEqual("Cookie: [redacted]", redact_text("Cookie: sid=1; a=2"))

    def test_hostile_text_is_scanned_in_linear_time(self) -> None:
        import time
        started = time.monotonic()
        redact_text("a" * 400_000 + "=" + "b" * 100_000)
        redact_text("password" * 50_000)
        self.assertLess(time.monotonic() - started, 5.0)

    def test_url_userinfo_keeps_scheme_and_host(self) -> None:
        self.assertEqual(
            "clone https://[redacted]@example.test/repo.git",
            redact_text("clone https://alice:pw@example.test/repo.git"),
        )

    def test_non_secret_text_is_unchanged(self) -> None:
        for text in VISIBLE_TEXT:
            with self.subTest(text=text):
                self.assertEqual(text, bounded_redacted(text))

    def test_sensitive_keys(self) -> None:
        for key in SENSITIVE_KEYS + ALWAYS_SENSITIVE_KEYS:
            with self.subTest(key=key):
                self.assertTrue(sensitive_key(key))
                self.assertEqual({key: "[redacted]"}, bounded_redacted({key: "visible-value"}))

    def test_identifier_and_count_keys_stay_visible(self) -> None:
        for key in VISIBLE_KEYS:
            with self.subTest(key=key):
                self.assertFalse(sensitive_key(key))
                self.assertEqual({key: 7}, bounded_redacted({key: 7}))

    def test_nested_structures_and_keys(self) -> None:
        value = {
            "a": [{"headers": {"Authorization": "Bearer abcdefgh", "Cookie": "sid=1", "x-ok": "fine"}},
                  ("sk-ant-api03-ZZZZZZZZZZ", {"note": "see ghp_" + "Q9" * 18})],
            "usage": {"tokens_input": 5, "session_id": "s-1", "token_digest": "d" * 64},
            "https://u:p4ss@h.test/": "key-is-a-secret-url",
        }
        out = bounded_redacted(value)
        dumped = json.dumps(out)
        for leak in ("abcdefgh", "sid=1", "ZZZZZZZZZZ", "Q9Q9Q9", "p4ss"):
            self.assertNotIn(leak, dumped)
        self.assertEqual("fine", out["a"][0]["headers"]["x-ok"])
        self.assertEqual({"tokens_input": 5, "session_id": "s-1", "token_digest": "d" * 64}, out["usage"])

    def test_truncation_never_leaves_a_secret_prefix(self) -> None:
        secret = "sk-ant-api03-" + "Z" * 40
        for _label, text, fragment in SECRET_VALUES:
            for pad in (0, 1, 7, 20):
                for maximum in range(1, len(text) + pad + 12, 3):
                    out = bounded_redacted("." * pad + " " + text, maximum_string=maximum)
                    visible = out.replace("[redacted]", "").replace("[truncated]", "")
                    self.assertNotIn(fragment[:6], visible, (text, pad, maximum))
        for maximum in range(1, 40):
            out = bounded_redacted("xx " + secret, maximum_string=maximum)
            self.assertNotIn("sk-", out)
            self.assertNotIn("ZZ", out)

    def test_truncation_does_not_split_a_marker(self) -> None:
        text = "ab sk-" + "k" * 20 + " tail"
        for maximum in range(3, 14):
            out = bounded_redacted(text, maximum_string=maximum)
            body = out[: -len("[truncated]")] if out.endswith("[truncated]") else out
            self.assertNotIn("[", body.replace("[redacted]", ""), (maximum, out))
        self.assertEqual("ab [redacted] tail", bounded_redacted(text, maximum_string=18))
        self.assertEqual("ab [truncated]", bounded_redacted(text, maximum_string=8))

    def test_long_plain_text_is_still_truncated(self) -> None:
        self.assertEqual("a" * 10 + "[truncated]", bounded_redacted("a" * 50, maximum_string=10))


class ProjectionRedactionTests(unittest.TestCase):
    """FR-13: free-text projections redact before they bound, and a bounded projection says it was cut."""

    def test_acp_failure_projection_redacts_the_reason_before_bounding_it(self) -> None:
        from forgecommand.controller import Controller
        secret = "ghp_" + "Q7" * 18
        row = {"runner_id": "r", "task_id": "t", "attempt_id": "a", "state": "FAILED", "completed_at": "now",
               "evidence_json": json.dumps({"reason": f"auth failed password=hunter2LEAK {secret} " + "x" * 600, "runner_shutdown_proven": True})}
        projected = Controller._acp_failure_projection(row)
        self.assertNotIn("hunter2LEAK", projected["reason"])
        self.assertNotIn("Q7Q7", projected["reason"])
        self.assertTrue(projected["reason"].endswith("[truncated]"))
        self.assertIs(True, projected["runner_shutdown_proven"])

    def test_query_projection_keeps_the_truncation_marker(self) -> None:
        from forgecommand.queries import _project_record
        record = _project_record({"detail": "word " * 600, "n": 3}, kind="test")
        self.assertTrue(record["detail"].endswith("[truncated]"), record["detail"][-40:])
        self.assertEqual(3, record["n"])

    def test_trace_shows_reason_prose_as_a_digest_not_as_text(self) -> None:
        import sqlite3
        from forgecommand.trace import _clean
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        row = connection.execute("SELECT 'password=hunter2LEAK in the reason' AS reason, 'plain' AS actor").fetchone()
        cleaned = _clean(row, prose=("reason",))
        self.assertNotIn("hunter2LEAK", json.dumps(cleaned))
        self.assertEqual(64, len(cleaned["reason"]["sha256"]))
        self.assertEqual("plain", cleaned["actor"])

    def test_url_userinfo_redaction_is_linear_on_adversarial_scheme_runs(self) -> None:
        """G1: ``scheme://user:pass@`` redaction once rescanned every interior boundary of ``a.b-a.b-``; 20,000 repeats took about nine seconds."""
        import time
        adversarial = {
            "dotted-run": "a.b-" * 50_000,
            "digit-run": "1-" * 100_000,
            "colon-run": "a://" + ":" * 200_000,
            "pair-run": "a://" + "u:" * 100_000,
            "many-schemes": "a://u:" * 40_000,
            "long-scheme-no-separator": "x" * 200_000 + "://",
        }
        for label, text in adversarial.items():
            with self.subTest(label=label):
                started = time.perf_counter()
                redact_text(text)
                self.assertLess(time.perf_counter() - started, 2.0, f"{label} must be redacted in linear time")

    def test_url_userinfo_forms_are_still_redacted(self) -> None:
        for label, text, secret in (
            ("plain", "clone https://user:hunter2@host/x.git now", "hunter2"),
            ("leading-hyphen", "-http://user:hunter2@host/x", "hunter2"),
            ("compound-scheme", "git+ssh://user:hunter2@host/x", "hunter2"),
            ("after-dotted-run", "a.b-a.b-https://user:hunter2@host/x", "hunter2"),
            ("upper-case", "HTTPS://user:hunter2@host/x", "hunter2"),
        ):
            with self.subTest(label=label):
                redacted = redact_text(text)
                self.assertNotIn(secret, redacted)
                self.assertIn("[redacted]@", redacted)
        self.assertEqual("see https://example.org/a:b@c", redact_text("see https://example.org/a:b@c"))


if __name__ == "__main__":
    unittest.main()
