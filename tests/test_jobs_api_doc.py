"""FC-21.2: ``docs/jobs-api.md`` says what the implementation does.

Every JSON example in the guide is checked against the code: the envelopes pass the real envelope and parameter validation, the job and result examples have exactly the fields the code produces
(and the result examples validate against ``schemas/job-result-v1.schema.json``), the statuses it names are the ones the code derives, the limits it quotes are the code's constants, and the guide is
linked from the documentation map and from the intent reference.
"""
from __future__ import annotations

import json
import time
import re
import unittest
from datetime import UTC, datetime
from pathlib import Path

import jsonschema

from forgecommand import documents, external_jobs, intents, work_plans
from tests import fast_fixtures
from tests.intent_world import IntentWorld

ROOT = Path(__file__).resolve().parents[1]
DOC = (ROOT / "docs" / "jobs-api.md").read_text(encoding="utf-8")
SCHEMA = json.loads((ROOT / "schemas" / "job-result-v1.schema.json").read_text(encoding="utf-8"))
BLOCKS = [json.loads(text) for text in re.findall(r"```json\n(.*?)\n```", DOC, re.S)]
JOB_KEYS = {"correlation_id", "created_at", "document_ids", "job_id", "needs", "plan_id", "reason", "request_id", "risk", "status", "target", "tasks", "template_id", "template_version", "updated_at"}
OPTIONAL_JOB_KEYS = {"started_at", "completed_at", "callback"}      # (errata 1 and addendum 1: optional in the schema; an example may show them)
FIXED_NOW = datetime(2026, 10, 20, 9, 0, 0, tzinfo=UTC)


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ExampleTests(IntentWorld):
    def setUp(self) -> None:
        super().setUp()
        self.service._now = lambda: FIXED_NOW

    def of(self, predicate) -> list[dict]:
        return [block for block in BLOCKS if predicate(block)]

    def test_there_are_examples_of_every_kind_the_guide_promises(self) -> None:
        self.assertGreaterEqual(len(self.of(lambda b: "job" in b and "contract_version" in b)), 8)
        self.assertGreaterEqual(len(self.of(lambda b: "final" in b)), 5)
        statuses = {block["job"]["status"] for block in self.of(lambda b: "job" in b and "contract_version" in b)}
        self.assertTrue({"PLANNING", "RUNNING", "NEEDS_HUMAN", "SUCCEEDED", "CANCELLED", "BLOCKED", "FAILED", "UNKNOWN"} <= statuses, statuses)
        results = {block["status"] for block in self.of(lambda b: "final" in b)}
        self.assertTrue({"SUCCEEDED", "NEEDS_HUMAN", "CANCELLED", "UNKNOWN"} <= results, results)

    def test_every_envelope_passes_the_real_validation(self) -> None:
        envelopes = self.of(lambda b: "intent_type" in b and "idempotency_key" in b)
        self.assertEqual({"job.submit", "job.cancel"}, {block["intent_type"] for block in envelopes})
        for envelope in envelopes:
            with self.subTest(intent=envelope["intent_type"]):
                self.service.validate_envelope(envelope)
                self.service.specs[envelope["intent_type"]].validate(envelope["target"], envelope["params"])

    def test_every_job_read_has_exactly_the_fields_the_code_produces(self) -> None:
        for block in self.of(lambda b: "job" in b and "contract_version" in b):
            job = block["job"]
            with self.subTest(job=job["job_id"], status=job["status"]):
                self.assertEqual({"schema_version", "contract_version", "job"}, set(block))
                self.assertEqual(("1.0", "1"), (block["schema_version"], block["contract_version"]))
                self.assertTrue(JOB_KEYS | {"correlation_id"} <= set(job) <= JOB_KEYS | {"correlation_id"} | OPTIONAL_JOB_KEYS, set(job))      # (the code always produces the two optional keys; they are null until true)
                self.assertIn(job["status"], external_jobs.STATUSES)
                self.assertRegex(job["job_id"], external_jobs.JOB_ID.pattern)
                self.assertEqual({"kind", "id"}, set(job["target"]))
                for task in job["tasks"]:
                    self.assertEqual({"task_id", "state", "words"}, set(task))
                if job["status"] == "NEEDS_HUMAN":
                    self.assertTrue(job["needs"])

    def test_every_result_example_validates_against_the_schema(self) -> None:
        for block in self.of(lambda b: "final" in b):
            with self.subTest(job=block["job_id"], status=block["status"]):
                jsonschema.validate(block, SCHEMA)
                self.assertEqual(block["status"] in {"SUCCEEDED", "FAILED", "CANCELLED"} and block["final"], block["final"])
                if block["status"] in {"NEEDS_HUMAN", "UNKNOWN", "RUNNING"}:
                    self.assertFalse(block["final"])
                if block["status"] == "CANCELLED":
                    self.assertTrue(block["preserved"])

    def test_every_intent_answer_has_the_shape_the_pipeline_gives(self) -> None:
        for block in self.of(lambda b: "outcome" in b):
            with self.subTest(intent=block["intent_type"], outcome=block["outcome"]):
                self.assertTrue({"schema_version", "intent_id", "intent_type", "target", "outcome", "idempotent_replay"} <= set(block))
                if block["outcome"] == "SUCCEEDED" and block["intent_type"] == "job.submit":
                    self.assertEqual({"job_id", "message", "request_id", "status"}, set(block["result"]))
                    self.assertIn(block["result"]["status"], external_jobs.STATUSES)
                if block["outcome"] == "SUCCEEDED" and block["intent_type"] == "job.cancel" and not block["result"]["already_cancelled"]:
                    self.assertEqual({"already_cancelled", "cancelled_tasks", "job_id", "message", "not_cancelled_tasks", "stage"}, set(block["result"]))
                if block["outcome"] == "FAILED":
                    self.assertEqual({"message", "type"}, set(block["error"]))

    def test_the_error_examples_have_the_error_shape(self) -> None:
        shaped = self.of(lambda b: isinstance(b.get("error"), str))
        self.assertTrue({"invalid_intent", "conflict", "not_found", "forbidden", "unauthenticated"} <= {block["error"] for block in shaped})
        for block in shaped:
            self.assertEqual({"schema_version", "error", "message"}, set(block))

    def test_the_document_examples_have_the_upload_shape(self) -> None:
        uploads = self.of(lambda b: "document_id" in b and "scan" in b)
        self.assertEqual(2, len(uploads))
        for block in uploads:
            self.assertEqual({"digest", "document_id", "media_type", "name", "scan", "size"}, set(block))
            self.assertEqual({"findings", "needs_confirmation", "status", "summary"}, set(block["scan"]))


class StatementTests(unittest.TestCase):
    def test_the_guide_has_its_twelve_sections_in_order(self) -> None:
        headings = re.findall(r"^## (\d+)\. ", DOC, re.M)
        self.assertEqual([str(number) for number in range(1, 13)], headings)

    def test_the_routes_and_the_prefix_are_the_codes(self) -> None:
        self.assertIn(f"GET /api/v1/{external_jobs.JOB_ROUTE_PREFIX}/{{job_id}}", DOC)
        self.assertIn(f"GET /api/v1/{external_jobs.JOB_ROUTE_PREFIX}/{{job_id}}/result", DOC)
        self.assertNotIn("GET /api/v1/jobs/{job_id}`", DOC.replace("`GET /api/v1/jobs/{job_id}` is **not** a job read", ""))

    def test_every_status_the_code_derives_is_in_the_status_table(self) -> None:
        table = DOC.split("## 7. Status reference")[1].split("## 8.")[0]
        for status in external_jobs.STATUSES:
            self.assertIn(f"| `{status}` |", table)

    def test_the_quoted_limits_are_the_codes(self) -> None:
        self.assertIn(f"{external_jobs.MAX_OBJECTIVE:,} characters", DOC)
        self.assertIn(f"{documents.MAX_PER_REQUEST} files, {documents.MAX_REQUEST_BYTES // (1024 * 1024)} MB in all", DOC)
        self.assertIn(f"one file at most {documents.MAX_DOCUMENT_BYTES // (1024 * 1024)} MB", DOC)
        self.assertIn(f"{intents.MAX_NETWORK_BODY_BYTES // 1024} KiB", DOC)
        self.assertIn(f"{intents.ACTIONS_PER_MINUTE} a minute", DOC)
        self.assertIn(f"{work_plans.PLAN_LIFETIME_SECONDS // 60} minutes", DOC)
        self.assertIn(f"{intents.MAX_INTENT_LIFETIME_SECONDS // 60} minutes", DOC)
        self.assertIn(f"{intents.MAX_FUTURE_SKEW_SECONDS} seconds in the future", DOC)
        self.assertIn(f"{external_jobs.MAX_FILES} files", DOC)
        self.assertIn(f"{external_jobs.MAX_REASON} characters", DOC)

    def test_the_guide_has_the_how_to_sections_of_errata_1_and_they_agree_with_the_code(self) -> None:
        import ast
        import hashlib
        from forgecommand import job_files
        for heading in ("### Fetching and verifying a file the job produced", "### Reading who produced the work", "### Running the fixture with persistence and faults"):
            self.assertIn(heading, DOC)
        self.assertIn(f"GET /api/v1/{external_jobs.JOB_ROUTE_PREFIX}/{{job_id}}{external_jobs.FILES_SUFFIX}", DOC)
        self.assertIn(f"{job_files.MAX_FETCH_BYTES:,} bytes", DOC)
        self.assertIn(f"{job_files.MAX_HASH_BYTES // (1024 * 1024)} MiB", DOC)
        for kind in ("ADDED", "MODIFIED", "DELETED", "RENAMED", "CHANGED"):
            self.assertIn(f"`{kind}`", DOC)
        for kind in ("http_5xx", "rate_limited_429", "drop_after_commit", "in_flight_409", "--state-file", "--fault", "--enable-control"):
            self.assertIn(kind, DOC)
        for program in re.findall(r"```python\n(.*?)\n```", DOC, re.S):
            ast.parse(program)
        self.assertIn(hashlib.sha256(b"# New guide\nA file the job added.\n").hexdigest(), DOC)      # (the digest the guide shows is the digest of the bytes it names)
        self.assertIn("treat `null` as \"not recorded\"", " ".join(DOC.split()))
        self.assertIn("evidence, not proof", DOC)
        flat = " ".join(DOC.split())
        for phrase in ("256 MiB", "latest verified attempt", "fetch them only from a final result", "SIGTERM", "FETCH_LINK=$(", '"retry_after": 5', '"hold_seconds": 3', "no `fetch` link"):
            self.assertIn(phrase, flat, phrase)
        self.assertIn("at least as long as it keeps the job record", " ".join(DOC.split()))

    def test_the_guide_has_the_how_to_of_addendum_1_and_it_agrees_with_the_code(self) -> None:
        import ast
        from forgecommand import job_callbacks as jc
        from tests.fixtures import job_callback_verify as verifier
        heading = "### Being told that a job finished (the completion callback)"
        self.assertIn(heading, DOC)
        text = DOC.split(heading)[1]
        flat = " ".join(text.split())
        for phrase in ("Polling is always available and stays the authority", "completion-callback", "forgecommand principal callback enable --principal example-automation --host receiver.example.test",
                       "forgecommand principal callback rotate", "forgecommand principal callback show", "jobs.callback_plain_http", "4 delivery", "keyed with the secret exactly as it was shown",
                       "10, 60 and 300 seconds", "more than 5 minutes", "at least 24 hours", "constant time", "informational", "never fetch an address taken from a notice", "--callback-secret",
                       "`400 invalid_intent`", "`JobRefused`", "never changes the job"):
            self.assertIn(phrase.replace("4 delivery", "four attempts") if phrase == "4 delivery" else phrase, flat, phrase)
        for code in jc.ERRORS:
            self.assertIn(f"`{code}`", text)
        for event in jc.EVENTS:
            self.assertIn(event, text)
        for header in (jc.HEADER_EVENT, jc.HEADER_DELIVERY, jc.HEADER_TIMESTAMP, jc.HEADER_SIGNATURE):
            self.assertIn(header, text)
        (program,) = re.findall(r"```python\n(.*?)\n```", text, re.S)
        ast.parse(program)
        namespace: dict = {}
        exec(compile(program.replace('if __name__ == "__main__":', "if False:"), "receiver", "exec"), namespace)      # (the receiver is a real program: its check agrees with the reference verifier)  # noqa: S102 - runs the receiver program under test in a scratch namespace
        self.assertEqual(64, len(namespace["SECRETS"][0]))
        body = jc.body_bytes("job.finished", "job-0123456789abcdef", "SUCCEEDED", True).encode()
        stamp = int(time.time())
        headers = {"X-ForgeCommand-Timestamp": str(stamp), "X-ForgeCommand-Signature": jc.sign(namespace["SECRETS"][0], stamp, body)}
        self.assertEqual(verifier.VALID, verifier.verify(headers, body, namespace["SECRETS"], stamp))
        self.assertIn(f"{jc.MAX_URL_BYTES:,} bytes", DOC)
        self.assertEqual(["completion-callback"], list(external_jobs.FEATURES))
        self.assertIn('"completion-callback"', DOC.split("## 12. Versioning")[1])

    def test_the_guide_is_linked_and_names_no_product_or_model(self) -> None:
        self.assertIn("jobs-api.md", (ROOT / "docs" / "README.md").read_text(encoding="utf-8"))
        self.assertIn("jobs-api.md", (ROOT / "docs" / "agent-map-api.md").read_text(encoding="utf-8"))
        for word in ("claude", "anthropic", "openai", "gpt", "codex", "gemini", "llama", "opus", "sonnet", "haiku"):
            self.assertIsNone(re.search(rf"\b{word}\b", DOC, re.I), word)

    def test_the_guide_uses_neutral_examples_only(self) -> None:
        self.assertIn("example-project", DOC)
        self.assertIn("controller.example.test", DOC)
        self.assertNotRegex(DOC, r"(?i)example-corp|chainfire|workstation-specific|192\.168\.|\b10\.\d+\.\d+\.\d+")


if __name__ == "__main__":
    unittest.main()
