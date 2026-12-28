"""FC-29: the usage guide for per-request cloud permission and live-agent questions says what the code does.

The JSON examples in the section pass the real envelope and parameter validation, the ledger's columns and the audit details are the ones the code writes, the facts of
``request.revoke_cloud`` have the documented shape, the limits quoted are the code's constants, and the live-question guide is linked from the documentation map.
"""
from __future__ import annotations

import json
import re
import unittest
from datetime import UTC, datetime
from pathlib import Path

from forgecommand import runtime_questions
from forgecommand.cloud_access import CloudAccess
from tests import fast_fixtures
from tests.intent_world import IntentWorld, REPOSITORY

ROOT = Path(__file__).resolve().parents[1]
SECTION = (ROOT / "tests" / "fixtures" / "cloud_and_agent_question_examples.md").read_text(encoding="utf-8")      # (API detail, kept as a fixture; the guide is docs/guides/ask-for-work.md)
START = "### Cloud permission for one request, and questions from a running agent"
BLOCKS = [json.loads(text) for text in re.findall(r"```json\n(.*?)\n```", SECTION, re.S)]
FIXED_NOW = datetime(2026, 10, 25, 12, 0, 0, tzinfo=UTC)
RID = "rq-0123456789abcdef"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ExampleTests(IntentWorld):
    EXTRA_REPOSITORIES = ()

    def setUp(self) -> None:
        super().setUp()
        self.service._now = lambda: FIXED_NOW

    def test_every_envelope_passes_the_real_validation(self) -> None:
        self.assertEqual(["work.submit", "request.revoke_cloud", "request.answer_agent"], [block["intent_type"] for block in BLOCKS])
        for envelope in BLOCKS:
            with self.subTest(intent=envelope["intent_type"]):
                self.service.validate_envelope(envelope)
                self.service.specs[envelope["intent_type"]].validate(envelope["target"], envelope["params"])

    def test_the_ledger_columns_and_the_audit_details_are_the_ones_the_code_writes(self) -> None:
        columns = [row[1] for row in self.db.query("PRAGMA table_info(request_cloud_events)")]
        names = {name for line in SECTION.splitlines() if line.startswith("| `") for name in re.findall(r"`([a-z_]+)`", line.split("|")[1])}
        self.assertEqual(set(columns), names)                                  # the table documents exactly the columns the migration made
        access = CloudAccess(self.db)
        access.set_request_choice(RID, REPOSITORY, allow=True, actor="local:uid:1000", is_local=True, human=True)
        access.revoke_request(RID, actor="local:uid:1000", is_local=True, human=True)
        choice = json.loads(self.db.query("SELECT details_json FROM audit_events WHERE event_type='REQUEST_CLOUD_CHOICE'")[0][0])
        revoked = json.loads(self.db.query("SELECT details_json FROM audit_events WHERE event_type='REQUEST_CLOUD_REVOKED'")[0][0])
        self.assertEqual({"request_id", "repository_id", "choice", "event_id", "account_id", "is_local", "is_human", "prospective", "repository_event", "group_json"}, set(choice))
        self.assertEqual({"request_id", "event_id"}, set(revoked))
        for key in list(choice) + list(revoked):
            self.assertIn(f"`{key}`", SECTION)
        self.assertIn("`REQUEST_CLOUD_CHOICE`", SECTION)
        self.assertIn("`REQUEST_CLOUD_REVOKED`", SECTION)

    def test_the_facts_of_the_revoke_intent_are_the_documented_shape(self) -> None:
        self.assertEqual({"request_id": RID, "receipt": {}}, self.service.requests.revoke_cloud_facts(RID))
        CloudAccess(self.db).set_request_choice(RID, REPOSITORY, allow=True, actor="local:uid:1000", is_local=True, human=True)
        facts = self.service.requests.revoke_cloud_facts(RID)
        self.assertEqual({"request_id", "receipt"}, set(facts))
        self.assertEqual({"event_id", "choice"}, set(facts["receipt"]))
        self.assertIn('{"request_id": "rq-0123456789abcdef", "receipt": {"event_id": 3, "choice": "ALLOW"}}', SECTION)
        self.assertIn("`receipt` is `{}` when the\nrequest has none", SECTION)


    def test_the_revoke_example_runs_through_the_service_and_records_the_revoked_row(self) -> None:
        """F7: the example is executed, not only validated (the request id and the digest are the live ones; every other field is the example's)."""
        example = next(block for block in BLOCKS if block["intent_type"] == "request.revoke_cloud")
        request_id = self.service.requests.submit("local:uid:1000", "Tidy the docs", REPOSITORY, "LOW", kind="WORK", allow_cloud=True, is_local=True, human=True)["request_id"]
        self.assertEqual("ALLOW", self.service.requests.revoke_cloud_facts(request_id)["receipt"]["choice"])
        digest = self.service.precondition("request.revoke_cloud", request_id)["precondition_digest"]
        envelope = {**example, "target": request_id, "precondition_digest": digest}
        outcome = self.service.submit(self.local, envelope)
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        self.assertTrue(outcome["result"]["cloud_revoked"])
        self.assertEqual(["ALLOW", "REVOKED"], [row["choice"] for row in self.db.query("SELECT choice FROM request_cloud_events WHERE request_id=? ORDER BY event_id", (request_id,))])
        again = self.service.submit(self.local, {**envelope, "idempotency_key": "ui-3c4d5e6f7a8b9c0d", "precondition_digest": self.service.precondition("request.revoke_cloud", request_id)["precondition_digest"]})
        self.assertTrue(again["result"]["already_stopped"])            # the second revoke documented below is a harmless success


class StatementTests(unittest.TestCase):
    def test_the_limits_and_the_events_quoted_are_the_codes(self) -> None:
        self.assertEqual(16, runtime_questions.MAX_QUESTIONS_PER_RUN)
        self.assertEqual(8000, runtime_questions.MAX_REPLY_BYTES)
        self.assertIn("at most 16 in an attempt", SECTION)
        self.assertIn("(1 to 8,000 characters)", SECTION)
        source = (ROOT / "src" / "forgecommand" / "runtime_questions.py").read_text(encoding="utf-8")
        for event in ("ASKED", "ANSWERED", "DELIVERED", "EXPIRED", "ABANDONED"):
            self.assertIn(f"`AGENT_QUESTION_{event}`", SECTION)
        for event in ("ASKED", "ANSWERED", "DELIVERED", "EXPIRED"):
            self.assertIn(f'"AGENT_QUESTION_{event}"', source)
        self.assertIn('"AGENT_QUESTION_" + target', source)         # ABANDONED (and EXPIRED) when a question is settled

    def test_the_repaired_behaviour_is_what_the_guides_promise(self) -> None:
        guide = (ROOT / "docs" / "development" / "live-agent-questions.md").read_text(encoding="utf-8")
        user = (ROOT / "docs" / "guides" / "ask-for-work.md").read_text(encoding="utf-8")
        self.assertIn("live_questions: true", guide)
        self.assertIn("refuses one that looks like a secret", guide)
        self.assertIn("Stop cloud use", user)
        self.assertIn("If the controller picks the project, it stays local", user)
        self.assertIn("Never write passwords, keys or tokens", (ROOT / "docs" / "guides" / "answer-a-decision.md").read_text(encoding="utf-8"))

    def test_the_docs_are_linked_from_the_map_and_the_upgrade_notes_exist(self) -> None:
        readme = (ROOT / "docs" / "README.md").read_text(encoding="utf-8")
        self.assertIn("development/live-agent-questions.md", readme)
        lifecycle = (ROOT / "docs" / "development" / "schema-upgrade-history.md").read_text(encoding="utf-8")
        recovery = (ROOT / "docs" / "product" / "backup-recovery.md").read_text(encoding="utf-8")
        self.assertIn("### Upgrade to schemas 68 and 69", lifecycle)
        self.assertIn("### Rolling back schemas 68 and 69", recovery)
        anchor = re.search(r"backup-recovery\.md#([a-z0-9-]+)\)", lifecycle[lifecycle.index("### Upgrade to schemas 68 and 69"):]).group(1)
        heading = re.search(r"^### (Rolling back schemas 68 and 69.*)$", recovery, re.M).group(1)
        self.assertEqual(anchor, re.sub(r"[^a-z0-9 -]", "", heading.lower()).replace(" ", "-"))


if __name__ == "__main__":
    unittest.main()
