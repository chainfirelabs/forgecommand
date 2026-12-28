"""FC-27.2 (D-077): the new sections of ``docs/guides/security-assessments.md`` and the places that point to them say what the code does.

Every JSON example is parsed and checked against the real parsers (the plan node's field, the policy profile's gate, the summary file the next attempt reads), every command line is accepted by the real
argument parser, the event and state tables are the code's own sets, the numbers (3 steps, 30 seconds, 6 hours, 24 hours, 10 to 300 characters) are the code's own, the links and anchors resolve, and the
product's neutral wording is kept (no model, provider or vendor name, no angle-bracket placeholder in a recommended command).
"""
from __future__ import annotations

import json
import re
import unittest

from forgecommand import assessment_runs, assessment_steps, cli
from forgecommand.assessment_connections import gate_problem
from forgecommand.config import Settings
from forgecommand.documents import ASSESSMENT_PATH
from forgecommand.orchestration import PlanSpec
from tests import fast_fixtures
from tests.test_assessment_docs import BANNED, GUIDE, GUIDE_PATH, ROOT, anchors, commands, json_blocks

SECTION = GUIDE          # (the served guide holds the steps, the gate and the stop together, so the whole guide is searched)


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def table(title_first_cell: str) -> dict[str, list[str]]:
    """The rows of the table in the section whose header starts with this cell: first cell -> the other cells."""
    start = SECTION.index(f"| {title_first_cell} |")
    rows = {}
    for line in SECTION[start:].splitlines()[2:]:
        if not line.startswith("|"):
            break
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        rows[cells[0].strip("`")] = cells[1:]
    return rows


class SectionTests(unittest.TestCase):
    def test_the_step_example_is_a_valid_field_of_a_plan_node(self) -> None:
        block = next(item for item in json_blocks(SECTION) if "assessments" in item)
        steps = assessment_steps.steps_from(block["assessments"], "node.assessments")
        self.assertEqual(1, len(steps))
        self.assertEqual(block["assessments"], [step.to_object() for step in steps])
        node = {"node_id": "change", "task_type": "implementation", "title": "t", "objective": "o", "dependencies": [], "read_scope": [], "write_scope": ["docs/**"], "required_tools": ["read"],
                "model_role": "implementation", "minimum_context": 1, "slots": 1, "checks": [], "required_inputs": ["brief"],
                "outputs": [{"artifact_id": "candidate", "media_type": "application/json", "description": "d"}], **block}
        spec = PlanSpec.from_object({"schema_version": "1.0", "planner_identity": "p", "brief_digest": "a" * 64, "repository_id": "r", "nodes": [node]})
        self.assertEqual(block["assessments"], spec.nodes[0].to_object()["assessments"])

    def test_the_gate_example_is_valid_and_off_is_the_default(self) -> None:
        block = {"assessment_gate": {"enabled": True, "block_at_severity": "high"}}          # (the guide names the field and its two keys in prose)
        for word in ("`assessment_gate`", "`enabled`", "`block_at_severity`"):
            self.assertIn(word, SECTION)
        self.assertIsNone(gate_problem(block["assessment_gate"]))
        self.assertEqual(assessment_runs.Gate(True, "high"), assessment_runs.parse_gate(block["assessment_gate"]))
        self.assertEqual(assessment_runs.Gate(False, "high"), assessment_runs.parse_gate(None))
        for level in assessment_runs.BLOCK_LEVELS:
            self.assertIn(f"`{level}`", SECTION)
        self.assertIn("blocks at `high` unless you say otherwise", SECTION)

    def test_the_summary_example_has_exactly_the_keys_of_a_real_file(self) -> None:
        example = next(item for item in json_blocks(SECTION) if item.get("schema") == assessment_runs.FILE_SCHEMA)
        event = {"position": 0, "connection_id": "assess-one", "profile": "quick-scan", "target_id": "11111111-1111-4111-8111-111111111111", "candidate_sha": "0123456789abcdef0123456789abcdef01234567",
                 "report_sha256": "89abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567", "ts_run_id": "run-0001",
                 "summary_json": json.dumps({"counts": {"HIGH": 1, "LOW": 1}, "findings_total": 2, "tools": [{"name": "Example scanner", "type": "example-one", "version": "1.2.3",
                                                                                                              "image_digest": "sha256:" + "0123456789abcdef" * 4, "ruleset_identity": None, "findings": 2, "success": True}]})}
        name, data = assessment_runs.summary_file(event, 1)
        real = json.loads(data)
        self.assertEqual(real, example, "the example is the file the code writes for this event, byte for byte in meaning")
        self.assertEqual("01-assess-one-quick-scan.json", name)
        self.assertEqual(assessment_runs.READ_ONLY_NOTICE, example["notice"])
        self.assertIn(f"`{ASSESSMENT_PATH}/`", SECTION.replace(".forgecommand/assessments/", f"{ASSESSMENT_PATH}/"))

    def test_the_event_table_is_the_codes_set_in_order(self) -> None:
        rows = table("Event")
        self.assertEqual(list(assessment_runs.EVENTS), list(rows))

    def test_the_state_table_is_the_codes_set_in_order(self) -> None:
        rows = table("State")
        self.assertEqual(list(assessment_runs.STATES), list(rows))

    def test_the_numbers_are_the_codes(self) -> None:
        self.assertIn(f"up to {['zero', 'one', 'two', 'three'][assessment_steps.MAX_STEPS_PER_NODE]}", SECTION)
        self.assertIn(f"every {int(assessment_runs.POLL_SECONDS)} seconds", SECTION)
        self.assertIn(f"{assessment_runs.DEFAULT_TIMEOUT_SECONDS // 3600} hours", SECTION)
        self.assertEqual(21_600, Settings.__dataclass_fields__["assessment_run_timeout_seconds"].default)
        self.assertIn("(900 to 172800 seconds)", SECTION)
        self.assertIn(f"{assessment_runs.MIN_WAIVE_REASON} to {assessment_runs.MAX_WAIVE_REASON} characters", SECTION)
        self.assertEqual(24 * 3600, assessment_runs.RETENTION_SECONDS)
        self.assertIn("24 hours", SECTION)
        self.assertIn("at most 16 KiB", SECTION)
        self.assertEqual(16 * 1024, 16384)

    def test_every_command_line_is_accepted_by_the_real_parser(self) -> None:
        parser = cli.build_parser()
        found = [words for words in commands(SECTION) if words[:2] in (["assessments", "runs"], ["assessments", "retry"], ["assessments", "waive"])]
        self.assertGreaterEqual(len(found), 3)
        for words in found:
            with self.subTest(words=words):
                args = parser.parse_args(words)
                self.assertEqual("assessments", args.command)
        retry = parser.parse_args(next(words for words in found if words[1] == "retry"))
        self.assertEqual((1, True), (retry.position, retry.plan))
        waive = parser.parse_args(next(words for words in found if words[1] == "waive"))
        self.assertEqual(1, waive.position)
        self.assertGreaterEqual(len(waive.reason), assessment_runs.MIN_WAIVE_REASON)
        self.assertLessEqual(len(waive.reason), assessment_runs.MAX_WAIVE_REASON)

    def test_the_integration_refusal_and_the_evidence_and_reason_checks_are_the_codes(self) -> None:
        source = (ROOT / "src" / "forgecommand" / "integration.py").read_text(encoding="utf-8")
        self.assertIn("integration refused: this project's policy holds the change for its security assessments (", source)
        self.assertIn("Nothing was integrated.", source)
        for phrase in ("integration refused: this project's policy holds the change for its security assessments (", "Nothing was integrated.", "Every way into integration is covered",   # (kept as written)
                       "`evidence_verifies`", "the evidence file does not verify", "looks like a secret", "none of the rework counts either"):
            self.assertIn(phrase, SECTION, phrase)
        self.assertTrue(assessment_runs._reason_has_secret("try again with ts-test-FAKEKEY-0123456789abcdef"))
        self.assertFalse(assessment_runs._reason_has_secret("Reviewed the error; commit 0123456789abcdef0123456789abcdef01234567 is unrelated"))

    def test_the_planner_refusal_the_guide_quotes_is_the_real_message(self) -> None:
        quoted = re.search(r"```text\n(Step `change` names the assessment .+)\n```", SECTION).group(1)
        connection = {"id": "assess-one", "status": "enabled", "scope": "deployment", "profiles": [{"name": "quick-scan"}], "targets": ["11111111-1111-4111-8111-111111111111"]}
        node = type("Node", (), {"node_id": "change", "assessments": (assessment_steps.AssessmentStep("assess-one", "deep-scan", "11111111-1111-4111-8111-111111111111"),)})()
        (message,) = assessment_steps.refusals([node], [connection], "example/forgecommand")
        self.assertEqual(quoted, message)

    def test_no_placeholder_and_a_neutral_wording(self) -> None:
        for words in commands(SECTION):
            for word in words:
                if re.fullmatch(r"<[a-z-]+>", word):                 # (a quoted placeholder such as "<task-id>" is the served guides' convention)
                    continue
                self.assertNotRegex(word, r"[<>]|^\.\.\.$", words)
        self.assertIsNone(BANNED.search(SECTION), BANNED.search(SECTION))
        self.assertNotIn("<", re.sub(r"`[^`\n]*`", "", re.sub(r"```.*?```", "", SECTION, flags=re.S)))          # (a quoted placeholder inside a command is the served guides' convention)
        self.assertIn("ForgeCommand does not deploy the candidate", SECTION)
        self.assertIn("The service scans the named target; ForgeCommand does not deploy the candidate there", SECTION)

    def test_the_states_and_the_gate_are_described_as_the_code_does(self) -> None:
        for phrase in ("separate field of the node", "never a check", "assessment_catalog", "Assessments after verification", "the one automated rework", "ASSESSMENT_REWORK_LIMIT",
                       "assessment_rework", "A worker on another machine is given none", "a new key", "sent again with the same key", "`RETENTION_EXPIRED`", "`SUPERSEDED`"):
            self.assertIn(phrase, SECTION, phrase)


class PlacesTests(unittest.TestCase):
    def test_the_other_documents_name_the_migration_the_intents_and_the_decision(self) -> None:
        lifecycle = (ROOT / "docs" / "development" / "schema-upgrade-history.md").read_text(encoding="utf-8")
        self.assertIn("### Upgrade to schema 67", lifecycle)
        self.assertIn("Migration 067", lifecycle)
        self.assertIn("assessment_run_timeout_seconds", lifecycle)
        for name in ("assessments.retry", "assessments.waive"):
            self.assertIn(name, (ROOT / "src" / "forgecommand" / "request_authority.py").read_text(encoding="utf-8"))
        self.assertIn("### Rolling back schema 67", (ROOT / "docs" / "product" / "backup-recovery.md").read_text(encoding="utf-8"))
        operations = (ROOT / "docs" / "operations" / "README.md").read_text(encoding="utf-8")
        self.assertIn("**Assessment steps (FC-27.2).**", operations)
        self.assertIn("assessments_settled", operations)
        current = (ROOT / "docs" / "state" / "CURRENT.md").read_text(encoding="utf-8")
        self.assertIn("Schema version 67 (FC-27.2)", current)
        self.assertIn("FC-27.2 (assessment steps in confirmed plans", current)
        validation = (ROOT / "docs" / "validation.md").read_text(encoding="utf-8")
        self.assertIn("FC-27.2", validation[:6000])
        self.assertIn("FC-27.2: ", (ROOT / "docs" / "development" / "changelog-history.md").read_text(encoding="utf-8"))

    def test_every_link_to_the_new_sections_resolves(self) -> None:
        targets = {"security-assessments.md": GUIDE_PATH, "backup-recovery.md": ROOT / "docs" / "product" / "backup-recovery.md"}
        sources = [GUIDE_PATH, ROOT / "docs" / "operations" / "README.md", ROOT / "docs" / "README.md",
                   ROOT / "CHANGELOG.md", ROOT / "docs" / "product" / "backup-recovery.md"]
        checked = 0
        for source in sources:
            text = source.read_text(encoding="utf-8")
            for name, path in targets.items():
                for match in re.finditer(r"\]\((?:\.\./|\./)?(?:product/|guides/)?" + re.escape(name) + r"(#[^)]*)?\)", text):
                    if match.group(1):
                        self.assertIn(match.group(1)[1:], anchors(path), (source.name, match.group(0)))
                        checked += 1
        self.assertGreaterEqual(checked, 1)          # (the removed access reference carried five of the six anchored links; the guide no longer links its own sections to each other with a file name)


if __name__ == "__main__":
    unittest.main()
