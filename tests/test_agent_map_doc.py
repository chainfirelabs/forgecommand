"""FC-22.1 (D-062), FC-22.2 (D-063), FC-22.3 (D-064) and FC-22.5 (D-068): ``docs/agent-map-api.md`` says what the route, the saved layout and the actions do, and ``docs/agent-map.md`` says what the page does.

Every JSON example is parsed and the full responses are validated against ``schemas/agent-map-v1.schema.json``; the node kinds, edge kinds, fields, causes, limits and errors the document names are held
to the schema and the code, so the document and the implementation cannot drift apart.  The layout examples (section 12) are parsed, run against a real controller and compared with its answers.
"""
from __future__ import annotations

import json
import re
import unittest
from datetime import UTC, datetime
from pathlib import Path

import jsonschema

from forgecommand import agent_map, attempt_binding, request_authority, stopped_work, task_holds, ui_layouts, visibility
from forgecommand.attempt_binding import ATTEMPT_BOUND_INTENTS
from forgecommand.intents import DASHBOARD_ACTIONS, LAYOUT_BODY_BYTES, LAYOUT_INTENTS
from forgecommand.user_docs import slug
from tests.group_world import GroupWorld
from tests.test_task_holds import HoldWorld
from tests.composed_pages import source_text

INTENT_SCOPES = {"task.hold": "task:cancel", "task.release_hold": "task:cancel", "plan.release_high_risk": "task:cancel", "task.cancel": "task:cancel", "task.retry_with_directions": "task:review", "request.direction": "work:submit",
                 "changeset.stop": "task:cancel"}

ROOT = Path(__file__).resolve().parents[1]
DOC = (ROOT / "docs" / "agent-map-api.md").read_text(encoding="utf-8")
SCHEMA = json.loads((ROOT / "schemas" / "agent-map-v1.schema.json").read_text(encoding="utf-8"))
ACTIONS_AT = DOC.index("## 13. Acting on work")
LATER_AT = DOC.index("## 14. Scope and acceptance")
BLOCKS = [json.loads(text) for text in re.findall(r"```json\n(.*?)\n```", DOC[:ACTIONS_AT], re.S)]      # (sections 1 to 12: the map, the layout)
ACTION_BLOCKS = [json.loads(text) for text in re.findall(r"```json\n(.*?)\n```", DOC[ACTIONS_AT:LATER_AT], re.S)]      # (section 13: the actions, FC-22.3)
RESPONSES = [block for block in BLOCKS if "nodes" in block]
ERRORS = [block for block in BLOCKS if "error" in block]
NODES = [block for block in BLOCKS if "kind" in block]
LAYOUTS = [block for block in BLOCKS if "positions" in block and "page" in block]
ENVELOPES = [block for block in BLOCKS if "idempotency_key" in block]
OUTCOMES = [block for block in BLOCKS if "outcome" in block]
GUIDE = (ROOT / "docs" / "guides" / "agent-map.md").read_text(encoding="utf-8")


class ExampleTests(unittest.TestCase):
    def test_the_document_has_one_full_response_three_errors_and_the_two_node_examples(self) -> None:
        self.assertEqual((1, 3, 2), (len(RESPONSES), len(ERRORS), len(NODES)))      # (the third error is the stale save of section 12)
        self.assertEqual((2, 1, 2), (len(LAYOUTS), len(ENVELOPES), len(OUTCOMES)))

    def test_the_full_response_matches_the_schema_and_shows_every_kind_of_node_and_edge_and_a_hidden_task(self) -> None:
        (answer,) = RESPONSES
        jsonschema.Draft202012Validator(SCHEMA).validate(answer)
        self.assertEqual(set(agent_map.NODE_KINDS), {node["kind"] for node in answer["nodes"]})
        self.assertEqual(set(agent_map.EDGE_KINDS), {edge["kind"] for edge in answer["edges"]})
        (hidden,) = [node for node in answer["nodes"] if node.get("anonymous")]
        self.assertEqual((visibility.ANONYMOUS_LABEL, True), (hidden["label"], hidden["anonymous"]))
        self.assertIn(hidden, NODES)
        ids = {node["id"] for node in answer["nodes"]}
        for edge in answer["edges"]:
            self.assertTrue(edge["from"] in ids and edge["to"] in ids, edge)
        bundles: dict[str, int] = {}
        for edge in answer["edges"]:
            bundles[edge["bundle"]] = bundles.get(edge["bundle"], 0) + 1
        for edge in answer["edges"]:
            self.assertEqual((f"{edge['from']}|{edge['to']}", bundles[edge["bundle"]]), (edge["bundle"], edge["bundle_count"]))
        self.assertEqual((len(answer["nodes"]), len(answer["edges"])), (answer["counts"]["nodes"], answer["counts"]["edges"]))
        for edge in answer["edges"]:
            if hidden["id"] in (edge["from"], edge["to"]):
                self.assertNotIn("task_id", edge)
                self.assertNotIn("link", edge)
        for key in ("task_id", "repository_id", "attempt_id", "worker_id", "model_identity", "cause"):
            self.assertNotIn(key, hidden)

    def test_the_visible_version_of_the_task_in_the_redaction_example_is_in_the_full_response(self) -> None:
        (answer,) = RESPONSES
        shown = [node for node in NODES if not node.get("anonymous")]
        self.assertEqual(1, len(shown))
        self.assertIn(shown[0], answer["nodes"])

    def test_the_error_examples_use_the_controllers_error_body_and_the_real_messages(self) -> None:
        for block in ERRORS:
            self.assertEqual({"schema_version", "error", "message"}, set(block))
        by_code = {block["error"]: block["message"] for block in ERRORS}
        self.assertTrue(by_code["conflict"].startswith(ui_layouts.STALE_WORDS[:-1]), by_code["conflict"])
        with self.assertRaises(agent_map.AgentMapInvalid) as caught:
            agent_map.parse_query({"filter": "history"}, datetime(2026, 10, 20, tzinfo=UTC))
        self.assertEqual(str(caught.exception), by_code["invalid_intent"])
        source = (ROOT / "src" / "forgecommand" / "intents.py").read_text(encoding="utf-8")
        self.assertIn(f'IntentNotFound("{by_code["not_found"]}")', source)


class CoverageTests(unittest.TestCase):
    def test_every_node_kind_edge_kind_and_field_of_the_schema_is_described(self) -> None:
        for kind in agent_map.NODE_KINDS + agent_map.EDGE_KINDS:
            self.assertTrue(f"`{kind}`" in DOC, kind)
        node_fields = set(SCHEMA["$defs"]["node"]["properties"])
        edge_fields = set(SCHEMA["$defs"]["edge"]["properties"])
        for field in sorted(node_fields | edge_fields | set(SCHEMA["properties"]) | set(SCHEMA["properties"]["counts"]["properties"])):
            self.assertTrue(f"`{field}`" in DOC, field)
        for field in ("hidden:<n>", "needs_human", "anonymous", "bundle_count", "truncated", "tables_limited"):
            self.assertTrue(field in DOC, field)

    def test_the_causes_and_their_labels_are_the_classifiers(self) -> None:
        # Every published schema is a closed set that never changes (section 9): its causes are the classifier's, except a newer cause, which the answer gives as the published one that fits it.
        published = set(stopped_work.CAUSE_LABELS) - set(agent_map.PUBLISHED_CAUSE)
        for version in ("1", "1.1", "1.2"):
            schema = json.loads((ROOT / "schemas" / f"agent-map-v{version}.schema.json").read_text(encoding="utf-8"))
            self.assertEqual(set(schema["$defs"]["node"]["properties"]["cause"]["enum"]), published, version)
        self.assertTrue(set(agent_map.PUBLISHED_CAUSE.values()) <= published)
        for cause, label in stopped_work.CAUSE_LABELS.items():
            shown = agent_map.UNKNOWN_CAUSE_LABEL if cause == stopped_work.UNKNOWN else label
            given = agent_map.PUBLISHED_CAUSE.get(cause)
            self.assertTrue(f"| `{cause}` | {shown} |" in DOC if given is None else f"| `{cause}` | `{given}` | {shown} |" in DOC, cause)

    def test_the_limits_and_defaults_are_the_codes(self) -> None:
        for text in (f"**{agent_map.MAX_NODES} nodes**", f"**{agent_map.MAX_EDGES:,} edges**", f"**{agent_map.MAX_RANGE_DAYS} days**", "seven days"):
            self.assertTrue(text in DOC, text)
        self.assertEqual(7, agent_map.DEFAULT_SINCE_DAYS)
        self.assertEqual((500, 2000), (SCHEMA["properties"]["nodes"]["maxItems"], SCHEMA["properties"]["edges"]["maxItems"]))
        for name in agent_map.FILTERS:
            self.assertTrue(f"`{name}`" in DOC, name)

    def test_the_document_states_what_is_not_in_this_package(self) -> None:
        for later in ("FC-22.2", "FC-22.3", "FC-22.4"):
            self.assertTrue(later in DOC, later)
        self.assertTrue("does not carry state colors, icons or actions" in DOC)

    def test_the_document_is_linked_from_the_readme_and_the_access_guide(self) -> None:
        self.assertTrue("agent-map-api.md" in (ROOT / "docs" / "README.md").read_text(encoding="utf-8"))
        self.assertTrue("GET /api/v1/agent-map" in (ROOT / "docs" / "README.md").read_text(encoding="utf-8"))

    def test_the_document_uses_neutral_names(self) -> None:
        for word in ("claude", "opus", "sonnet", "haiku", "codex", "gpt", "openai", "anthropic", "gemini", "ollama", "llama"):
            self.assertTrue(word not in DOC.lower(), word)


class SavedLayoutDocTests(unittest.TestCase):
    def test_the_layout_examples_are_valid_and_the_numbers_in_the_text_are_the_codes(self) -> None:
        for block in LAYOUTS:
            self.assertEqual({"schema_version", "page", "project", "positions", "version", "updated_at"}, set(block))
            self.assertEqual(ui_layouts.PAGE_AGENT_MAP, block["page"])
            self.assertEqual(block["positions"], ui_layouts.clean_positions(block["positions"]))
            self.assertEqual((block["version"] == 0), (block["updated_at"] is None))
        (envelope,) = ENVELOPES
        self.assertEqual(("ui.layout.save", "agent-map"), (envelope["intent_type"], envelope["target"]))
        self.assertEqual({"project", "positions", "expected_version"}, set(envelope["params"]))
        self.assertEqual(envelope["params"]["positions"], ui_layouts.clean_positions(envelope["params"]["positions"]))
        self.assertEqual(envelope["params"]["expected_version"], ui_layouts.clean_expected_version(envelope["params"]["expected_version"]))
        self.assertEqual(envelope["params"]["project"], ui_layouts.clean_project(envelope["params"]["project"]))
        for text in (f"**{ui_layouts.MAX_POSITIONS}**", f"**{ui_layouts.MAX_BYTES // 1024} KiB**", f"{ui_layouts.COORDINATE_LIMIT:,}", f"{LAYOUT_BODY_BYTES // 1024} KiB"):
            self.assertTrue(text in DOC, text)
        self.assertEqual({"ui.layout.save", "ui.layout.reset"}, set(LAYOUT_INTENTS))
        self.assertTrue(set(LAYOUT_INTENTS) <= DASHBOARD_ACTIONS)
        for name in ("ui.layout.save", "ui.layout.reset", "UI_LAYOUT_SAVED", "UI_LAYOUT_RESET", "expected_version", "hidden:<n>", "GET /api/v1/ui-layouts"):
            self.assertTrue(name in DOC, name)
        for status in ("400", "401", "403", "404", "409"):
            self.assertTrue(f"| {status} |" in DOC, status)

    def test_the_outcome_examples_have_the_keys_of_a_real_answer(self) -> None:
        for block in OUTCOMES:
            self.assertEqual({"schema_version", "intent_id", "intent_type", "target", "outcome", "idempotent_replay", "result"}, set(block))
            self.assertRegex(block["intent_id"], r"^intent-[0-9a-f]{32}$")
        save, reset = sorted(OUTCOMES, key=lambda block: block["intent_type"], reverse=True)
        self.assertEqual({"page", "project", "version", "positions", "updated_at"}, set(save["result"]))
        self.assertEqual({"page", "project", "reset", "version"}, set(reset["result"]))


class PageGuideTests(unittest.TestCase):
    def test_the_guide_exists_and_is_linked_from_the_readme_and_the_api_document(self) -> None:
        self.assertTrue("agent-map.md" in (ROOT / "docs" / "README.md").read_text(encoding="utf-8"))
        self.assertTrue("(guides/agent-map.md)" in DOC)      # (the served guide cannot link the unserved reference, so the reference links the guide)
        self.assertTrue((ROOT / "docs" / "guides" / "agent-map.md").is_file())

    def test_every_message_the_guide_quotes_is_a_message_the_page_or_the_controller_says(self) -> None:
        sources = "\n".join(source_text(name) for name in ("templates/agent-map.js", "templates/agent-map.html", "ui_layouts.py", "intents.py", "agent_map.py"))
        table = GUIDE[GUIDE.index("## If something looks wrong"):]
        quoted = re.findall(r"^- \"([^\"]+)\"", table, re.M)
        self.assertEqual(6, len(quoted))      # (the served guide lists six; the moved-on and layout messages sit in their own sections and are held by the next test)
        for message in ("This changed while you were looking.", "Your sign-in ended. Sign in again", "Your layout changed in another window; reload to see it."):
            self.assertIn(message, GUIDE)
            self.assertIn(message, sources)
        for message in quoted:
            self.assertTrue(message.rstrip("…").rstrip(".").replace("'", "\\'") in sources or message.rstrip("…") in sources or message.rstrip("…").rstrip(".") in sources, message)
        for words in ("Layout saved.", "Show details", "Copy task id", "Fit to view", "Reset layout", "List view", "Map view", "Current work",
                      "Completed work", "History", "All projects", "Since", visibility.ANONYMOUS_LABEL):
            self.assertTrue(words in GUIDE, words)
            self.assertTrue(words in sources or words in (ROOT / "src" / "forgecommand" / "visibility.py").read_text(encoding="utf-8"), words)

    def test_every_state_badge_and_key_the_guide_names_is_in_the_page(self) -> None:
        js = (ROOT / "src" / "forgecommand" / "templates" / "agent-map.js").read_text(encoding="utf-8")
        entries = re.findall(r"^  ([A-Z_]+):\{name:'([^']+)',glyph:'([^']+)'", js, re.M)
        self.assertEqual(list(agent_map.CONDITIONS_1_2), [name for name, _label, _glyph in entries])      # (the page draws exactly the controller's closed set of schema 1.1, in the table's order; FC-33.3 added DISCONNECTED after UNAVAILABLE)
        for condition, label, _glyph in entries:
            self.assertTrue(label in GUIDE, condition)            # (the guide names each condition; the marks are in the key on the page, so the guide does not repeat them)
            self.assertTrue(f"`{condition}`" in DOC, condition)                                   # (and the API document its evidence)
        for badge in agent_map.BADGES:
            self.assertTrue(f"`{badge}`" in DOC, badge)
        for key in ("Tab", "arrow keys", "Enter", "Escape", "Shift+F10"):
            self.assertTrue(key in GUIDE, key)
        self.assertEqual(("10000", "60000", "2000"), tuple(re.search(rf"{name}=(\d+)", js).group(1) for name in ("POLL_MS", "MAX_POLL_MS", "SAVE_WAIT_MS")))
        self.assertEqual("89", re.search(r"MAX_SINCE_DAYS=(\d+)", js).group(1))
        self.assertLess(int(re.search(r"MAX_SINCE_DAYS=(\d+)", js).group(1)), agent_map.MAX_RANGE_DAYS)
        for text in ("every 10 seconds", "a minute", "two seconds", "89 days", "25% to 400%", "500 nodes", "2,000 connections"):
            self.assertTrue(text in GUIDE, text)

    def test_the_guide_uses_neutral_names(self) -> None:
        for word in ("claude", "opus", "sonnet", "haiku", "codex", "gpt", "openai", "anthropic", "gemini", "ollama", "llama"):
            self.assertTrue(word not in GUIDE.lower(), word)


# ============================================================================================ FC-22.3: the actions (section 13)
ACTION_INTENTS = {"task.hold", "task.release_hold", "plan.release_high_risk", "task.cancel", "task.retry_with_directions", "request.direction", "changeset.stop"}
PEOPLE_ONLY = {"task.release_hold", "plan.release_high_risk", "task.retry_with_directions", "request.direction", "changeset.stop"}
ACTION_ENVELOPES = [block for block in ACTION_BLOCKS if "idempotency_key" in block]
ACTION_OUTCOMES = [block for block in ACTION_BLOCKS if "outcome" in block]
ACTION_ERRORS = [block for block in ACTION_BLOCKS if "error" in block]
ACTION_TABLE = DOC[ACTIONS_AT:DOC.index("### 13.1")]


class ActionExampleTests(unittest.TestCase):
    def test_every_action_has_an_envelope_and_an_answer_and_the_examples_have_the_shapes_of_the_real_ones(self) -> None:
        self.assertEqual(ACTION_INTENTS, {block["intent_type"] for block in ACTION_ENVELOPES})
        self.assertEqual(ACTION_INTENTS, {block["intent_type"] for block in ACTION_OUTCOMES})
        for block in ACTION_ENVELOPES:
            with self.subTest(block["intent_type"]):
                self.assertEqual({"schema_version", "intent_type", "target", "params", "idempotency_key", "issued_at", "expires_at"} | ({"precondition_digest"} if "precondition_digest" in block else set()), set(block))
                self.assertEqual(block["intent_type"] in PEOPLE_ONLY, "precondition_digest" in block)      # (a person's decision carries the digest it was read for; hold and stop do not need one)
                self.assertRegex(block["idempotency_key"], r"^ui-[0-9a-f]{16}$")
        for block in ACTION_OUTCOMES:
            with self.subTest(block["intent_type"]):
                self.assertEqual({"schema_version", "intent_id", "intent_type", "target", "outcome", "idempotent_replay", "result"}, set(block))
                self.assertRegex(block["intent_id"], r"^intent-[0-9a-f]{32}$")
                self.assertEqual("SUCCEEDED", block["outcome"])

    def test_the_refusals_use_the_controllers_words(self) -> None:
        by_code = {block["error"]: block["message"] for block in ACTION_ERRORS}
        self.assertEqual({"conflict", "precondition_failed", "forbidden"}, set(by_code))
        self.assertEqual(attempt_binding.moved_words("attempt-0f8e1c52-3b0a-4d7e-9c1d-5a6b7c8d9e0f", "attempt-7d2c9a41-65be-4f08-a3c9-1b2e3f4a5b6c"), by_code["conflict"])
        self.assertEqual(attempt_binding.moved_words("x", None), "This command was for attempt x, but the task has moved on to no running step. Nothing was done. Look at the task again and decide.")
        source = (ROOT / "src" / "forgecommand" / "intents.py").read_text(encoding="utf-8")
        self.assertIn(" changed since this request was prepared, so nothing was done. Look at its current state, then send the request again", source)
        self.assertTrue(by_code["precondition_failed"].startswith("T-a changed since this request was prepared, so nothing was done. Look at its current state, then send the request again with precondition_digest "))
        self.assertIn("is a human decision (approving changed work or publication, or restoring dispatch authority), so it needs a human principal. Automation principals cannot do this; ask a person to do it.", source)
        self.assertTrue(by_code["forbidden"].endswith("Automation principals cannot do this; ask a person to do it."))

    def test_the_numbers_and_words_in_the_text_are_the_codes(self) -> None:
        self.assertEqual(500, task_holds.MAX_REASON)
        for text in ("at most **500** characters", "Waiting: held by a person", "`FINISH_STEP`", "`INTERRUPT`", "20,000 characters", "1,000 characters", "`task_hold_events`", "schema 65",
                     "TASK_HELD", "TASK_HOLD_RELEASED", "CHANGESET_STOPPED", "`HELD`"):
            self.assertTrue(text in DOC, text)
        self.assertEqual("Waiting: held by a person", task_holds.HELD_WORDS)
        self.assertEqual(("FINISH_STEP", "INTERRUPT"), task_holds.MODES)
        self.assertTrue(ACTION_INTENTS <= DASHBOARD_ACTIONS)
        self.assertEqual(ATTEMPT_BOUND_INTENTS, {"task.cancel", "task.hold", "task.retry_with_directions", "request.direction"})
        for name in ATTEMPT_BOUND_INTENTS:
            self.assertTrue(f"`{name}`" in DOC, name)

    def test_the_table_of_actions_is_the_scope_the_people_only_flag_and_the_access_of_the_code(self) -> None:
        rows = {}
        for line in ACTION_TABLE.splitlines():
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            match = re.fullmatch(r"`([a-z_.]+)`", cells[1]) if len(cells) >= 7 else None
            if match:
                rows[match.group(1)] = cells
        self.assertEqual(ACTION_INTENTS, set(rows))
        for intent, cells in rows.items():
            with self.subTest(intent):
                self.assertEqual(f"`{INTENT_SCOPES[intent]}`", cells[3])
                self.assertEqual(intent in PEOPLE_ONLY, cells[4].strip("*") == "yes")
                kind, need = request_authority.INTENT_ACCESS[intent]
                if intent == "plan.release_high_risk":                                              # (an administrator's decision, not a level on the project: ECO-D-242)
                    self.assertEqual(("admin", None), (kind, need))
                    self.assertTrue(cells[5].startswith("admin"))
                    continue
                self.assertEqual(("changeset", "edit") if intent == "changeset.stop" else ("project", "edit"), (kind, need))
                self.assertTrue(cells[5].startswith(need))


class ActionExamplesAgainstTheController(HoldWorld):
    def test_every_envelope_passes_the_validator_of_its_intent(self) -> None:
        for block in ACTION_ENVELOPES:
            with self.subTest(block["intent_type"]):
                spec = self.service._spec(block["intent_type"])
                spec.validate(block["target"], dict(block["params"]))
                self.assertEqual(INTENT_SCOPES[block["intent_type"]], spec.scope)
                self.assertEqual(block["intent_type"] in PEOPLE_ONLY, spec.human_only)

    def test_the_hold_and_release_answers_have_the_keys_of_the_real_ones(self) -> None:
        held = next(block for block in ACTION_OUTCOMES if block["intent_type"] == "task.hold")["result"]
        released = next(block for block in ACTION_OUTCOMES if block["intent_type"] == "task.release_hold")["result"]
        self.assertEqual(set(self.hold("T1", mode="INTERRUPT", reason="r")), set(held))
        self.assertEqual(set(self.release("T1")), set(released))
        self.assertEqual({"task_id", "held", "released", "message"}, set(self.release("T2")))      # (a task that was not held)

    def test_the_precondition_example_has_the_facts_of_the_real_read(self) -> None:
        example = next(block for block in ACTION_BLOCKS if "facts" in block and block.get("intent_type") == "task.cancel")
        real = self.service.precondition("task.cancel", "T1", {"attempt_id": "attempt-0f8e1c52-3b0a-4d7e-9c1d-5a6b7c8d9e0f"})
        self.assertEqual(set(real), set(example))
        self.assertEqual(set(real["facts"]), set(example["facts"]))
        self.assertEqual((False, True), (example["required"], self.service.precondition("task.release_hold", "T1", {})["required"]))
        self.hold("T1")
        self.assertIn("held", self.service.precondition("task.cancel", "T1", {})["facts"])      # (present only while held)


class ActionExamplesAgainstASet(GroupWorld):
    def test_the_set_stop_answer_has_the_keys_of_the_real_one(self) -> None:
        example = next(block for block in ACTION_OUTCOMES if block["intent_type"] == "changeset.stop")["result"]
        made_set = self.confirmed_set()
        status, _h, body = self.act("changeset.stop", made_set["set_id"], {"reason": "the plan was wrong"}, self.people["bob-phone"])
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(set(example), set(body["result"]))
        stopped_keys = {tuple(sorted(item)) for item in body["result"]["outcomes"]}
        self.assertEqual({tuple(sorted(("task_id", "repository_id", "outcome", "state")))}, stopped_keys)
        self.assertEqual({"task_id", "repository_id", "outcome", "state"}, set(example["outcomes"][0]))
        self.assertEqual({"task_id", "repository_id", "outcome", "reason"}, set(example["outcomes"][2]))
        self.assertEqual({"task_id", "repository_id", "reason"}, set(example["could_not_stop"][0]))


# ============================================================================================ FC-22.5: the finished guide, the contract, the acceptance record
DOCS = ROOT / "docs"
ACCEPTANCE = (ROOT / "tests" / "test_agent_map_acceptance.py").read_text(encoding="utf-8")
UX = (DOCS / "ux-contract-v1.0.md").read_text(encoding="utf-8")
ROADMAP = (ROOT / "docs" / "development" / "changelog-history.md").read_text(encoding="utf-8")      # (the dated per-slice log; CHANGELOG.md is the short user-facing file)
VALIDATION = (DOCS / "validation.md").read_text(encoding="utf-8")
PAGE_SOURCES = "\n".join(source_text(name) for name in ("templates/agent-map.js", "templates/agent-map.html", "agent_map.py", "stopped_work.py", "attempt_binding.py"))


def headings(text: str) -> set[str]:
    """The anchors of the headings of a Markdown document, the way a hosting service makes them and the way the Docs page makes them (user_docs.slug)."""
    return {re.sub(r"[^a-z0-9 -]", "", heading.lower()).replace(" ", "-") for heading in re.findall(r"^#{1,6} (.+)$", text, re.M)} | {slug(heading.replace("`", "")) for heading in re.findall(r"^#{1,6} (.+)$", text, re.M)}

class FinishedGuideTests(unittest.TestCase):
    def test_every_link_inside_the_guide_and_the_reference_lands_on_a_heading(self) -> None:
        for name, text in (("guides/agent-map.md", GUIDE), ("agent-map-api.md", DOC)):
            found = headings(text)
            for anchor in re.findall(r"\]\(#([^)]+)\)", text):
                self.assertIn(anchor, found, f"{name}: #{anchor}")
        other = headings(DOC)
        for anchor in re.findall(r"\(agent-map-api\.md#([^)]+)\)", GUIDE):
            self.assertIn(anchor, other, anchor)
        for anchor in re.findall(r"\(agent-map-api\.md#([^)]+)\)", ROADMAP):
            self.assertIn(anchor, other, anchor)

    def test_the_guide_is_complete_from_top_to_bottom(self) -> None:
        for heading in ("## Open the map", "## Move around", "## The details panel", "## Color and Icon Mapping", "## Columns", "## Why a task stopped",
                        "## Who sees what", "## Saved layouts", "## Limits", "## From the command line", "## When the work has moved on",
                        "## What the map never does", "## If something looks wrong"):
            self.assertTrue(f"\n{heading}\n" in GUIDE, heading)
        order = [GUIDE.index(f"\n{heading}\n") for heading in ("## Open the map", "## The details panel", "## Why a task stopped", "## Who sees what", "## Saved layouts",
                                                              "## From the command line", "## What the map never does", "## If something looks wrong")]
        self.assertEqual(sorted(order), order)                                                    # (what it is, reading it, privacy, layouts, acting, promises, troubleshooting)
        for part in ("Unable to confirm", "Review required", "An agent this work depends on is not available", "The map did not refresh"):
            self.assertTrue(part in GUIDE, part)       # (the four troubleshooting cases of the contract)

    def test_nothing_in_the_guide_still_says_it_is_coming_later(self) -> None:
        for phrase in ("arrives in a later", "later update", "not there yet", "coming soon", "will arrive", "in a future release", "comes later", "planned for FC-", "(FC-22.5)"):
            self.assertNotIn(phrase.lower(), GUIDE.lower(), phrase)
        self.assertNotIn("What comes later", DOC)
        self.assertNotIn("come in FC-22.5", DOC)

    def test_the_three_promises_are_stated_and_the_words_they_quote_are_the_codes(self) -> None:
        never = " ".join(GUIDE[GUIDE.index("## What the map never does"):GUIDE.index("## If something looks wrong")].split())      # (a line break inside a sentence is not a difference)
        for promise in ("never retargets work silently", "never pauses a running agent", "never invents a cause or a person"):
            self.assertTrue(promise in never, promise)
        self.assertTrue(f"Blocked: {agent_map.UNKNOWN_CAUSE_LABEL}" in never)
        self.assertTrue("Stopped (who is not recorded)" in never and agent_map.STOPPED_KIND_WORDS["unknown"] in never)
        self.assertTrue(agent_map.STOP_UNCONFIRMED_WORDS.split(": ")[0] in never)
        self.assertEqual("Unable to confirm the stop: the worker has not been proven stopped", agent_map.STOP_UNCONFIRMED_WORDS)
        self.assertTrue(agent_map.STOP_UNCONFIRMED_WORDS in GUIDE)                                 # (the guide quotes the controller's words for it)
        self.assertTrue(agent_map.REVIEW_REQUIRED_WORDS in GUIDE)

    def test_the_numbers_in_the_guide_are_the_codes(self) -> None:
        from forgecommand import work_plans
        from forgecommand.settings_store import STOP_UNCONFIRMED_DEFAULT, STOP_UNCONFIRMED_MAX, STOP_UNCONFIRMED_MIN
        js = (ROOT / "src" / "forgecommand" / "templates" / "agent-map.js").read_text(encoding="utf-8")
        self.assertTrue(f"({STOP_UNCONFIRMED_DEFAULT} seconds unless" in GUIDE)
        self.assertTrue(f"({STOP_UNCONFIRMED_MIN} to {STOP_UNCONFIRMED_MAX:,} seconds)" in GUIDE)
        self.assertEqual(30, work_plans.PLAN_LIFETIME_SECONDS // 60)
        self.assertTrue("30 minutes" in GUIDE and "30 minutes" in agent_map.PLAN_EXPIRED_WORDS)
        self.assertEqual((20000, 1000), tuple(int(re.search(rf"{name}=(\d+)", js).group(1)) for name in ("MAX_STEER", "MAX_RESPOND")))
        self.assertEqual(1000, stopped_work.MAX_DIRECTIONS)
        for text in ("up to 20,000 characters", "up to 1,000 characters", "optional, up to 500 characters"):
            self.assertTrue(text in GUIDE, text)
        self.assertEqual(500, task_holds.MAX_REASON)

    def test_the_actions_table_of_the_guide_is_the_seven_intents_of_the_code(self) -> None:
        commands = GUIDE[GUIDE.index("## From the command line"):GUIDE.index("## When the work has moved on")]
        for command in ("requests direction", "task hold", "task release-hold", "plan release-hold", "task cancel", "task retry-with-directions", "changeset stop"):
            self.assertIn(f"forgecommand {command} ", commands, command)      # (every action has a command; the intents behind them are in the reference)
        js = (ROOT / "src" / "forgecommand" / "templates" / "agent-map.js").read_text(encoding="utf-8")
        for intent in ACTION_INTENTS:
            self.assertTrue(f"'{intent}'" in js, intent)                                          # (the page sends it)
        for label in ("Steer…", "Hold…", "Release hold…", "Release plan…", "Cancel the task…", "Respond…", "Stop the whole set…"):
            self.assertTrue(label.rstrip("…") in GUIDE and label in js.replace("\\u2026", "…"), label)

    def test_the_machine_and_attempt_rules_added_by_the_acceptance_suite_are_described_in_words_the_code_uses(self) -> None:
        self.assertTrue(agent_map.MACHINE_WORDS["REVOKED"] in GUIDE and agent_map.MACHINE_WORDS["REVOKED"] in DOC)
        self.assertTrue(agent_map.ATTEMPT_WORDS["INTERRUPTED"] and "`INTERRUPTED`" in DOC)
        self.assertEqual("STOPPED", agent_map._attempt_condition("INTERRUPTED"))
        self.assertTrue("An agent this work depends on is not available" in GUIDE and "An agent this work depends on is not available" in PAGE_SOURCES)
        self.assertTrue(stopped_work.CAUSE_LABELS[stopped_work.CAPABILITY_UNAVAILABLE] in GUIDE)
        self.assertEqual("reason unknown", agent_map.UNKNOWN_CAUSE_LABEL)
        self.assertEqual("The cause is not recorded", stopped_work.CAUSE_LABELS[stopped_work.UNKNOWN])      # (the one deliberate difference of wording, stated in section 14 of the reference)
        self.assertTrue("reason unknown" in DOC[DOC.index("## 14. Scope and acceptance"):] and "The cause is not recorded" in DOC[DOC.index("## 14. Scope and acceptance"):])


class AcceptanceRecordTests(unittest.TestCase):
    CRITERIA = {"A1": "A1EveryStateIsReproducible", "A2": "A2SteeringTurnsOneNodeOrangeOnlyOnAReplan", "A3": "A3AnOlderRevisionCannotBeApproved", "A4": "A4TheThreeStopStates",
                "A5": "A5RedNodesSpeakTheStoppedWorkWords", "A6": "A6RespondReachesTheWorkPageHandlers", "A7": "A7RedAndOrangeAtOnce", "A8": "A8AnUnavailableDependencyIsNamed",
                "A9": "A9EveryEdgeLinkOpensItsTask", "A10": "A10CapabilityAssignmentIsInThePanel", "A11": "A11TheLayoutSurvivesARestart", "A12": "A12SameAuditRows"}

    def test_each_criterion_has_a_test_class_and_the_reference_names_it(self) -> None:
        classes = set(re.findall(r"^class (\w+)\(", ACCEPTANCE, re.M))
        section = DOC[DOC.index("## 14. Scope and acceptance"):]
        for criterion, name in self.CRITERIA.items():
            self.assertIn(name, classes, criterion)
            self.assertTrue(f"`{name}`" in section, criterion)
        tests = re.findall(r"^class (A\d+\w+)\(", ACCEPTANCE, re.M)
        self.assertEqual({int(re.match(r"A(\d+)", name).group(1)) for name in tests}, set(range(1, 13)))      # (twelve criteria, none left out, none invented)

    def test_the_record_files_name_the_suite_and_the_decision(self) -> None:
        for text, where in ((VALIDATION, "validation"), (ROADMAP, "roadmap")):
            self.assertTrue("test_agent_map_acceptance" in text or "FC-22.5" in text, where)
        self.assertIn("D-068", VALIDATION)
        current = (DOCS / "state" / "CURRENT.md").read_text(encoding="utf-8")
        self.assertTrue("FC-22.5" in current and "D-068" in current)

    def test_the_roadmap_history_lists_the_stage_21_and_22_slices(self) -> None:
        for text in ("FC-21.1: ", "FC-21.4: ", "FC-21.5: ", "FC-22.1: ", "FC-22.5: ", "FC-23.1: "):
            self.assertTrue(text in ROADMAP, text)
        self.assertNotIn("FC-22.5**: *not started", ROADMAP)

    def test_the_acceptance_module_states_its_one_clock_and_its_command_line_coverage(self) -> None:
        self.assertTrue("One clock." in ACCEPTANCE and "Command line." in ACCEPTANCE)
        self.assertTrue("Every action has a command" in ACCEPTANCE and "no such command" not in ACCEPTANCE)      # (FC-22.6: the commands exist, and the suite runs them through ``cli.main``)


class UxContractTests(unittest.TestCase):
    SECTION = UX[UX.index("### The Agent Map (Stage 22"):UX.index("### Repair, approval, and cancel")]

    def test_the_section_covers_states_actions_confirmations_errors_and_accessibility(self) -> None:
        for lead in ("**States.**", "**Rules about states.**", "**Actions.**", "**Confirmations.**", "**Error wording.**", "**Privacy.**", "**Layout.**", "**Accessibility.**", "**Refreshing.**"):
            self.assertTrue(lead in self.SECTION, lead)
        self.assertTrue("seventeen conditions" in self.SECTION and len(agent_map.CONDITIONS) == 17)
        for badge in ("**Review**", "**Replanning**", "**Plan expired**"):
            self.assertTrue(badge in self.SECTION, badge)
        for words in (task_holds.HELD_WORDS, "Unable to confirm the stop", "reason unknown", visibility.ANONYMOUS_LABEL):
            self.assertTrue(words in self.SECTION, words)
        for action in ("Steer", "Hold", "Release hold", "Cancel the task", "Respond", "Stop the whole set"):
            self.assertTrue(f"**{action}**" in self.SECTION, action)

    def test_every_message_the_contract_quotes_is_one_the_page_or_the_controller_says(self) -> None:
        js = (ROOT / "src" / "forgecommand" / "templates" / "agent-map.js").read_text(encoding="utf-8")
        for words in ("This changed while you were looking. The facts above were read again", "Nothing was done. Look at the task again and decide.",
                      "Your sign-in ended. Sign in again, then come back to the map. Nothing was done.", "it is not known whether this was done"):
            self.assertTrue(words in js or words in PAGE_SOURCES, words)
            self.assertTrue(words.split(". ")[0] in self.SECTION or words in self.SECTION, words)
        self.assertTrue(attempt_binding.moved_words("X", "Y").split("X")[0] in js or "moved on" in js)

    def test_the_acceptance_item_is_in_the_list_and_the_contract_is_linked(self) -> None:
        self.assertTrue("18. The Agent Map shows every state of its table" in UX)
        for link in ("(guides/agent-map.md)", "(agent-map-api.md)"):
            self.assertTrue(link in self.SECTION, link)
        for word in ("claude", "opus", "sonnet", "haiku", "codex", "gpt", "openai", "anthropic", "gemini", "ollama", "llama"):
            self.assertNotIn(word, self.SECTION.lower(), word)


if __name__ == "__main__":
    unittest.main()
