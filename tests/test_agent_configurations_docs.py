"""FC-34.1 (D-089): ``docs/agent-configurations.md`` says what the code does.

Every JSON example is a configuration the real validator accepts (and stores in its canonical form), every command line is accepted by the real parser and, run against a controller root with the
network blocked, does what the guide says; the numbers are the code's own; the field table is the adapters' static metadata; the links resolve; and the wording is neutral (no model, provider or vendor
name and no angle-bracket placeholder).
"""
from __future__ import annotations

import json
import re
import shlex
import socket
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import adapter_builtins, agent_configurations as agents, cli
from forgecommand.settings_store import AGENTS_CONFIGURATIONS, AGENTS_ENABLED
from tests import fast_fixtures
from tests.test_agent_configurations import AgentWorld
from tests.test_assessment_docs import BANNED, anchors, commands, json_blocks

ROOT = Path(__file__).resolve().parents[1]
GUIDE_PATH = ROOT / "docs" / "agent-configurations.md"
GUIDE = GUIDE_PATH.read_text(encoding="utf-8")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class GuideTests(unittest.TestCase):
    def test_every_json_example_is_a_valid_configuration_in_its_canonical_form(self) -> None:
        blocks = json_blocks(GUIDE)
        self.assertEqual(2, len(blocks))
        for block in blocks:
            content = agents.canonical_content(block)
            self.assertEqual(content, agents.canonical_content(content))
            self.assertIn(content["adapter"], adapter_builtins.CONFIGURATION_SUPPORT)
        self.assertEqual({"planner-reviewer", "worker"}, {block["adapter"] for block in blocks})
        self.assertEqual(set(agents.ADAPTER_ALIASES), {block["adapter"] for block in blocks})

    def test_every_command_line_is_accepted_by_the_real_parser(self) -> None:
        parser = cli.build_parser()
        found = [words for words in commands(GUIDE)]
        self.assertGreaterEqual(len(found), 9)
        for words in found:
            with self.subTest(words=words):
                self.assertIn(words[0], {"agent-config", "settings"}, words)
                args = parser.parse_args(words)
                if words[0] == "agent-config":
                    self.assertEqual(words[1], args.agent_config_command)
                for word in words:
                    self.assertNotRegex(word, r"[<>]|^\.\.\.$", words)

    def test_the_numbers_are_the_codes(self) -> None:
        text = GUIDE.lower()
        self.assertIn(f"at most {agents.MAX_CONFIGURATIONS} configurations", text)
        self.assertIn(f"at most {agents.MAX_INSTRUCTIONS_CHARS:,} characters", text)
        self.assertIn(f"at most {agents.MAX_RECORD_BYTES // 1024} kb", text)
        self.assertIn(f"at most {agents.MAX_BINDINGS} choices", text)
        self.assertEqual((16, 4000, 6144, 64), (agents.MAX_CONFIGURATIONS, agents.MAX_INSTRUCTIONS_CHARS, agents.MAX_RECORD_BYTES, agents.MAX_BINDINGS))
        self.assertIn(agents.MCP_NOTE, GUIDE)

    def test_the_field_table_is_the_adapters_static_metadata(self) -> None:
        rows = {}
        for line in GUIDE[GUIDE.index("| Field |"):].splitlines()[2:]:
            if not line.startswith("|"):
                break
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            rows[cells[0].strip("`")] = cells[1:]
        planner = adapter_builtins.CONFIGURATION_SUPPORT[adapter_builtins.PLANNER_REVIEWER_ADAPTER_ID]
        worker = adapter_builtins.CONFIGURATION_SUPPORT[adapter_builtins.WORKER_ADAPTER_ID]
        self.assertEqual(set(rows), set(planner.fields) | set(worker.fields))
        for field, (planner_cell, worker_cell) in rows.items():
            self.assertEqual(field in planner.fields, planner_cell.startswith(("yes", "recorded only")), field)
            self.assertEqual(field in worker.fields, worker_cell.startswith(("yes", "recorded only")), field)
        self.assertEqual(set(worker.limits), {"runtime_limit_seconds", "turn_limit", "context_limit"})
        for name in worker.limits:
            self.assertIn(name, GUIDE)
        # B1: the guide's limits text is the adapters' metadata and the applied set (only a limit a runtime reads is applied)
        applied = set(agents.LIMIT_PACKET_KEY)
        self.assertEqual({"runtime_limit_seconds"}, applied)
        row = next(line for line in GUIDE.splitlines() if line.startswith("| `limits` |"))
        self.assertIn("`runtime_limit_seconds` is applied", row)
        for name in worker.limits - applied:
            self.assertIn(f"`{name}`", row)
        self.assertIn("accepted and recorded as not applied yet", row)
        self.assertIn(agents.LIMIT_NOT_READ, GUIDE)

    def test_the_wording_is_neutral_and_the_links_resolve(self) -> None:
        self.assertIsNone(BANNED.search(GUIDE), BANNED.search(GUIDE))
        self.assertNotIn("<", re.sub(r"```.*?```", "", GUIDE, flags=re.S))
        readme = (ROOT / "docs" / "README.md").read_text(encoding="utf-8")
        self.assertIn("[Agent configurations](agent-configurations.md)", readme)
        for match in re.finditer(r"\]\(([^)#]+)(#[^)]*)?\)", GUIDE):
            target = (GUIDE_PATH.parent / match.group(1))
            self.assertTrue(target.exists(), match.group(0))
            if match.group(2):
                self.assertIn(match.group(2)[1:], anchors(target))
        for phrase in ("newest 1,000 settings changes", "altered outside ForgeCommand", "settings refuse to load", "accept answer still carries its configuration", "same redaction as the planner"):
            self.assertIn(phrase, GUIDE, phrase)
        for phrase in ("off by default", "can only narrow", "never raise", "recorded only: tool connections reach an agent", "AGENT_CONFIGURATION_SELECTED", "fallback_to_baseline", "advertised"):
            self.assertIn(phrase, GUIDE, phrase)

    def test_the_other_records_name_the_decision(self) -> None:
        current = (ROOT / "docs" / "state" / "CURRENT.md").read_text(encoding="utf-8")
        self.assertIn("FC-34.1 (agent configurations", current)
        validation = (ROOT / "docs" / "validation.md").read_text(encoding="utf-8")
        self.assertIn("## Phase 4 — FC-34.1 agent configurations", validation)
        self.assertIn("FC-27.2", validation[:6000])               # (the FC-27.2 guide test pins its entry to the first 6,000 characters: this entry sits below it)


class GuideWalkthroughTests(AgentWorld):
    """The set-up in the guide, run for real (with the network blocked): the examples do what the guide says."""

    def test_the_guides_setup_commands_work_offline_in_order(self) -> None:
        planner, worker = json_blocks(GUIDE)
        (Path(self.temp.name) / "careful-planner.json").write_text(json.dumps(planner))
        def blocked(*args, **kwargs):
            raise AssertionError("a network connection was attempted")
        with patch.object(socket.socket, "connect", blocked):
            code, out, err = self.cli("agent-config", "register", "--file", str(Path(self.temp.name) / "careful-planner.json"), "--yes")
            self.assertEqual(0, code, out + err)
            self.run_cli("agent-config", "select", "careful-planner", "--project", "example/forgecommand", "--yes")
            self.run_cli("settings", "set", AGENTS_ENABLED, "on", "--yes")
            listed = self.run_cli("agent-config", "list")
            explained = self.run_cli("agent-config", "explain", "--adapter", "planner-reviewer", "--role", "planner", "--repository", "example/forgecommand")
            self.run_cli("agent-config", "select", "--project", "example/forgecommand", "--fallback-to-baseline", "on", "--yes")
            self.run_cli("agent-config", "select", "--project", "example/forgecommand", "--clear", "--yes")
        self.assertTrue(listed["enabled"])
        self.assertEqual("careful-planner", listed["configurations"][0]["id"])
        self.assertTrue(explained["applies"])
        self.assertEqual("careful-planner", explained["configuration"]["id"])
        self.assertEqual(agents.adapters.PLANNER_REVIEWER_ADAPTER_ID, self.store().current().values[AGENTS_CONFIGURATIONS][0]["adapter"])      # the alias is stored as the adapter id
        self.assertEqual([], self.store().current().agent_selection["bindings"])
        # the worker example needs a registered skill; the rest of it is checked by the strict validator in GuideTests
        self.assertIn("names the skill 'example-skill', which is not registered", self.error_of("agent-config", "register", "--file", self.spec_file(worker), "--yes"))


if __name__ == "__main__":
    unittest.main()
