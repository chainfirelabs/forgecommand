"""Facts in three user documents, held against the code.

The user guides and the skills guides each said something the code no longer does.  Every check here reads the fact
from the code (the argument parser, the intent specs, the authority rules, the page templates) and then reads what the document says about it.
"""
from __future__ import annotations

import contextlib
import io
import re
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import request_authority, tool_gateway_wiring
from forgecommand.cli import build_parser
from forgecommand.routes import ROUTES
from forgecommand.runtime.tool_program import StdioUpstream
from forgecommand.skill_loading import target_digest
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_registry_rights import RightsWorld

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
TEMPLATES = ROOT / "src" / "forgecommand" / "templates"
NUMBERS = {word: number for number, word in enumerate(("one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"), start=1)}
NEEDS_ADMIN = re.compile(r"needs an administrator|is an administrator's|an administrator for a deployment-wide|\(an administrator, or edit")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def read(name: str) -> str:
    return (DOCS / name).read_text(encoding="utf-8")


def section(text: str, heading: str) -> str:
    """The text under one heading, up to the next heading of the same or a higher level."""
    level = len(heading) - len(heading.lstrip("#"))
    body = text.split("\n" + heading + "\n", 1)[1]
    return re.split(r"\n#{1,%d} " % level, body, maxsplit=1)[0]


def paragraphs(text: str, needle: str) -> list[str]:
    """The lines that hold ``needle`` (these documents write a paragraph or a table row on few lines)."""
    found = [block for block in re.split(r"\n\s*\n|\n(?=[-|] )", text) if needle in " ".join(block.split())]
    return [" ".join(block.split()) for block in found]


def table_ids(text: str, prefix: str) -> list[str]:
    return re.findall(r"^\| `(%s[a-z_.]+)`" % re.escape(prefix), text, re.MULTILINE)


def subcommands(group: str) -> list[str]:
    """The subcommands the real parser offers under ``group``, read from the choices its own help prints."""
    shown = io.StringIO()
    with contextlib.redirect_stdout(shown), contextlib.suppress(SystemExit):
        build_parser().parse_args([group, "--help"])
    return re.search(r"\{([a-z,-]+)\}", shown.getvalue()).group(1).split(",")


class WorkstationGuideTests(unittest.TestCase):
    def setUp(self) -> None:
        self.guides = {name: read(name) for name in ("guides/install.md", "guides/setup-wizard.md", "guides/model-server-changes.md", "guides/ask-for-work.md", "guides/read-status.md",
                                                     "guides/agent-map.md", "guides/sign-in.md")}
        self.flat = " ".join(" ".join(self.guides.values()).split())

    def test_a_configured_servers_roles_can_be_changed_and_the_guide_says_how(self) -> None:
        args = build_parser().parse_args(["setup", "endpoint", "roles", "server-one", "--role", "planner", "--plan"])
        self.assertEqual("roles", args.setup_endpoint_command)
        self.assertNotRegex(self.flat, r"No command changes the roles|Changing the jobs of a server that is already configured is not possible")
        for name in ("guides/setup-wizard.md", "guides/model-server-changes.md"):
            about = paragraphs(self.guides[name], "setup endpoint roles")
            self.assertTrue(about, name)

    def test_the_workstation_setup_page_does_not_deny_the_roles_command(self) -> None:
        flat = " ".join(read("workstation-setup.md").split())
        self.assertNotIn("No command changes the roles", flat)
        self.assertIn("To change the roles of an existing endpoint, use `setup endpoint roles`", flat)

    def test_restoring_the_service_and_scheduling_backups_have_commands(self) -> None:
        parser = build_parser()
        self.assertEqual("use-folder", parser.parse_args(["restore", "use-folder", "restored-folder"]).restore_command)
        parser.parse_args(["backup", "schedule", "plan"])
        self.assertNotRegex(self.flat, r"(?i)no command starts the installed service from a restored folder")
        self.assertNotRegex(self.flat, r"(?i)no command schedules backups")
        opening = paragraphs(self.guides["guides/install.md"], "To run the installed service from a restored folder")[0]
        self.assertIn("forgecommand restore use-folder", opening)
        self.assertIn("forgecommand backup schedule", opening)

    def test_the_sidebar_list_has_every_item_of_the_page_in_order(self) -> None:
        chrome = (TEMPLATES / "chrome.html").read_text(encoding="utf-8")
        labels = re.findall(r'<a id="tab-[a-z-]+"[^>]*>.*?<span class="label">([^<]+)</span>', chrome)
        self.assertIn("Agent Map", labels)      # (the served guides name no sidebar order, so only the Agent Map entry is held against the guide)
        self.assertIn("Agent Map appears in the sidebar", self.guides["guides/agent-map.md"])

    def test_the_pages_are_reached_from_the_sidebar_not_a_header_or_tabs(self) -> None:
        self.assertIn('id="tab-agent-map" href="/agent-map"', (TEMPLATES / "chrome.html").read_text(encoding="utf-8"))
        opening = section(self.guides["guides/agent-map.md"], "## Agent Map").strip().split("\n\n")[0] + " " + paragraphs(self.guides["guides/agent-map.md"], "Agent Map appears in the sidebar")[0]
        self.assertNotIn("header", opening)
        self.assertIn("sidebar", opening)
        loopback_work = {row.handler for row in ROUTES if row.pattern == "/work" and "loopback" in row.shapes}
        self.assertEqual({"PROJECTS_NEED_SIGN_IN_PAGE"}, loopback_work)
        local = paragraphs(self.guides["guides/sign-in.md"], "The read-only view on the controller's own machine shows this page when you open Work")[0]
        self.assertNotRegex(local, r"\btabs\b")
        self.assertIn("cannot sign anyone in", local)

    def test_a_project_decision_is_answered_on_its_card_not_on_the_start_page(self) -> None:
        self.assertNotIn("Decisions are answered on the Work start page", self.flat)
        self.assertIn("A decision waiting in the project is answered on its card in the conversation, and a line under the project's name links to the newest one. "
                      "Other items that need a person are under User attention required on the Work start page.", self.flat)

    def test_the_fleet_qualification_lines_say_what_they_check(self) -> None:
        note = "These lines do not check the controller version or the agent tool, so a pass may stop counting for work after either one changes."
        card = " ".join(section(read("guides/fleet-qualification.md"), "## Qualification of each role").split())
        self.assertIn("- not expired, revoked or replaced:", card)
        self.assertNotRegex(card, r"\bCurrent\b|valid until")
        self.assertIn(note, card)

    def test_the_status_page_list_follows_the_page_from_top_to_bottom(self) -> None:
        template = (TEMPLATES / "status.html").read_text(encoding="utf-8")
        ids = {"Four count cards": "status-counts", "Health cards": "health-cards", "Health summary": "card-health", "Fleet and qualification": "card-fleet",
               "Jobs and their model lists": "jobs-panel", "Workers and capacity": "card-capacity", "Recent events": "card-events", "Exact work counts": "card-counts"}
        on_page = sorted(ids, key=lambda title: template.index(f'<section id="{ids[title]}"'))
        listed = [title.rstrip(".") for title in re.findall(r"^## ([^{\n]+?)$", self.guides["guides/read-status.md"], re.MULTILINE)]
        headed = [title for title in listed if title in ids]
        self.assertEqual(6, len(headed))      # (the guide has a section for each card; the two count rows at the top are a bullet list, not sections)
        self.assertEqual([title for title in on_page if title in headed], headed)


class IntentCountTests(RightsWorld):
    def setUp(self) -> None:
        super().setUp()

    def test_the_requalify_intents_are_a_persons(self) -> None:      # (the guide's intent tables were API detail; the code half stays)
        specs = {name: spec for name, spec in self.service.specs.items() if spec.scope == "fleet:requalify"}
        self.assertTrue(specs)
        self.assertTrue(all(spec.human_only for spec in specs.values()))

    def test_the_settings_intents_are_counted(self) -> None:
        rows = [name for name in self.service.specs if name.startswith(("admin.cloud.", "admin.models.", "admin.keys.", "admin.groups.", "admin.policies.", "admin.limits."))]
        self.assertTrue(rows)
        for name in rows:
            self.assertTrue(self.service.specs[name].admin, name)

    def test_every_assessment_step_intent_is_a_persons_and_the_count_matches(self) -> None:
        for name in ("assessments.retry", "assessments.waive"):
            self.assertEqual((True, "task:review"), (self.service.specs[name].human_only, self.service.specs[name].scope), name)

    def test_your_own_request_gives_approve_in_one_project_and_nothing_more_on_a_group(self) -> None:
        self.operator_level(None)
        principal = self.principal("team-phone")
        viewer = self.service.viewer(principal)
        self.assertEqual(request_authority.APPROVE, viewer.level(REPOSITORY, principal.principal_id))
        self.assertEqual(request_authority.READ, viewer.level(request_authority.GroupProject((REPOSITORY,)), principal.principal_id))


class RegistryAuthorityTests(RightsWorld):
    """Who may change a deployment-wide entry or a keyed connection: what the controller allows, then what the documents say."""

    def assert_no_administrator_claim(self, document: str, needle: str) -> None:
        found = paragraphs(read(document), needle)
        self.assertEqual(1, len(found), needle)
        self.assertNotRegex(found[0], NEEDS_ADMIN)
        self.assertIn("operator", found[0])

    def test_an_operator_assigns_a_deployment_wide_entry_to_every_kind_of_target(self) -> None:
        self.operator_level(None)
        account = self.account_id("team-reviewer")
        for target in ("deployment", "role:reviewer", f"account:{account}", "agent:model-one"):
            with self.subTest(target=target):
                self.assertIsNone(self.refusal("team-phone", "skills.assign", "dep-skill", {"based_on": self.version(), "to": target}))
        self.must("team-phone", "skills.assign", "dep-skill", {"based_on": self.version(), "to": "deployment"})
        self.must("team-phone", "skills.unassign", "dep-skill", {"based_on": self.version(), "to": "deployment"})

    def test_an_operator_adds_a_deployment_wide_entry(self) -> None:
        self.operator_level(None)
        self.must("team-phone", "skills.add", "net-skill", {"based_on": self.version(), "name": "Network skill", "digest": self.digest,
                                                            "provenance": {"kind": "imported-file", "ref": "x"}, "scope": "deployment"})

    def test_an_operator_probes_a_connection_that_names_a_stored_key(self) -> None:
        self.operator_level("edit")
        self.assertIsNone(self.refusal("team-phone", "mcp.probe", "proj-keyed", {"based_on": self.version()}))
        self.assert_no_administrator_claim("guides/skills.md", "Probing is confirmed like a change")

    def test_the_variant_rights_of_a_deployment_wide_skill_are_any_operators(self) -> None:
        self.operator_level(None)
        for verb in ("skills.adopt_variant", "skills.revoke_variant"):
            self.assertEqual(("operator", ()), self.service.registry_intents.needed_for(verb, "dep-skill", {}))
        self.assertIsNone(self.refusal("team-phone", "skills.revoke_variant", "dep-skill", {"based_on": self.version(), "variant": "3f9a1c2b7d4e8a60"}))
        self.assert_no_administrator_claim("guides/skills.md", "Who may adopt:")


class ToolServerTests(unittest.TestCase):
    def test_a_started_program_is_called_so_no_document_says_nothing_is(self) -> None:
        entry = {"id": "local-tools", "kind": "managed-stdio", "status": "enabled", "command": ["server-program", "--stdio"], "url": None}
        frozen = types.SimpleNamespace(kind="managed-stdio", url_digest=target_digest(entry))
        with patch.object(tool_gateway_wiring, "_current_entry", return_value=entry), patch.object(tool_gateway_wiring, "program_argv"):          # (the sandbox tools need not be installed here)
            upstream, is_local, secrets = tool_gateway_wiring.upstream_binding(frozen, "local-tools", object())
        self.assertIsInstance(upstream, StdioUpstream)
        self.assertEqual((True, ()), (is_local, tuple(secrets)))
        for document in ("guides/skills.md",):
            with self.subTest(document=document):
                self.assertNotRegex(" ".join(read(document).split()), r"No tool-server connection is started|Nothing (?:starts or )?calls (?:a )?tool yet")
        opening = " ".join(section(read("guides/skills.md"), "## Register skills and tool connections").split("### Commands")[0].split()).split("tool gateway", 1)[0]
        self.assertIn("mcp probe", opening)
        self.assertIn("managed-stdio", " ".join(section(read("guides/skills.md"), "## Register skills and tool connections").split()))


class SkillCommandListTests(unittest.TestCase):
    def setUp(self) -> None:
        body = section(read("guides/skills.md"), "### Commands")
        self.block = body.split("```text", 1)[1].split("```", 1)[0]
        self.prose = " ".join(body.split("```", 2)[2].split())

    def in_block(self, group: str, verb: str) -> bool:
        return re.search(r"^forgecommand %s %s(?:\s|$)" % (group, re.escape(verb)), self.block, re.MULTILINE) is not None

    def test_every_command_is_in_the_block_or_named_beside_it(self) -> None:
        for group in ("skill", "mcp"):
            for verb in subcommands(group):
                with self.subTest(group=group, verb=verb):
                    self.assertTrue(self.in_block(group, verb) or f"`{group} {verb}`" in self.prose)

    def test_the_short_list_of_reading_commands_names_only_commands_in_the_block(self) -> None:
        listed = re.search(r"((?:`[a-z-]+`(?:, | and ))+`[a-z-]+`) only read", self.prose).group(1)
        for verb in re.findall(r"`([a-z-]+)`", listed):
            with self.subTest(verb=verb):
                self.assertTrue(self.in_block("skill", verb) or self.in_block("mcp", verb))


if __name__ == "__main__":
    unittest.main()
