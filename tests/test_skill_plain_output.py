"""FC-20.2 (D-017): the plain-English output of ``skill ...`` and ``mcp ...``.

Every command's success, refusal, ``--plan`` and unchanged output is checked with neutral fixtures: it is labelled plain English (never the generic field dump), it ends with "What to do next:"
and every command in it is runnable.  The JSON mode prints the structured result and the JSON is what is logged.  One test runs the commands exactly as the launcher does.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from forgecommand import operator_commands as oc
from forgecommand.render import render, render_error
from tests import fast_fixtures
from tests.test_skill_cli import SKILL_MD, SkillWorld

SOURCE = str(Path(__file__).resolve().parents[1] / "src")
DIGEST = "ab12cd34" * 8
SKILL = {"id": "example-skill", "name": "Example skill", "version": "1.0", "digest": "cd34ef56" * 8, "format": "instruction-package", "adapter_kinds": ["example-adapter"],
         "declared_tools": ["search"], "declared_executables": ["formatter"], "owner": "local:uid:1000", "scope": "deployment",
         "provenance": {"kind": "imported-file", "ref": "example-skill"}, "status": "registered"}
CONNECTION = {"id": "tools-one", "name": "Tools one", "owner": "local:uid:1000", "scope": "deployment", "kind": "external-http", "command": None, "url": "https://tools.example.test/mcp",
              "auth_key": "tools-key", "declared_tools": [], "health": None, "status": "registered"}
PROGRAM = {**CONNECTION, "id": "local-tools", "name": "Local tools", "kind": "managed-stdio", "command": ["server-program", "--stdio"], "url": None, "auth_key": None}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def change(group: str, action: str, status: str, **over: object) -> dict:
    entry = SKILL if group == "skill" else CONNECTION
    base = {"group": group, "action": action, "id": entry["id"], "title": f"{action.title()} the {group} {entry['id']}", "lines": [f"Add the {group} `{entry['id']}` (registered)"],
            "notes": [f"A registered {group} is only a record."]}
    if status == "PLAN":
        base.update(precondition_digest=DIGEST, settings_version=3)
    elif status == "CHANGED":
        base.update(version=4, was_version=3, entry=None if action == "remove" else {**entry, "status": "enabled" if action == "enable" else entry["status"]})
    elif status == "UNCHANGED":
        base = {"group": group, "action": action, "id": entry["id"], "version": 3, "notes": []}
    elif status == "DECLINED":
        base = {"message": "You did not answer yes, so nothing was changed."}
    return {"status": status, **base, **over}


def next_steps(text: str) -> list[str]:
    return [line.split(". ", 1)[1] for line in text.split("What to do next:", 1)[1].splitlines() if line.strip()[:2].rstrip(".").isdigit()]


class RenderTableTests(unittest.TestCase):
    def assert_plain(self, command: tuple[str, ...], result: dict, expected: tuple[str, ...] = ()) -> str:
        text = render(command, result)
        self.assertNotIn("Result of", text)                                  # never the generic field dump
        self.assertNotIn("{", text)
        self.assertNotIn('"', text.replace('"Example skill"', "").replace('"A new name"', "").replace('"Tools one"', ""))
        self.assertIn("What to do next:", text, text)
        self.assertNotIn("Nothing needs your attention.", text)
        for line in next_steps(text):
            self.assertEqual([], oc.placeholder_tokens(line), line)
        for words in expected:
            self.assertIn(words, text)
        return text

    def test_every_changing_command_and_outcome_is_plain_english_with_next_steps(self) -> None:
        for group in ("skill", "mcp"):
            for action in ("add", "edit", "enable", "disable", "remove", "assign", "unassign"):
                for status, expected in (("PLAN", ("This is a plan only. Nothing was changed.", f"Plan digest: {DIGEST}", f"--confirm {DIGEST}")),
                                         ("CHANGED", ("Done.", "The settings are now version 4.")),
                                         ("UNCHANGED", ("Nothing would change; nothing was done.",)),
                                         ("DECLINED", ("Nothing was changed: you did not answer yes.",))):
                    with self.subTest(command=(group, action), status=status):
                        self.assert_plain((group, action), change(group, action, status), expected)

    def test_a_plan_names_the_digest_in_full_and_the_apply_command_is_runnable(self) -> None:
        text = render(("skill", "add"), change("skill", "add", "PLAN"))
        (apply,) = [line for line in next_steps(text) if "--confirm" in line]
        self.assertIn(DIGEST, apply)
        self.assertNotIn("...", apply)

    def test_a_removal_points_at_the_list_and_an_addition_at_enable_and_inspect(self) -> None:
        removed = render(("mcp", "remove"), change("mcp", "remove", "CHANGED"))
        self.assertIn("forgecommand mcp list", next_steps(removed)[0])
        added = render(("skill", "add"), change("skill", "add", "CHANGED"))
        self.assertTrue(any("forgecommand skill inspect example-skill" in line for line in next_steps(added)))
        self.assertTrue(any("forgecommand skill enable example-skill --plan" in line for line in next_steps(added)))
        enabled = render(("skill", "enable"), change("skill", "enable", "CHANGED"))
        self.assertFalse(any("skill enable" in line for line in next_steps(enabled)))

    def test_the_skill_list_in_every_state(self) -> None:
        self.assert_plain(("skill", "list"), {"version": 0, "readable": True, "problem": None, "skills": []}, ("No skills are registered yet", "grants no permission"))
        text = self.assert_plain(("skill", "list"), {"version": 2, "readable": True, "problem": None, "skills": [SKILL, {**SKILL, "id": "second-skill", "status": "enabled", "version": ""}]},
                                 ("2 skills (settings version 2)", "example-skill: Example skill, version 1.0, registered, registered for the whole deployment, package cd34ef56cd34...",
                                  "second-skill: Example skill, version no version stated, enabled"))
        self.assertTrue(any("skill enable example-skill --plan" in line for line in next_steps(text)))
        self.assert_plain(("skill", "list"), {"version": 0, "readable": False, "problem": "the stored settings do not match their digest", "skills": []}, ("could not be read",))
        self.assertIn("only repository acme/one", render(("skill", "list"), {"version": 1, "skills": [{**SKILL, "scope": "project:acme/one"}]}))
        given = render(("skill", "list"), {"version": 1, "skills": [SKILL], "assignments": {"example-skill": [{"subject": "skill:example-skill", "target": "project:acme/one", "effect": "allow"}]}})
        self.assertIn("given to the project acme/one", given)
        self.assertNotIn("everywhere", given)
        self.assertIn("not given to anyone yet", render(("skill", "list"), {"version": 1, "skills": [SKILL], "assignments": {"example-skill": []}}))

    def test_the_skill_inspect_in_every_state(self) -> None:
        shown = {"version": 2, "skill": SKILL, "package": {"ok": True, "files": [{"path": "SKILL.md", "bytes": 70}, {"path": "notes/usage.md", "bytes": 17}], "total_bytes": 87,
                                                           "excerpt": SKILL_MD.splitlines()}}
        text = self.assert_plain(("skill", "inspect"), shown, ("Skill example-skill: Example skill", "Package: 2 files, 87 bytes", "SKILL.md (70 bytes)", "The start of SKILL.md:", "  # Example skill",
                                                                 "Declared tools (names only): search", "Declared programs (names only): formatter", "This is a record only"))
        self.assertIn("Came from: imported file example-skill", text)
        self.assert_plain(("skill", "inspect"), {**shown, "package": {"ok": False, "problem": "No skill package object abcdef123456 is in the skill store."}}, ("Its package cannot be shown",))

    def test_the_mcp_list_and_inspect_in_every_state(self) -> None:
        self.assert_plain(("mcp", "list"), {"version": 0, "readable": True, "problem": None, "connections": []}, ("No tool-server connections are registered yet", "nothing starts it"))
        text = self.assert_plain(("mcp", "list"), {"version": 2, "readable": True, "problem": None, "connections": [CONNECTION, {**PROGRAM, "status": "enabled"}]},
                                 ("2 tool-server connections", "tools-one: Tools one, reached at a web address, registered, everywhere in this deployment, key `tools-key`",
                                  "local-tools: Local tools, started by the controller, enabled, everywhere in this deployment, no key"))
        self.assertNotIn("https://tools.example.test", text)                 # the list names the connection, not where it is
        self.assert_plain(("mcp", "list"), {"version": 0, "readable": False, "problem": "damaged", "connections": []}, ("could not be read",))
        self.assert_plain(("mcp", "inspect"), {"version": 2, "connection": CONNECTION}, ("Address (recorded; this listing does not contact it): https://tools.example.test/mcp", "Health: not checked", "never read here"))
        self.assert_plain(("mcp", "inspect"), {"version": 2, "connection": {**PROGRAM, "status": "enabled"}}, ("Program and arguments (run by the tool gateway only when the connection is assigned and its tools are accepted; this listing does not start it): server-program --stdio",))

    def test_assigning_and_unassigning_point_at_inspect_and_never_suggest_enabling_after_a_takeaway(self) -> None:
        assigned = render(("skill", "assign"), change("skill", "assign", "CHANGED"))
        self.assertTrue(any("forgecommand skill inspect example-skill" in line for line in next_steps(assigned)))
        self.assertTrue(any("forgecommand skill enable example-skill --plan" in line for line in next_steps(assigned)))        # (a registered item is still not effective)
        taken = render(("skill", "unassign"), change("skill", "unassign", "CHANGED"))
        self.assertEqual(["See what is still assigned: forgecommand skill inspect example-skill"], next_steps(taken))
        self.assertTrue(all("enable" not in line for line in next_steps(render(("mcp", "unassign"), change("mcp", "unassign", "CHANGED")))))

    def test_inspect_lists_what_the_item_is_assigned_to_in_words(self) -> None:
        cases = (
            ("nothing", [], ("Assigned: to no one. An item that is not assigned is not effective anywhere.",)),
            ("every kind of target", [{"subject": "skill:example-skill", "target": "deployment", "effect": "allow"}, {"subject": "skill:example-skill", "target": "project:acme/app", "effect": "deny"},
                                      {"subject": "skill:example-skill", "target": "role:reviewer", "effect": "allow"},
                                      {"subject": "skill:example-skill", "target": "account:ac-0123456789abcdef", "effect": "deny"},
                                      {"subject": "skill:example-skill", "target": "agent:local-a", "effect": "allow"}],
             ("Assigned (5):", "allowed for the whole deployment", "denied for the project acme/app", "allowed for the role reviewer", "denied for the account ac-0123456789abcdef",
              "allowed for the agent connection local-a")),
            ("more than the page holds", [{"subject": "skill:example-skill", "target": f"role:r{index:02d}", "effect": "allow"} for index in range(45)], ("Assigned (45):", "and 15 more; full list in the log")),
        )
        for label, assignments, words in cases:
            with self.subTest(label):
                skill_text = self.assert_plain(("skill", "inspect"), {"version": 2, "skill": SKILL, "assignments": assignments, "package": {"ok": True, "files": [], "total_bytes": 0, "excerpt": []}}, words)
                self.assertTrue(any("forgecommand skill assign example-skill --to deployment --plan" in line for line in next_steps(skill_text)))
                mcp_text = self.assert_plain(("mcp", "inspect"), {"version": 2, "connection": CONNECTION, "assignments": assignments}, words)
                self.assertTrue(any("forgecommand mcp assign tools-one --to deployment --plan" in line for line in next_steps(mcp_text)))
        scoped = render(("skill", "inspect"), {"version": 2, "skill": {**SKILL, "scope": "project:acme/app"}, "assignments": [], "package": {"ok": True, "files": [], "total_bytes": 0, "excerpt": []}})
        self.assertTrue(any("forgecommand skill assign example-skill --to project:acme/app --plan" in line for line in next_steps(scoped)))

    def test_the_effective_set_in_every_state(self) -> None:
        context = {"project": "acme/app", "role": None, "account": None, "agent": None}
        row = lambda subject, allowed, reason: {"subject": subject, "id": subject.split(":", 1)[1], "name": "A name", "allowed": allowed, "reason": reason}        # noqa: E731
        cases = (
            ("nothing is registered", {"version": 0, "readable": True, "context": context, "skills": [], "connections": []},
             ("What would be effective for the project acme/app (settings version 0):", "Skills:", "Tool-server connections:", "none registered", "Register one first: forgecommand skill add"), None),
            ("nothing is assigned", {"version": 3, "readable": True, "context": context, "skills": [row("skill:example-skill", False, "not assigned")], "connections": [row("mcp:tools-one", False, "not assigned")]},
             ("example-skill: not allowed - not assigned", "tools-one: not allowed - not assigned"), "forgecommand skill assign example-skill --to project:acme/app --plan"),
            ("a mix", {"version": 4, "readable": True, "context": {"project": "acme/app", "role": "reviewer", "account": "ac-0123456789abcdef", "agent": "local-a"},
                       "skills": [row("skill:a-one", True, "allowed for the whole deployment"), row("skill:b-two", False, "denied for this role"), row("skill:c-three", False, "disabled"),
                                  row("skill:d-four", False, "outside its project"), row("skill:e-five", False, "not enabled yet")],
                       "connections": [row("mcp:tools-one", True, "allowed for this project")]},
             ("for the project acme/app, the role reviewer, the account ac-0123456789abcdef, the agent connection local-a", "a-one: allowed - allowed for the whole deployment", "b-two: not allowed - denied for this role",
              "c-three: not allowed - disabled", "d-four: not allowed - outside its project", "e-five: not allowed - not enabled yet", "tools-one: allowed - allowed for this project",
              "a deny always wins"), "forgecommand skill assign a-one --to project:acme/app --plan"),
            ("only connections", {"version": 4, "readable": True, "context": context, "skills": [], "connections": [row("mcp:tools-one", True, "allowed for this project")]},
             ("Skills:\n  none registered", "tools-one: allowed"), "forgecommand mcp assign tools-one --to project:acme/app --plan"),
            ("more than the page holds", {"version": 5, "readable": True, "context": context, "skills": [row(f"skill:s{index:02d}", False, "not assigned") for index in range(35)], "connections": []},
             ("and 5 more; full list in the log",), "forgecommand skill assign s00 --to project:acme/app --plan"),
        )
        for label, result, words, hint in cases:
            with self.subTest(label):
                text = self.assert_plain(("skill", "effective"), result, words)
                self.assertIn("Nothing loads a skill into an agent or starts a connection yet.", text)
                if hint:
                    self.assertTrue(any(hint in line for line in next_steps(text)), next_steps(text))

    def test_odd_text_in_an_effective_row_is_made_safe(self) -> None:
        nasty = {"subject": "skill:nasty-one", "id": "nasty-one", "name": "Name\x1b[31m", "allowed": False, "reason": "Line\nTwo\x1b[0m" + "x" * 400}
        text = render(("skill", "effective"), {"version": 1, "context": {"project": "acme/app"}, "skills": [nasty], "connections": []})
        self.assertNotIn("\x1b", text)
        self.assertLess(max(len(line) for line in text.splitlines()), 400)

    def test_every_refusal_ends_with_what_to_do_next(self) -> None:
        for group in ("skill", "mcp"):
            for stem in ("NEEDS_TERMINAL", "BAD_DIGEST", "PLAN_STALE", "UNKNOWN", "NOTHING_NAMED", "REFUSED"):
                with self.subTest(code=f"{group.upper()}_{stem}"):
                    text = render_error(f"{group.upper()}_{stem}", "A plain reason. Nothing was changed.")
                    self.assertIn("Refused: A plain reason. Nothing was changed.", text)
                    self.assertIn("What to do next:", text)
                    for line in next_steps(text):
                        self.assertEqual([], oc.placeholder_tokens(line), line)

    def test_odd_text_in_a_name_is_made_safe_and_bounded(self) -> None:
        nasty = {**SKILL, "name": "Line one\nLine two\x1b[31m" + "x" * 400, "id": "nasty-one"}
        text = render(("skill", "list"), {"version": 1, "skills": [nasty]})
        self.assertNotIn("\x1b", text)
        self.assertEqual(1, len([line for line in text.splitlines() if line.startswith("  nasty-one:")]))
        self.assertLess(max(len(line) for line in text.splitlines()), 400)

    def test_a_result_that_cannot_be_read_falls_back_instead_of_failing(self) -> None:
        text = render(("skill", "list"), {"skills": "not a list"})
        self.assertTrue(text)


class LauncherTests(SkillWorld):
    """The commands run the way the launcher runs them (``python -m forgecommand.cli``), where the CLI module is ``__main__``."""

    def run_launcher(self, *argv: str, json_mode: bool = False) -> subprocess.CompletedProcess:
        environment = {key: value for key, value in os.environ.items() if key != "FORGECOMMAND_OUTPUT"}
        environment["PYTHONPATH"] = SOURCE
        base = [sys.executable, "-B", "-m", "forgecommand.cli", "--root", str(self.root), *(["--json"] if json_mode else [])]
        return subprocess.run([*base, *argv], capture_output=True, text=True, env=environment, timeout=180)

    def test_plain_and_json_output_as_the_launcher_prints_them(self) -> None:
        listing = self.run_launcher("skill", "list")
        self.assertEqual(0, listing.returncode, listing.stdout + listing.stderr)
        self.assertIn("No skills are registered yet", listing.stdout)
        self.assertNotIn("Result of", listing.stdout)
        as_json = self.run_launcher("skill", "list", json_mode=True)
        self.assertEqual({"version", "readable", "problem", "skills", "assignments"}, set(json.loads(as_json.stdout)))
        plan = self.run_launcher("mcp", "add", "--id", "local-tools", "--name", "Local tools", "--kind", "managed-stdio", "--plan", "--", "server-program", "--json")
        self.assertEqual(4, plan.returncode, plan.stdout + plan.stderr)
        self.assertIn("Program and arguments (run by the tool gateway only when assigned and its tools are accepted; this change does not start it): server-program --json", plan.stdout)
        self.assertIn("What to do next:", plan.stdout)
        refused = self.run_launcher("skill", "remove", "example-skill")
        self.assertEqual(1, refused.returncode)
        self.assertIn("Refused:", refused.stdout)
        self.assertIn("What to do next:", refused.stdout)
        self.assertEqual(0, self.version())

    def test_the_json_result_is_what_is_logged(self) -> None:
        self.run_launcher("skill", "list", json_mode=True)
        directory = Path(self.controller.settings.runtime_dir) / "logs" / "cli"
        lines = [json.loads(line) for path in sorted(directory.glob("cli-*.jsonl")) for line in path.read_text().splitlines()]
        logged = [entry for entry in lines if entry["command"] == ["skill", "list"]]
        self.assertEqual({"version", "readable", "problem", "skills", "assignments"}, set(logged[-1]["results"][0]["result"]))

    def test_the_effective_set_prints_plainly_and_its_json_is_logged(self) -> None:
        from tests.intent_world import REPOSITORY
        plain = self.run_launcher("skill", "effective", "--project", REPOSITORY)
        self.assertEqual(0, plain.returncode, plain.stdout + plain.stderr)
        self.assertIn(f"What would be effective for the project {REPOSITORY}", plain.stdout)
        self.assertIn("Register one first: forgecommand skill add", plain.stdout)
        self.assertNotIn("Result of", plain.stdout)
        as_json = self.run_launcher("skill", "effective", "--project", REPOSITORY, "--role", "reviewer", json_mode=True)
        self.assertEqual({"version", "readable", "context", "skills", "connections"}, set(json.loads(as_json.stdout)))
        directory = Path(self.controller.settings.runtime_dir) / "logs" / "cli"
        lines = [json.loads(line) for path in sorted(directory.glob("cli-*.jsonl")) for line in path.read_text().splitlines()]
        logged = [entry for entry in lines if entry["command"] == ["skill", "effective"]]
        self.assertEqual({"project": REPOSITORY, "role": "reviewer", "account": None, "agent": None}, logged[-1]["results"][0]["result"]["context"])
        refused = self.run_launcher("skill", "effective", "--project", "acme/ghost")
        self.assertEqual(1, refused.returncode)
        self.assertIn("is not a registered repository", refused.stdout)
        self.assertIn("What to do next:", refused.stdout)


if __name__ == "__main__":
    unittest.main()
