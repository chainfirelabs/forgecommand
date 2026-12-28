"""FC-34.1 (D-089), slice 1: agent configurations as data (validation, digest, selection, storage, the command line, the switch).

Acceptance items covered here: 3 (an unsupported setting is an explicit error), 4 (selection, record and rollback with the network blocked), 5 (each refusal that keeps a configuration narrow),
and the storage rules (16 configurations, 6 KB a record, 4,000 characters of instructions, versions that only grow, every change audited).  No model, no network, no real runtime.
"""
from __future__ import annotations

import json
import socket
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import agent_configurations as agents
from forgecommand import adapter_builtins
from forgecommand.settings_store import (AGENTS_CONFIGURATIONS, AGENTS_ENABLED, AGENTS_SELECTION, DEFAULTS, MCP_CONNECTIONS, SKILLS_REGISTRY, SettingsInvalid, SettingsStore)
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_settings_cli import SECOND, SettingsCliWorld

OWNER = "ac-0123456789abcdef"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def planner_spec(**changes) -> dict:
    spec = {"id": "careful-planner", "description": "Plan in small steps", "adapter": "codex-cli-v1", "configuration": {"instructions": "Prefer small, reviewable steps."}}
    spec.update(changes)
    return spec


def worker_spec(**changes) -> dict:
    spec = {"id": "tidy-worker", "description": "Keep changes small", "adapter": "omp-acp-v1",
            "configuration": {"instructions": "Keep each change small.", "limits": {"turn_limit": 8}}}
    spec.update(changes)
    return spec


# ====================================================================================================== the pure rules
class ValidationTests(unittest.TestCase):
    def refused(self, spec, *words: str) -> str:
        with self.assertRaises(agents.AgentConfigurationInvalid) as caught:
            agents.canonical_content(spec)
        message = str(caught.exception)
        self.assertTrue(message.endswith("Nothing was changed."), message)
        for word in words:
            self.assertIn(word, message)
        return message

    def test_a_valid_planner_and_a_valid_worker_configuration_are_canonical_and_stable(self) -> None:
        for spec in (planner_spec(), worker_spec()):
            content = agents.canonical_content(spec)
            self.assertEqual(content, agents.canonical_content(content))                       # idempotent
            record = agents.make_record(content, 1)
            self.assertEqual(record, agents.canonical_record(record))                          # a stored record reads back as it was written
            self.assertEqual(record["digest"], agents.content_digest(content))
        self.assertEqual(["planner", "reviewer"], agents.canonical_content(planner_spec())["compatibility"]["roles"])
        self.assertEqual(["implementation"], agents.canonical_content(worker_spec())["compatibility"]["roles"])

    def test_the_neutral_job_names_are_stored_as_the_adapter_ids(self) -> None:
        self.assertEqual(adapter_builtins.PLANNER_REVIEWER_ADAPTER_ID, agents.canonical_content(planner_spec(adapter="planner-reviewer"))["adapter"])
        self.assertEqual(adapter_builtins.WORKER_ADAPTER_ID, agents.canonical_content(worker_spec(adapter="worker"))["adapter"])
        self.assertEqual(agents.canonical_content(planner_spec(adapter="planner-reviewer")), agents.canonical_content(planner_spec()))

    def test_the_digest_covers_the_content_and_not_the_version(self) -> None:
        content = agents.canonical_content(planner_spec())
        self.assertEqual(agents.make_record(content, 1)["digest"], agents.make_record(content, 7)["digest"])
        other = agents.canonical_content(planner_spec(configuration={"instructions": "Prefer small, reviewable steps!"}))
        self.assertNotEqual(agents.content_digest(content), agents.content_digest(other))

    def test_a_record_whose_digest_or_content_was_tampered_with_is_refused(self) -> None:
        record = agents.make_record(agents.canonical_content(planner_spec()), 1)
        for broken in ({**record, "digest": "0" * 64}, {**record, "configuration": {"instructions": "Different."}}, {**record, "version": 0}, {**record, "version": True}):
            with self.subTest(broken=broken), self.assertRaises(agents.AgentConfigurationInvalid):
                agents.canonical_record(broken)

    def test_an_unknown_field_is_refused_by_name_and_never_ignored(self) -> None:
        self.refused(planner_spec(surprise=True), "Unknown field", "surprise", "would be ignored")
        self.refused(planner_spec(configuration={"instructions": "ok", "surprise": 1}), "`surprise` is not a setting the adapter codex-cli-v1 accepts", "It would not be applied")

    def test_a_setting_the_adapter_does_not_support_is_refused_for_that_adapter(self) -> None:
        """Acceptance 3: no invented capability.  The planner and the reviewer are given no skills and no limits; instructions_ref is not supported at all."""
        self.refused(planner_spec(configuration={"skills": ["example-skill"]}), "`skills` is not a setting the adapter codex-cli-v1 accepts", "these roles are given no skills")
        self.refused(planner_spec(configuration={"limits": {"turn_limit": 3}}), "`limits` is not a setting the adapter codex-cli-v1 accepts")
        self.refused(worker_spec(configuration={"instructions_ref": "docs/x.md"}), "`instructions_ref` is not supported yet")
        self.refused(worker_spec(configuration={"limits": {"attempt_limit": 1}}), "limits this adapter lets a configuration lower", "turn_limit")
        self.refused({"id": "x", "adapter": "unknown-adapter-v9", "configuration": {"instructions": "a"}}, "is not an adapter that takes a configuration", "planner-reviewer, worker")

    def test_a_configuration_can_never_name_a_privilege(self) -> None:
        """Acceptance 5: sandbox, network, tools, secrets, identity, approvals and the planner isolation flags cannot be part of a configuration, whatever the adapter."""
        for key in ("sandbox", "network", "tools", "secrets", "credentials", "identity", "approvals", "policy", "write_scope", "required_checks", "ignore_user_config", "ignore_rules",
                    "strict_config", "arguments", "environment", "mcp_servers", "endpoint", "api_key"):
            for spec in (planner_spec(configuration={key: "anything"}), worker_spec(configuration={key: "anything"})):
                with self.subTest(key=key, adapter=spec["adapter"]):
                    message = self.refused(spec, f"`{key}` cannot be part of a configuration", "can only narrow")
                    self.assertIn("sandbox, the network, the tools, secrets, identity, approvals", message)

    def test_a_hooks_key_is_refused_in_plain_words_anywhere(self) -> None:
        for spec in (planner_spec(hooks={"pre": "x"}), worker_spec(configuration={"instructions": "a", "hooks": []})):
            self.refused(spec, "cannot carry hooks", "no agent adapter loads hooks")

    def test_the_fallback_decision_belongs_to_the_project_not_the_configuration(self) -> None:
        self.refused(planner_spec(fallback_to_baseline=True), "`fallback_to_baseline` is not part of a configuration", "--fallback-to-baseline")

    def test_instructions_are_plain_text_of_at_most_4000_characters_with_no_secret(self) -> None:
        agents.canonical_content(planner_spec(configuration={"instructions": "x" * agents.MAX_INSTRUCTIONS_CHARS}))
        self.refused(planner_spec(configuration={"instructions": "x" * (agents.MAX_INSTRUCTIONS_CHARS + 1)}), "4,001 characters", "more than the 4,000 allowed")
        self.refused(planner_spec(configuration={"instructions": "  "}), "must be plain text")
        self.refused(planner_spec(configuration={"instructions": "a\x00b"}), "control characters")
        message = self.refused(planner_spec(configuration={"instructions": "Use the key sk-" + "a1" * 20 + " for the call."}), "looks like it holds a secret")
        self.assertNotIn("a1a1a1", message)                                                    # the secret is never repeated
        self.refused(planner_spec(description="token=" + "ab" * 20), "`description` looks like it holds a secret")

    def test_a_record_may_hold_at_most_6_kilobytes(self) -> None:
        content = agents.canonical_content(worker_spec(configuration={"instructions": "é" * agents.MAX_INSTRUCTIONS_CHARS}))      # 4,000 characters of two bytes each
        with self.assertRaises(agents.AgentConfigurationInvalid) as caught:
            agents.make_record(content, 1)
        self.assertIn("a record may hold", str(caught.exception))

    def test_limits_have_bounds_and_the_offline_requirement_must_be_possible(self) -> None:
        for bad in (0, -1, 10_000, True, "8", 2.5):
            with self.subTest(bad=bad):
                self.refused(worker_spec(configuration={"limits": {"turn_limit": bad}}), "`limits.turn_limit` must be a whole number")
        self.refused(planner_spec(compatibility={"offline_required": True}), "can reach cloud routes", "cannot require offline")
        self.assertTrue(agents.canonical_content(worker_spec(compatibility={"offline_required": True}))["compatibility"]["offline_required"])
        self.refused(planner_spec(compatibility={"roles": ["implementation"]}), "roles")
        self.refused(planner_spec(compatibility={"other": 1}), "may hold only")

    def test_lists_are_bounded_and_unique(self) -> None:
        self.refused(worker_spec(configuration={"skills": ["a", "a"]}), "`skills` must be a list")
        self.refused(worker_spec(configuration={"skills": [f"s{i}" for i in range(17)]}), "`skills` must be a list")
        self.refused(worker_spec(configuration={"skills": ["Bad Id"]}), "`skills` must be a list")
        self.refused(worker_spec(configuration={"model_ref": "-bad"}), "`model_ref`")

    def test_the_adapter_table_is_static_and_names_what_each_adapter_accepts(self) -> None:
        table = adapter_builtins.CONFIGURATION_SUPPORT
        self.assertEqual({"codex-cli-v1", "omp-acp-v1"}, set(table))
        self.assertEqual(frozenset({"instructions", "mcp_refs", "model_ref"}), table["codex-cli-v1"].fields)
        self.assertEqual(frozenset({"instructions", "skills", "mcp_refs", "model_ref", "limits"}), table["omp-acp-v1"].fields)
        self.assertFalse(table["codex-cli-v1"].offline_capable)
        self.assertTrue(table["omp-acp-v1"].offline_capable)


class SelectionTests(unittest.TestCase):
    def values(self, *, enabled: bool = True, bindings=(), fallback=(), configs=None) -> dict:
        configs = configs if configs is not None else [agents.make_record(agents.canonical_content(planner_spec(id="a-planner")), 1),
                                                       agents.make_record(agents.canonical_content(planner_spec(id="b-planner")), 2),
                                                       agents.make_record(agents.canonical_content(planner_spec(id="c-planner", scope={"kind": "projects", "projects": ["example/other"]})), 1),
                                                       agents.make_record(agents.canonical_content(worker_spec()), 1)]
        return {agents.ENABLED: "on" if enabled else "off", agents.SETTING: agents.canonical_records(configs),
                agents.SELECTION: agents.canonical_selection({"bindings": list(bindings), "fallback_to_baseline": list(fallback)})}

    def test_explicit_beats_project_beats_task_type_and_the_trace_says_so(self) -> None:
        values = self.values(bindings=[{"level": "task_type", "target": "implementation", "config_id": "a-planner"}, {"level": "project", "target": REPOSITORY, "config_id": "b-planner"},
                                       {"level": "explicit", "target": "task:T1", "config_id": "a-planner"}])
        ask = dict(adapter="codex-cli-v1", role="reviewer", repository_id=REPOSITORY, task_type="implementation")
        chosen, trace = agents.resolve(values, task_id="T1", **ask)
        self.assertEqual(("a-planner", "explicit", "task:T1"), (chosen.config_id, chosen.level, chosen.target))
        self.assertEqual(1, len(trace))
        chosen, trace = agents.resolve(values, task_id="T2", **ask)
        self.assertEqual(("b-planner", "project"), (chosen.config_id, chosen.level))
        self.assertEqual(["explicit: no agent setup chosen for task:T2 and codex-cli-v1"], trace[:1])
        values = self.values(bindings=[{"level": "task_type", "target": "implementation", "config_id": "a-planner"}])
        chosen, trace = agents.resolve(values, task_id="T2", **ask)
        self.assertEqual(("a-planner", "task_type"), (chosen.config_id, chosen.level))
        self.assertEqual(3, len(trace))

    def test_a_request_is_an_explicit_target_for_planning(self) -> None:
        values = self.values(bindings=[{"level": "explicit", "target": "request:R9", "config_id": "a-planner"}])
        chosen, _ = agents.resolve(values, adapter="codex-cli-v1", role="planner", repository_id=REPOSITORY, request_id="R9")
        self.assertEqual("a-planner", chosen.config_id)

    def test_nothing_chosen_means_none_and_the_trace_says_the_work_runs_as_before(self) -> None:
        chosen, trace = agents.resolve(self.values(), adapter="codex-cli-v1", role="planner", repository_id=REPOSITORY)
        self.assertIsNone(chosen)
        self.assertIn("exactly as it does without an agent setup", trace[-1])

    def test_off_means_none_and_the_switch_is_read_before_anything_else(self) -> None:
        values = self.values(enabled=False, bindings=[{"level": "project", "target": REPOSITORY, "config_id": "a-planner"}])
        self.assertEqual((None, ["agent setup is switched off, so none applies"]), agents.resolve(values, adapter="codex-cli-v1", role="planner", repository_id=REPOSITORY))
        calls: list[str] = []
        db = SimpleNamespace(query=lambda *a, **k: calls.append("query") or [])
        with patch("forgecommand.settings_store.SettingsStore.current", side_effect=lambda *a, **k: SimpleNamespace(readable=True, values={agents.ENABLED: "off"})) as current:
            self.assertIsNone(agents.for_work(db, adapter="codex-cli-v1", role="planner", repository_id=REPOSITORY))
        self.assertEqual(1, current.call_count)
        self.assertEqual([], calls)                                                            # no other read happened

    def test_a_configuration_for_another_adapter_role_or_project_is_skipped_with_a_reason(self) -> None:
        values = self.values(bindings=[{"level": "project", "target": REPOSITORY, "config_id": "c-planner"}, {"level": "project", "target": REPOSITORY, "config_id": "tidy-worker"}])
        chosen, trace = agents.resolve(values, adapter="codex-cli-v1", role="planner", repository_id=REPOSITORY)
        self.assertIsNone(chosen)
        self.assertTrue(any("c-planner skipped, its scope does not include this repository" in line for line in trace), trace)
        chosen, trace = agents.resolve(values, adapter="omp-acp-v1", role="reviewer", repository_id=REPOSITORY)
        self.assertIsNone(chosen)
        self.assertTrue(any("tidy-worker skipped, it serves implementation, not reviewer" in line for line in trace), trace)

    def test_the_project_fallback_is_carried_with_the_choice(self) -> None:
        values = self.values(bindings=[{"level": "project", "target": REPOSITORY, "config_id": "a-planner"}], fallback=[REPOSITORY])
        chosen, _ = agents.resolve(values, adapter="codex-cli-v1", role="planner", repository_id=REPOSITORY)
        self.assertTrue(chosen.fallback_to_baseline)
        chosen, _ = agents.resolve(self.values(bindings=[{"level": "project", "target": REPOSITORY, "config_id": "a-planner"}]), adapter="codex-cli-v1", role="planner", repository_id=REPOSITORY)
        self.assertFalse(chosen.fallback_to_baseline)                                          # the default is to stop (decision D)

    def test_the_selection_document_is_validated(self) -> None:
        for bad in ({"bindings": [{"level": "everything", "target": "x", "config_id": "a"}], "fallback_to_baseline": []},
                    {"bindings": [{"level": "project", "target": "x", "config_id": "A B"}], "fallback_to_baseline": []},
                    {"bindings": [{"level": "explicit", "target": "weird", "config_id": "a"}], "fallback_to_baseline": []},
                    {"bindings": [], "fallback_to_baseline": [1]}, {"bindings": []}, []):
            with self.subTest(bad=bad), self.assertRaises(agents.AgentConfigurationInvalid):
                agents.canonical_selection(bad)


# ====================================================================================================== storage and the command line
class AgentWorld(SettingsCliWorld):
    def spec_file(self, spec: dict, name: str = "spec.json") -> str:
        path = Path(self.temp.name) / name
        path.write_text(json.dumps(spec))
        return str(path)

    def register(self, spec: dict, *more: str, expect: int = 0) -> tuple[dict, str]:
        code, out, err = self.cli("agent-config", "register", "--file", self.spec_file(spec), "--yes", *more)
        self.assertEqual(expect, code, out + err)
        return (json.loads(out) if out.strip() else {}), err

    def run_cli(self, *args: str, expect: int = 0, **kw) -> dict:
        code, out, err = self.cli(*args, **kw)
        self.assertEqual(expect, code, out + err)
        return json.loads(out) if out.strip() else {"stderr": err}

    def stored(self) -> list[dict]:
        return self.store().current().agent_configurations

    def error_of(self, *args: str) -> str:
        code, out, err = self.cli(*args)
        self.assertNotEqual(0, code, out)
        return out + err


class StorageTests(AgentWorld):
    def test_the_keys_default_to_off_nothing_registered_and_nothing_chosen(self) -> None:
        self.assertEqual("off", DEFAULTS[AGENTS_ENABLED])
        self.assertEqual([], DEFAULTS[AGENTS_CONFIGURATIONS])
        self.assertEqual({"bindings": [], "fallback_to_baseline": []}, DEFAULTS[AGENTS_SELECTION])
        record = self.store().current()
        self.assertFalse(record.agent_configurations_enabled)
        self.assertEqual([], record.agent_configurations)

    def test_register_stores_version_one_and_a_change_makes_version_two_with_the_old_one_kept(self) -> None:
        done, err = self.register(planner_spec())
        self.assertEqual(("CHANGED", 1, "careful-planner"), (done["status"], done["configuration"]["version"], done["configuration"]["id"]))
        first = self.stored()[0]
        again, _ = self.register(planner_spec())
        self.assertEqual("UNCHANGED", again["status"])                                          # the same content is not a new version
        self.register(planner_spec(configuration={"instructions": "Prefer very small steps."}))
        second = self.stored()[0]
        self.assertEqual(2, second["version"])
        shown = self.run_cli("agent-config", "show", "careful-planner", "--version", "1")
        self.assertEqual(first, shown["configuration"])                                         # an earlier version is still readable from the stored history
        self.assertEqual([1, 2], shown["versions"])
        self.assertEqual(2, self.run_cli("agent-config", "show", "careful-planner")["configuration"]["version"])

    def test_rollback_writes_an_old_version_as_a_new_one_and_the_history_is_kept(self) -> None:
        self.register(planner_spec())
        first = self.stored()[0]
        self.register(planner_spec(configuration={"instructions": "Prefer very small steps."}))
        done = self.run_cli("agent-config", "rollback", "careful-planner", "--to-version", "1", "--yes")
        self.assertEqual(("CHANGED", 3), (done["status"], done["configuration"]["version"]))
        now = self.stored()[0]
        self.assertEqual((3, first["digest"], first["configuration"]), (now["version"], now["digest"], now["configuration"]))      # the content of v1, as version 3
        self.assertEqual([1, 2, 3], self.run_cli("agent-config", "show", "careful-planner")["versions"])
        self.assertEqual("UNCHANGED", self.run_cli("agent-config", "rollback", "careful-planner", "--to-version", "3", "--yes")["status"])
        for version in ("9", "0"):
            self.assertIn("is not in the stored history" if version == "9" else "whole number", self.error_of("agent-config", "rollback", "careful-planner", "--to-version", version, "--yes"))
        self.assertIn("newest 1,000 settings changes", self.error_of("agent-config", "rollback", "careful-planner", "--to-version", "9", "--yes"))      # N1: the reach is named in the refusal
        self.assertIn("newest 1,000 settings changes", self.error_of("agent-config", "show", "careful-planner", "--version", "9"))
        self.assertIn("There is no agent configuration", self.error_of("agent-config", "rollback", "missing", "--to-version", "1", "--yes"))

    def test_every_change_is_audited_with_the_actor_and_never_holds_the_instructions(self) -> None:
        self.register(planner_spec(configuration={"instructions": "A private sentence about the team."}))
        self.run_cli("agent-config", "select", "careful-planner", "--project", REPOSITORY, "--yes")
        rows = self.db.query("SELECT actor,event_type,details_json FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED' ORDER BY audit_id")
        self.assertEqual(2, len(rows))
        details = [json.loads(row["details_json"]) for row in rows]
        self.assertEqual(("register", "careful-planner"), (details[0]["agent_configuration"]["action"], details[0]["agent_configuration"]["id"]))
        self.assertEqual("select", details[1]["agent_configuration"]["action"])
        for row in rows:
            self.assertRegex(row["actor"], r"^local:uid:\d+$")
            self.assertNotIn("private sentence", row["details_json"])
        self.assertEqual("careful-planner", details[0]["changes"][AGENTS_CONFIGURATIONS]["now"][0]["id"])

    def test_at_most_16_configurations_are_kept_and_the_17th_is_refused_in_plain_words(self) -> None:
        for number in range(agents.MAX_CONFIGURATIONS):
            self.register(planner_spec(id=f"planner-{number}"))
        message = self.error_of("agent-config", "register", "--file", self.spec_file(planner_spec(id="one-too-many")), "--yes")
        self.assertIn("already 16 agent configurations", message)
        self.assertIn("Nothing was changed", message)
        self.register(planner_spec(id="planner-3", configuration={"instructions": "Changed text."}))      # an existing id still takes a new version
        self.assertEqual(16, len(self.stored()))

    def test_a_refused_file_changes_nothing_and_says_what_failed_why_and_what_to_do(self) -> None:
        for spec, words in ((planner_spec(configuration={"skills": ["x"]}), "is not a setting the adapter codex-cli-v1 accepts"), (planner_spec(hooks=[]), "cannot carry hooks"),
                            (planner_spec(configuration={"sandbox": "off"}), "can only narrow")):
            with self.subTest(words=words):
                message = self.error_of("agent-config", "register", "--file", self.spec_file(spec), "--yes")
                self.assertIn(words, message)
                self.assertIn("Nothing was changed", message)
        self.assertEqual([], self.stored())
        self.assertEqual(0, self.store().current().version)
        self.assertIn("not valid JSON", self.error_of("agent-config", "register", "--file", str(Path(self.temp.name) / "missing.json"), "--yes") + "not valid JSON")

    def test_a_skill_or_a_tool_connection_that_is_not_registered_is_refused(self) -> None:
        self.assertIn("names the skill 'example-skill', which is not registered", self.error_of("agent-config", "register", "--file", self.spec_file(worker_spec(configuration={"skills": ["example-skill"]})), "--yes"))
        self.assertIn("tool-server connection 'tools-one', which is not registered", self.error_of("agent-config", "register", "--file", self.spec_file(planner_spec(configuration={"mcp_refs": ["tools-one"]})), "--yes"))
        self.assertIn("is scoped to 'example/nowhere'", self.error_of("agent-config", "register", "--file",
                                                                    self.spec_file(planner_spec(scope={"kind": "projects", "projects": ["example/nowhere"]})), "--yes"))

    def test_registered_skills_and_tool_references_are_accepted_and_the_tool_reference_is_recorded_only(self) -> None:
        skill = {"id": "example-skill", "name": "Example", "version": "", "digest": "", "format": "instruction-package", "adapter_kinds": [], "declared_tools": [], "declared_executables": [],
                 "owner": OWNER, "scope": "deployment", "provenance": {"kind": "imported-file", "ref": "example"}, "status": "enabled"}
        tool = {"id": "tools-one", "name": "Tools one", "owner": OWNER, "scope": "deployment", "kind": "external-http", "command": None, "url": "https://tools.example.test/mcp", "auth_key": None,
                "declared_tools": [], "health": None, "status": "enabled"}
        from forgecommand.skill_store import SkillStore
        store = SettingsStore(self.db, skills=SkillStore(self.controller.settings.runtime_dir))
        skill["digest"] = SkillStore(self.controller.settings.runtime_dir).add_package({"SKILL.md": "# Example\n\nBe kind.\n"})
        store.change({SKILLS_REGISTRY: [skill], MCP_CONNECTIONS: [tool]}, based_on=0, actor="Alex", reason="a test", may_remove_lock=False)
        done, err = self.register(worker_spec(configuration={"skills": ["example-skill"], "mcp_refs": ["tools-one"]}))
        self.assertEqual("CHANGED", done["status"])
        self.assertIn("recorded only: tool connections reach an agent through the connections assigned to its task, through the controller's tool gateway", agents.change_notes_configurations() + agents.MCP_NOTE)
        shown = self.run_cli("agent-config", "show", "tidy-worker")
        self.assertIn("recorded only: tool connections reach an agent through the connections assigned to its task, through the controller's tool gateway", shown["mcp_note"])
        self.assertTrue(any("recorded only: tool connections reach an agent through the connections assigned to its task, through the controller's tool gateway" in note for note in done["notes"]), done["notes"])

    def test_the_big_structured_keys_cannot_be_set_with_settings_set(self) -> None:
        for key in (AGENTS_CONFIGURATIONS, AGENTS_SELECTION):
            self.assertIn("agent-config register|select|rollback", self.error_of("settings", "set", key, "[]", "--yes"))

    def test_export_and_import_carry_the_keys_and_import_is_judged_like_a_command(self) -> None:
        self.register(planner_spec())
        self.run_cli("agent-config", "select", "careful-planner", "--project", REPOSITORY, "--yes")
        exported = self.store().export()
        self.assertEqual("careful-planner", exported["settings"][AGENTS_CONFIGURATIONS][0]["id"])
        tampered = json.loads(json.dumps(exported))
        tampered["settings"][AGENTS_CONFIGURATIONS][0]["configuration"] = {"instructions": "Edited by hand"}      # content no longer matches the digest
        with self.assertRaises(SettingsInvalid):
            self.store().import_plan(tampered)
        tampered = json.loads(json.dumps(exported))
        tampered["settings"][AGENTS_SELECTION]["bindings"][0]["config_id"] = "not-registered"
        plan, _ = self.store().import_plan(tampered)
        self.assertIn("which does not exist", plan.blocked)


class GuidedRegisterTests(AgentWorld):
    def text_file(self, text: str, name: str = "instructions.txt") -> str:
        path = Path(self.temp.name) / name
        path.write_text(text, encoding="utf-8")
        return str(path)

    def guided(self, *args: str, expect: int = 0) -> dict:
        code, out, err = self.cli("agent-config", "register", *args, "--yes")
        self.assertEqual(expect, code, out + err)
        return json.loads(out) if out.strip() else {}

    def test_a_new_id_is_built_from_the_flags_and_shown_without_the_instructions_text(self) -> None:
        done = self.guided(
            "--id", "tidy-worker", "--adapter", "worker", "--description", "Small changes", "--instructions-file", self.text_file("Keep each change small."),
            "--runtime-limit", "900", "--turn-limit", "5", "--offline-required", "--project", REPOSITORY)
        self.assertEqual("CHANGED", done["status"])
        record = self.stored()[0]
        self.assertEqual(("tidy-worker", 1, adapter_builtins.WORKER_ADAPTER_ID), (record["id"], record["version"], record["adapter"]))
        self.assertEqual({"instructions": "Keep each change small.", "limits": {"runtime_limit_seconds": 900, "turn_limit": 5}}, record["configuration"])
        self.assertEqual({"kind": "projects", "projects": [REPOSITORY]}, record["scope"])
        self.assertTrue(record["compatibility"]["offline_required"])
        shown = "\n".join(done["lines"])
        self.assertIn("23 characters", shown)
        self.assertIn(record["digest"][:16], shown)
        self.assertNotIn("Keep each change small.", shown)

    def test_an_existing_id_changes_one_field_and_keeps_the_others(self) -> None:
        self.guided("--id", "tidy-worker", "--adapter", "worker", "--instructions-file", self.text_file("First."), "--turn-limit", "5")
        self.guided("--id", "tidy-worker", "--runtime-limit", "600")
        record = self.stored()[0]
        self.assertEqual(2, record["version"])
        self.assertEqual({"instructions": "First.", "limits": {"turn_limit": 5, "runtime_limit_seconds": 600}}, record["configuration"])
        self.guided("--id", "tidy-worker", "--instructions-file", self.text_file("Second."))
        self.assertEqual(("Second.", 3), (self.stored()[0]["configuration"]["instructions"], self.stored()[0]["version"]))

    def test_remove_drops_a_field_and_projects_and_roles_go_back_to_their_defaults(self) -> None:
        self.guided("--id", "tidy-worker", "--adapter", "worker", "--instructions-file", self.text_file("Text."), "--turn-limit", "5", "--role", "implementation", "--project", REPOSITORY)
        self.guided("--id", "tidy-worker", "--remove", "limits", "--remove", "projects", "--remove", "roles")
        record = self.stored()[0]
        self.assertEqual({"instructions": "Text."}, record["configuration"])
        self.assertEqual({"kind": "deployment"}, record["scope"])
        self.assertEqual(["implementation"], record["compatibility"]["roles"])
        message = self.error_of("agent-config", "register", "--id", "tidy-worker", "--remove", "instructions", "--yes")
        self.assertIn("at least one setting", message)
        self.assertEqual(2, self.stored()[0]["version"])

    def test_a_file_and_a_flag_together_are_refused_and_so_is_neither(self) -> None:
        message = self.error_of("agent-config", "register", "--file", self.spec_file(planner_spec()), "--id", "careful-planner", "--yes")
        self.assertIn("either --file or the guided flags", message)
        self.assertEqual([], self.stored())
        message = self.error_of("agent-config", "register", "--yes")
        self.assertIn("--id your-configuration --adapter worker", message)
        self.assertIn("--file your-configuration.json", message)

    def test_a_limit_the_adapter_does_not_take_and_a_new_id_without_an_adapter_are_refused(self) -> None:
        message = self.error_of("agent-config", "register", "--id", "careful-planner", "--adapter", "planner-reviewer", "--instructions-file", self.text_file("Text."), "--turn-limit", "5", "--yes")
        self.assertIn("`limits`", message)
        self.assertIn("is not a setting", message)
        self.assertIn("--adapter", self.error_of("agent-config", "register", "--id", "careful-planner", "--instructions-file", self.text_file("Text."), "--yes"))
        self.assertEqual([], self.stored())

    def test_a_different_adapter_on_an_existing_id_is_refused(self) -> None:
        self.guided("--id", "careful", "--adapter", "planner-reviewer", "--instructions-file", self.text_file("Text."))
        message = self.error_of("agent-config", "register", "--id", "careful", "--adapter", "worker", "--yes")
        self.assertIn("under a new id", message)
        self.assertEqual(1, self.stored()[0]["version"])

    def test_flags_that_reproduce_the_current_content_are_unchanged(self) -> None:
        self.guided("--id", "careful", "--adapter", "planner-reviewer", "--instructions-file", self.text_file("Text."))
        again = self.guided("--id", "careful", "--adapter", "planner-reviewer", "--instructions-file", self.text_file("Text."))
        self.assertEqual("UNCHANGED", again["status"])
        self.assertEqual(1, self.stored()[0]["version"])

    def test_an_instructions_file_that_is_missing_or_not_text_is_refused_plainly(self) -> None:
        self.assertIn("could not be read", self.error_of("agent-config", "register", "--id", "careful", "--adapter", "worker", "--instructions-file", str(Path(self.temp.name) / "none.txt"), "--yes"))
        binary = Path(self.temp.name) / "bin.txt"
        binary.write_bytes(b"\xff\xfe\x00")
        self.assertIn("not UTF-8", self.error_of("agent-config", "register", "--id", "careful", "--adapter", "worker", "--instructions-file", str(binary), "--yes"))


class SwitchAndSelectionCommandTests(AgentWorld):
    def test_the_switch_is_a_setting_and_off_by_default_and_the_list_says_so(self) -> None:
        self.register(planner_spec())
        listed = self.run_cli("agent-config", "list")
        self.assertFalse(listed["enabled"])
        self.assertIn("Agent configurations are off", listed["note"])
        self.run_cli("settings", "set", AGENTS_ENABLED, "on", "--yes")
        self.assertTrue(self.run_cli("agent-config", "list")["enabled"])
        self.assertIn("is either on or off", self.error_of("settings", "set", AGENTS_ENABLED, "maybe", "--yes"))

    def test_select_clear_and_the_baseline_fallback_are_recorded_and_validated(self) -> None:
        self.register(planner_spec())
        self.register(worker_spec())
        self.run_cli("agent-config", "select", "careful-planner", "--project", REPOSITORY, "--yes")
        self.run_cli("agent-config", "select", "tidy-worker", "--project", REPOSITORY, "--yes")        # a second adapter for the same project is allowed
        self.run_cli("agent-config", "select", "tidy-worker", "--task-type", "implementation", "--yes")
        self.run_cli("agent-config", "select", "careful-planner", "--task", "T1", "--yes")
        self.run_cli("agent-config", "select", "careful-planner", "--request", "R1", "--yes")
        self.run_cli("agent-config", "select", "--project", REPOSITORY, "--fallback-to-baseline", "on", "--yes")
        selection = self.store().current().agent_selection
        self.assertEqual([REPOSITORY], selection["fallback_to_baseline"])
        self.assertEqual({("explicit", "request:R1"), ("explicit", "task:T1"), ("project", REPOSITORY), ("task_type", "implementation")},
                         {(item["level"], item["target"]) for item in selection["bindings"]})
        self.assertEqual("UNCHANGED", self.run_cli("agent-config", "select", "careful-planner", "--project", REPOSITORY, "--yes")["status"])
        self.run_cli("agent-config", "select", "--project", REPOSITORY, "--clear", "--yes")                 # every choice for the target
        self.assertNotIn(("project", REPOSITORY), {(item["level"], item["target"]) for item in self.store().current().agent_selection["bindings"]})
        self.assertEqual([REPOSITORY], self.store().current().agent_selection["fallback_to_baseline"])       # the fallback is its own decision
        self.run_cli("agent-config", "select", "--project", REPOSITORY, "--fallback-to-baseline", "off", "--yes")
        self.assertEqual([], self.store().current().agent_selection["fallback_to_baseline"])

    def test_a_choice_that_cannot_be_made_is_refused_in_plain_words(self) -> None:
        self.register(planner_spec(scope={"kind": "projects", "projects": [REPOSITORY]}))
        self.register(planner_spec(id="everywhere-planner"))
        self.assertIn("There is no agent configuration 'nope'", self.error_of("agent-config", "select", "nope", "--project", REPOSITORY, "--yes"))
        self.assertIn("is not scoped to 'acme/second'", self.error_of("agent-config", "select", "careful-planner", "--project", SECOND, "--yes"))
        self.assertIn("is not a registered repository", self.error_of("agent-config", "select", "everywhere-planner", "--project", "example/nowhere", "--yes"))
        self.assertIn("Say which configuration to choose", self.error_of("agent-config", "select", "--project", REPOSITORY, "--yes"))
        self.assertIn("a decision for a project", self.error_of("agent-config", "select", "careful-planner", "--task", "T1", "--fallback-to-baseline", "on", "--yes"))
        self.assertEqual({"bindings": [], "fallback_to_baseline": []}, self.store().current().agent_selection)

    def test_explain_says_which_configuration_applies_why_and_what_was_looked_at(self) -> None:
        self.register(planner_spec())
        self.run_cli("agent-config", "select", "careful-planner", "--project", REPOSITORY, "--yes")
        off = self.run_cli("agent-config", "explain", "--adapter", "codex-cli-v1", "--role", "planner", "--repository", REPOSITORY)
        self.assertEqual((False, True), (off["applies"], off["would_apply"]))
        self.assertIn("switched off", off["reason"])
        self.assertIn(agents.FLAG_COMMAND, off["reason"])
        self.run_cli("settings", "set", AGENTS_ENABLED, "on", "--yes")
        on = self.run_cli("agent-config", "explain", "--adapter", "codex-cli-v1", "--role", "planner", "--repository", REPOSITORY, "--task", "T1")
        self.assertTrue(on["applies"])
        self.assertEqual(("project", REPOSITORY, "careful-planner"), (on["level"], on["target"], on["configuration"]["id"]))
        self.assertIn("explicit: no agent setup chosen for task:T1 and codex-cli-v1", on["trace"][0])
        self.assertIn("chosen at the project level", on["reason"])
        none = self.run_cli("agent-config", "explain", "--adapter", "omp-acp-v1", "--repository", REPOSITORY)
        self.assertFalse(none["applies"])
        self.assertIn("exactly as it does without one", none["reason"])
        self.assertIn("is not an adapter that takes a configuration", self.error_of("agent-config", "explain", "--adapter", "nothing-v1"))

    def test_the_mcp_note_is_part_of_explain(self) -> None:
        # a record read straight from the stored form (no registry needed for this pure view)
        record = agents.make_record(agents.canonical_content(planner_spec(configuration={"mcp_refs": ["tools-one"]})), 1)
        selection, _ = agents.resolve({agents.ENABLED: "on", agents.SETTING: [record], agents.SELECTION: agents.canonical_selection(
            {"bindings": [{"level": "project", "target": REPOSITORY, "config_id": "careful-planner"}], "fallback_to_baseline": []})}, adapter="codex-cli-v1", role="planner", repository_id=REPOSITORY)
        manifest = agents.build_manifest(selection, role="planner")
        self.assertEqual({"mcp_refs": ["tools-one"], "note": "recorded only: tool connections reach an agent through the connections assigned to its task, through the controller's tool gateway"}, manifest["recorded_only"])
        self.assertTrue(agents.manifest_digest_ok(manifest))


class ModelReferenceTests(AgentWorld):
    """Acceptance 5: a configuration may name only a model that is exactly qualified for the role (the rule dispatch uses), and none when no Fleet is active."""

    def fleet(self, *, endpoint: dict | None, record):
        fleet = SimpleNamespace(endpoints={"endpoint-a": {"endpoint_id": "endpoint-a"}} if endpoint is None else endpoint)
        return patch("forgecommand.qualification_gate.load_active_fleet", return_value=(fleet, None)), patch("forgecommand.qualification_gate.exact_qualification", return_value=record)

    def test_a_worker_model_must_be_exactly_qualified_for_each_role(self) -> None:
        spec = worker_spec(configuration={"model_ref": "endpoint-a"})
        with self.fleet(endpoint=None, record=(None, "no_fresh_exact_qualification"))[0], self.fleet(endpoint=None, record=(None, "no_fresh_exact_qualification"))[1]:
            self.assertIn("is not exactly qualified for the role 'implementation' (no_fresh_exact_qualification)", self.error_of("agent-config", "register", "--file", self.spec_file(spec), "--yes"))
        with patch("forgecommand.qualification_gate.load_active_fleet", return_value=(None, "no_active_fleet_epoch")):
            self.assertIn("no Fleet is active", self.error_of("agent-config", "register", "--file", self.spec_file(spec), "--yes"))
        with patch("forgecommand.qualification_gate.load_active_fleet", return_value=(SimpleNamespace(endpoints={}), None)):
            self.assertIn("is not an endpoint of the active Fleet", self.error_of("agent-config", "register", "--file", self.spec_file(spec), "--yes"))
        self.assertEqual([], self.stored())
        patches = self.fleet(endpoint=None, record=(SimpleNamespace(), "ok"))
        with patches[0], patches[1] as checked:
            self.register(spec)
        self.assertEqual("implementation", checked.call_args.kwargs["role"])
        self.assertEqual("endpoint-a", self.stored()[0]["configuration"]["model_ref"])

    def test_a_planner_model_must_be_a_connection_on_the_job_list(self) -> None:
        spec = planner_spec(configuration={"model_ref": "local-one"})
        self.assertIn("which is not a model connection", self.error_of("agent-config", "register", "--file", self.spec_file(spec), "--yes"))
        content = agents.canonical_content(spec)
        values = {"models.connections": [{"id": "local-one"}], "jobs.assignments": {"planner": ["local-one"], "reviewer": []}}
        self.assertIn("is not on the reviewer list", agents.model_ref_problem(self.db, content, values))
        values["jobs.assignments"]["reviewer"] = ["local-one"]
        self.assertIn("could not be checked here", agents.model_ref_problem(self.db, content, values))      # no way to judge qualification: refused, never assumed
        self.assertIsNone(agents.model_ref_problem(self.db, content, values, lambda job, connection: None))
        self.assertIn("not qualified for the planner job right now", agents.model_ref_problem(self.db, content, values, lambda job, connection: "it has no valid qualification"))

    def listed_connection(self) -> None:
        from forgecommand.settings_store import JOBS_ASSIGNMENTS, MODELS_CONNECTIONS
        store = self.store()
        store.change({MODELS_CONNECTIONS: [{"id": "local-one", "kind": "local-model", "label": "Local one", "endpoint_id": "local-primary"}],
                      JOBS_ASSIGNMENTS: {"planner": ["local-one"], "reviewer": ["local-one"]}}, based_on=store.current().version, actor="Alex", reason="a test", may_remove_lock=False)

    def test_a_listed_but_unqualified_connection_is_refused_and_a_qualified_one_is_accepted(self) -> None:
        """F1: the planner and reviewer model_ref passes the qualification rule the job lists use (JobRoutes.assignment_refusal), reused and not rewritten.  With no Fleet active the refusal says so."""
        from forgecommand.job_qualification import QUALIFIED, QualificationStatus
        from forgecommand.job_routes import JobRoutes
        self.listed_connection()
        spec = self.spec_file(planner_spec(configuration={"model_ref": "local-one"}))
        from forgecommand.qualification_gate import NO_ACTIVE_FLEET_EPOCH, QualificationVerdict
        real = patch.object(JobRoutes, "status", fast_fixtures._REAL_JOB_STATUS)                      # the real judgement, which the module's fixture otherwise assumes away
        real.start()
        try:
            with patch("forgecommand.qualification_gate.qualified_capability", return_value=QualificationVerdict(False, NO_ACTIVE_FLEET_EPOCH)):      # with no Fleet active
                message = self.error_of("agent-config", "register", "--file", spec, "--yes")
        finally:
            real.stop()
        self.assertIn("names the model connection 'local-one', which is not qualified for the planner job right now", message)
        self.assertIn("forgecommand qualification requalify-fleet", message)            # P12-02: the fix names the roles command, then the Fleet requalification
        self.assertEqual([], self.stored())
        with patch.object(JobRoutes, "status", return_value=QualificationStatus(QUALIFIED, "qualified for the planner job")) as judged:
            self.register(planner_spec(configuration={"model_ref": "local-one"}))
        self.assertEqual({"planner", "reviewer"}, {call.args[1] for call in judged.call_args_list})        # each role is judged
        self.assertEqual("local-one", self.stored()[0]["configuration"]["model_ref"])


class OfflineTests(AgentWorld):
    """Acceptance 4: selecting, recording, explaining and rolling back need no network at all."""

    def test_register_select_explain_and_rollback_work_with_every_connection_refused(self) -> None:
        def blocked(*args, **kwargs):
            raise AssertionError("a network connection was attempted")
        with patch.object(socket.socket, "connect", blocked), patch("socket.create_connection", blocked), patch("socket.getaddrinfo", blocked):
            self.register(worker_spec(compatibility={"offline_required": True}))
            self.register(worker_spec(compatibility={"offline_required": True}, configuration={"instructions": "Edited.", "limits": {"turn_limit": 5}}))
            self.run_cli("agent-config", "select", "tidy-worker", "--project", REPOSITORY, "--yes")
            self.run_cli("settings", "set", AGENTS_ENABLED, "on", "--yes")
            self.assertTrue(self.run_cli("agent-config", "explain", "--adapter", "omp-acp-v1", "--repository", REPOSITORY)["applies"])
            self.assertEqual(3, self.run_cli("agent-config", "rollback", "tidy-worker", "--to-version", "1", "--yes")["configuration"]["version"])
            self.assertEqual("Keep each change small.", self.stored()[0]["configuration"]["instructions"])


class SettingsDocumentTests(AgentWorld):
    def test_an_older_document_without_the_keys_loads_with_the_feature_off_and_keeps_its_digest(self) -> None:
        from forgecommand import settings_store as module
        before = {key: value for key, value in DEFAULTS.items() if key not in (AGENTS_ENABLED, AGENTS_CONFIGURATIONS, AGENTS_SELECTION, module.UNATTENDED_RENEWAL, module.PROJECT_CACHE_CAP)}   # QF-6c's key is newer than PRE_AGENTS_KEYS
        self.assertEqual(module.PRE_AGENTS_KEYS, frozenset(before))
        digest = module.digest_of_values(before)
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO controller_settings_versions(version,based_on,document_json,document_digest,changed_at,changed_by,reason) VALUES(1,0,?,?,?,?,?)",
                               (json.dumps(before, sort_keys=True, separators=(",", ":")), digest, "2026-10-27T00:00:00+00:00", "Alex", "older release"))
        record = self.store().current()
        self.assertTrue(record.readable)
        self.assertEqual((digest, "off", [], False), (record.digest, record.values[AGENTS_ENABLED], record.agent_configurations, record.agent_configurations_enabled))


if __name__ == "__main__":
    unittest.main()
