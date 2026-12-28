"""FC-AGENT-CONFIG-UI (row 11r): the Admin page's Agent setup card reads the choices of agent configurations and changes them with the command line's plan and the settings store's change.

Four intents, ``admin.agent_setup.select``, ``.rollback``, ``.register`` and ``.switch``, administrator only, bound to the preview's digest.  Scratch databases, no network, no live controller.
"""
from __future__ import annotations

import json
import unittest
from typing import Any
from unittest.mock import patch

from forgecommand import agent_config_cli as agent_cli
from forgecommand import agent_configurations as agents
from forgecommand.settings_store import AGENTS_ENABLED, SettingsStore, unreadable_record
from tests import fast_fixtures
from tests.admin_world import AdminWorld

SELECT = "admin.agent_setup.select"
ROLLBACK = "admin.agent_setup.rollback"
REGISTER = "admin.agent_setup.register"
SWITCH = "admin.agent_setup.switch"
TARGET = agents.ENABLED
PLANNER = {"id": "careful-planner", "description": "Plan in small steps", "adapter": "planner-reviewer", "configuration": {"instructions": "Prefer small, reviewable steps."}}
WORKER = {"id": "tidy-worker", "description": "Keep changes small", "adapter": "worker", "configuration": {"instructions": "Keep each change small."}}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class AgentSetupFromTheAdminPage(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        self.store: SettingsStore = self.service.admin.settings
        self.assertEqual(200, self.start_session()[0])
        self.project = self.service.admin._projects()[0]

    # ---- helpers
    def register(self, spec: dict[str, Any]) -> dict[str, Any]:
        planned = agent_cli.plan_register(self.store, spec)
        current = self.store.current()
        self.store.change(planned["updates"], based_on=current.version, actor="test", reason="register", may_remove_lock=False)
        return planned["record"]

    def switch(self, value: str) -> None:
        self.store.change({AGENTS_ENABLED: value}, based_on=self.store.current().version, actor="test", reason="switch", may_remove_lock=False)

    def setup_view(self, device: str = "alex-phone") -> dict[str, Any]:
        status, body = self.overview(device)
        self.assertEqual(200, status, body)
        return body["agent_setup"]

    def preview_of(self, intent: str, target: str, params: dict[str, Any], device: str = "alex-phone") -> dict[str, Any]:
        status, shown = self.preview(device, intent, target, params)
        self.assertEqual(200, status, shown)
        return shown

    def confirm(self, intent: str, target: str, params: dict[str, Any], shown: dict[str, Any], idem: str, device: str = "alex-phone") -> tuple[int, dict[str, Any]]:
        bound = {**params, "plan_digest": shown["preview"].get("plan_digest")} if shown["preview"].get("plan_digest") else params
        envelope = self.service.new_envelope(intent, target, bound, idempotency_key=idem, precondition_digest=shown["precondition_digest"])
        status, _headers, body = self.post(envelope, self.people[device])
        return status, body

    def apply_ok(self, intent: str, target: str, params: dict[str, Any], idem: str) -> dict[str, Any]:
        shown = self.preview_of(intent, target, params)
        self.assertIsNone(shown["preview"]["blocked"], shown)
        status, body = self.confirm(intent, target, params, shown, idem)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        return body

    def audit_rows(self) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT * FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED' ORDER BY rowid")
        return [{"actor": row["actor"], "details": json.loads(row["details_json"])} for row in rows]

    # ---- the overview
    def test_the_overview_is_off_by_default_and_names_the_way_to_switch_on(self) -> None:
        self.register(PLANNER)
        view = self.setup_view()
        self.assertEqual((True, False), (view["readable"], view["enabled"]))
        self.assertNotIn("switch_command", view)        # the page switches it itself (POSTM2-P12-08c)
        self.assertEqual(["careful-planner"], [item["id"] for item in view["configurations"]])
        self.assertEqual([1], view["configurations"][0]["versions"])
        self.assertFalse(any(row["applies"] for row in view["in_effect"]))       # mutant: a switched-off feature shown as applied

    def test_the_overview_says_what_applies_for_each_project_and_task_type(self) -> None:
        self.register(PLANNER)
        self.register(WORKER)
        self.switch("on")
        self.apply_ok(SELECT, self.project, {"level": "project", "config_id": "careful-planner"}, "a1")
        self.apply_ok(SELECT, "implementation", {"level": "task_type", "config_id": "tidy-worker"}, "a2")
        view = self.setup_view()
        self.assertTrue(view["enabled"])
        mine = [row for row in view["in_effect"] if row["project"] == self.project]
        planner = next(row for row in mine if row["who"] == "planner and reviewer")
        self.assertEqual(({"id": "careful-planner", "version": 1}, "project", True), (planner["configuration"], planner["level"], planner["applies"]))
        worker = next(row for row in mine if row["who"] == "worker" and row["task_type"] is None)
        self.assertIsNone(worker["configuration"])
        self.assertIn("without one", worker["reason"])
        typed = next(row for row in mine if row["task_type"] == "implementation")
        self.assertEqual(({"id": "tidy-worker", "version": 1}, "task_type"), (typed["configuration"], typed["level"]))
        self.assertEqual(["implementation"], view["task_types"])
        self.assertEqual(2, len(view["choices"]["bindings"]))

    def test_unreadable_settings_give_one_plain_line_and_nothing_else(self) -> None:
        with patch.object(self.service.admin.settings, "current", side_effect=RuntimeError("the record is damaged")):
            view = self.service.admin.agent_setup_overview()
        self.assertEqual({"readable", "enabled", "problem"}, set(view))
        self.assertFalse(view["enabled"])
        self.assertIn("Nothing was changed", view["problem"])

    def test_a_record_that_fails_its_check_is_shown_unreadable(self) -> None:
        self.register(PLANNER)
        with patch.object(self.store, "current", return_value=unreadable_record("the stored settings do not match their digest")):
            view = self.service.admin.agent_setup_overview()
            shown = self.preview_of(SELECT, self.project, {"level": "project", "config_id": "careful-planner"})
        self.assertEqual({"readable", "enabled", "problem"}, set(view))
        self.assertEqual((False, False), (view["readable"], view["enabled"]))
        self.assertIn("cannot be read", shown["preview"]["blocked"])

    def test_a_member_reads_no_agent_setup(self) -> None:
        status, body = self.overview("team-phone")
        self.assertNotEqual(200, status, body)

    # ---- choose, clear, the baseline fallback
    def test_select_clear_and_fallback_change_the_settings_with_an_audit_row_and_the_actor(self) -> None:
        self.register(PLANNER)
        before = self.store.current().version
        self.apply_ok(SELECT, self.project, {"level": "project", "config_id": "careful-planner", "reason": "try it"}, "s1")
        record = self.store.current()
        self.assertEqual(before + 1, record.version)
        self.assertEqual([{"level": "project", "target": self.project, "config_id": "careful-planner"}], record.agent_selection["bindings"])
        row = self.audit_rows()[-1]
        self.assertEqual({"action": "select"}, row["details"]["agent_configuration"])
        self.assertNotEqual("test", row["actor"])                                                # (the administrator's principal, never a placeholder)
        self.assertEqual(self.principal("alex-phone").principal_id, row["actor"])
        self.assertEqual("try it", self.db.query("SELECT reason FROM controller_settings_versions ORDER BY version DESC LIMIT 1")[0][0])
        self.apply_ok(SELECT, self.project, {"level": "project", "fallback": "on"}, "s2")
        self.assertEqual([self.project], self.store.current().agent_selection["fallback_to_baseline"])
        self.assertEqual([self.project], self.setup_view()["choices"]["fallback_to_baseline"])
        self.apply_ok(SELECT, self.project, {"level": "project", "config_id": "careful-planner", "clear": True}, "s3")
        self.assertEqual([], self.store.current().agent_selection["bindings"])
        self.assertEqual(self.principal("alex-phone").principal_id, self.audit_rows()[-1]["actor"])

    def test_a_choice_that_changes_nothing_is_blocked_in_plain_words(self) -> None:
        self.register(PLANNER)
        self.apply_ok(SELECT, self.project, {"level": "project", "config_id": "careful-planner"}, "n1")
        version = self.store.current().version
        shown = self.preview_of(SELECT, self.project, {"level": "project", "config_id": "careful-planner"})
        self.assertIn("nothing", shown["preview"]["blocked"].lower())
        status, body = self.confirm(SELECT, self.project, {"level": "project", "config_id": "careful-planner"}, shown, "n2")
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(version, self.store.current().version)

    def test_the_preview_and_the_result_say_agent_setup_never_profile(self) -> None:
        self.register(PLANNER)
        params = {"level": "project", "config_id": "careful-planner"}
        shown = self.preview_of(SELECT, self.project, params)
        words = " ".join(shown["preview"]["changes"]).lower()
        self.assertIn("agent setup", words)
        self.assertNotIn("agent configuration", words)
        self.assertNotIn("profile", words + shown["preview"]["title"].lower())
        status, body = self.confirm(SELECT, self.project, params, shown, "w1")
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual("Agent setup changed.", body["result"]["words"])

    def test_the_command_lines_own_refusals_are_shown(self) -> None:
        shown = self.preview_of(SELECT, self.project, {"level": "project", "config_id": "no-such-setup"})
        self.assertIn("There is no agent setup 'no-such-setup'", shown["preview"]["blocked"])
        self.register(PLANNER)
        shown = self.preview_of(SELECT, "implementation", {"level": "task_type", "fallback": "on"})
        self.assertIn("decision for a project", shown["preview"]["blocked"])

    def test_the_pages_refusals_say_agent_setup_where_the_command_line_says_configuration(self) -> None:
        shown = self.preview_of(SELECT, self.project, {"level": "project", "config_id": "no-such-setup"})
        self.assertIn("There is no agent setup 'no-such-setup'", shown["preview"]["blocked"])
        self.assertNotIn("configuration", shown["preview"]["blocked"].lower())
        self.register(WORKER)
        for target, params in (("tidy-worker", {"adapter": "planner-reviewer"}), ("fresh", {"adapter": "worker", "remove": ["skills"]})):
            blocked = self.preview_of(REGISTER, target, params)["preview"]["blocked"]
            self.assertNotIn("configuration", blocked.lower(), blocked)
        self.assertIn("and an agent setup cannot change its adapter", self.preview_of(REGISTER, "tidy-worker", {"adapter": "planner-reviewer"})["preview"]["blocked"])
        status, body = self.preview("alex-phone", ROLLBACK, "careful-planner", {})
        self.assertEqual(400, status)
        self.assertNotIn("configuration", str(body).lower())
        status, body = self.preview("alex-phone", SELECT, self.project, {"level": "project", "config_id": "BAD ID"})
        self.assertEqual(400, status)
        self.assertNotIn("configuration", str(body).lower())

    def test_the_parameters_are_checked_and_only_project_and_task_type_levels_are_offered(self) -> None:
        self.register(PLANNER)
        for bad in ({"level": "explicit", "config_id": "careful-planner"}, {"level": "task", "config_id": "careful-planner"}, {"config_id": "careful-planner"},
                    {"level": "project", "config_id": "careful-planner", "fallback": "maybe"}, {"level": "project", "config_id": "careful-planner", "clear": "yes"},
                    {"level": "project", "config_id": "careful-planner", "reason": "x" * 201}, {"level": "project", "config_id": "careful-planner", "plan_digest": "abc"},
                    {"level": "project", "config_id": "careful-planner", "extra": 1}):
            with self.subTest(bad=bad):
                self.assertEqual(400, self.preview("alex-phone", SELECT, self.project, bad)[0])
        self.assertEqual(400, self.preview("alex-phone", SELECT, "task:T1", {"level": "task_type", "config_id": "careful-planner"})[0])
        self.assertEqual([], self.store.current().agent_selection["bindings"])

    # ---- digest and who
    def test_a_stale_plan_digest_is_refused_and_nothing_is_written(self) -> None:
        self.register(PLANNER)
        params = {"level": "project", "config_id": "careful-planner"}
        shown = self.preview_of(SELECT, self.project, params)
        stale = {"preview": {"plan_digest": "f" * 64}, "precondition_digest": shown["precondition_digest"]}
        version = self.store.current().version
        status, body = self.confirm(SELECT, self.project, params, stale, "d1")
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)        # mutant: plan_digest is not compared
        self.assertEqual(version, self.store.current().version)

    def test_a_confirm_without_the_plan_digest_is_refused(self) -> None:
        self.register(PLANNER)
        params = {"level": "project", "config_id": "careful-planner"}
        shown = self.preview_of(SELECT, self.project, params)
        status, body = self.confirm(SELECT, self.project, params, {"preview": {}, "precondition_digest": shown["precondition_digest"]}, "d2")
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertIn("plan_digest is required", json.dumps(body))

    def test_settings_that_changed_after_the_preview_make_the_digest_stale(self) -> None:
        self.register(PLANNER)
        self.register(WORKER)
        params = {"level": "project", "config_id": "careful-planner"}
        shown = self.preview_of(SELECT, self.project, params)
        self.switch("on")                                                                     # another change lands between the preview and the confirm
        status, body = self.confirm(SELECT, self.project, params, shown, "d3")
        self.assertNotEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual([], self.store.current().agent_selection["bindings"])

    def test_a_member_and_no_principal_are_refused(self) -> None:
        self.register(PLANNER)
        params = {"level": "project", "config_id": "careful-planner"}
        shown = self.preview_of(SELECT, self.project, params)
        self.assertEqual(403, self.preview("team-phone", SELECT, self.project, params)[0])       # mutant: the intent is left out of the administrator list
        self.assertEqual(403, self.preview("team-phone", ROLLBACK, "careful-planner", {"to_version": 1})[0])
        status, _body = self.confirm(SELECT, self.project, params, shown, "m1", "team-phone")
        self.assertEqual(403, status)
        envelope = self.service.new_envelope(SELECT, self.project, params, idempotency_key="m2", precondition_digest=shown["precondition_digest"])
        self.assertIn(self.post(envelope, None)[0], (401, 403))
        self.assertEqual([], self.store.current().agent_selection["bindings"])

    def test_a_confirm_that_was_not_prepared_for_these_parameters_is_refused(self) -> None:
        self.register(PLANNER)
        with patch.object(self.service.admin, "_prepare_agent_select", lambda *_args: None):
            with self.assertRaises(Exception) as caught:
                self.service.admin._x_agent_select(self.principal("alex-phone"), self.project, {"level": "project", "config_id": "careful-planner", "plan_digest": "a" * 64})
        self.assertIn("make a new preview", str(caught.exception).lower())

    # ---- rollback
    def test_rollback_writes_an_earlier_version_as_a_new_one(self) -> None:
        self.register(PLANNER)
        self.register({**PLANNER, "configuration": {"instructions": "A different instruction."}})
        self.assertEqual(2, self.setup_view()["configurations"][0]["version"])
        self.assertEqual([2, 1], self.setup_view()["configurations"][0]["versions"])
        self.apply_ok(ROLLBACK, "careful-planner", {"to_version": 1, "reason": "back"}, "r1")
        current = agents.by_id(self.store.current().agent_configurations)["careful-planner"]
        self.assertEqual((3, "Prefer small, reviewable steps."), (current["version"], current["configuration"]["instructions"]))
        extra = self.audit_rows()[-1]["details"]["agent_configuration"]
        self.assertEqual(("rollback", "careful-planner", 3), (extra["action"], extra["id"], extra["version"]))
        self.assertEqual(self.principal("alex-phone").principal_id, self.audit_rows()[-1]["actor"])

    def test_rollback_refusals_use_the_command_lines_words(self) -> None:
        self.register(PLANNER)
        self.assertIn("is not in the stored history", self.preview_of(ROLLBACK, "careful-planner", {"to_version": 7})["preview"]["blocked"])
        self.assertIn("There is no agent setup 'ghost'", self.preview_of(ROLLBACK, "ghost", {"to_version": 1})["preview"]["blocked"])
        self.assertIn("nothing", self.preview_of(ROLLBACK, "careful-planner", {"to_version": 1})["preview"]["blocked"].lower())     # the same content: nothing would change
        for bad in ({"to_version": 0}, {"to_version": "1"}, {"to_version": True}, {}):
            with self.subTest(bad=bad):
                self.assertEqual(400, self.preview("alex-phone", ROLLBACK, "careful-planner", bad)[0])

    def test_no_new_authority_the_lock_cannot_be_removed_from_here(self) -> None:
        self.register(PLANNER)
        calls: list[bool] = []
        real = self.store.change

        def spy(*args: Any, **kwargs: Any) -> Any:
            calls.append(kwargs.get("may_remove_lock"))
            return real(*args, **kwargs)
        with patch.object(self.store, "change", spy):
            self.apply_ok(SELECT, self.project, {"level": "project", "config_id": "careful-planner"}, "l1")
        self.assertEqual([False], calls)

    # ---- register (POSTM2-P12-08b, ECO-D-073)
    def test_register_a_new_id_previews_without_the_instructions_text_and_stores_version_one(self) -> None:
        text = "Secret-looking instruction text that must not be echoed."
        params = {"adapter": "worker", "description": "Keep changes small", "instructions": text, "runtime_limit": 600, "reason": "first"}
        shown = self.preview_of(REGISTER, "new-worker", params)
        self.assertIsNone(shown["preview"]["blocked"], shown)
        self.assertEqual("Register the agent setup new-worker", shown["preview"]["title"])
        self.assertNotIn(text, json.dumps(shown))
        self.assertTrue(any("instructions: " in line and "characters" in line for line in shown["preview"]["changes"]), shown)
        self.assertEqual("Agent setup new-worker, version 1, adapter omp-acp-v1", shown["preview"]["changes"][0])
        before = self.store.current().version
        body = self.apply_ok(REGISTER, "new-worker", params, "g1")
        self.assertIn("Registered new-worker version 1. It is not used until", body["result"]["words"])
        self.assertEqual(before + 1, self.store.current().version)
        stored = agents.by_id(self.store.current().agent_configurations)["new-worker"]
        self.assertEqual((1, text, {"runtime_limit_seconds": 600}), (stored["version"], stored["configuration"]["instructions"], stored["configuration"]["limits"]))
        row = self.audit_rows()[-1]
        self.assertEqual(self.principal("alex-phone").principal_id, row["actor"])
        extra = row["details"]["agent_configuration"]
        self.assertEqual(("register", "new-worker", 1), (extra["action"], extra["id"], extra["version"]))

    def test_register_a_next_version_keeps_left_out_fields_and_remove_drops_one(self) -> None:
        self.register({**WORKER, "configuration": {"instructions": "Keep each change small.", "limits": {"turn_limit": 9}}})
        shown = self.preview_of(REGISTER, "tidy-worker", {"description": "New words"})
        self.assertEqual("Register version 2 of the agent setup tidy-worker", shown["preview"]["title"])
        self.apply_ok(REGISTER, "tidy-worker", {"description": "New words"}, "n1")
        stored = agents.by_id(self.store.current().agent_configurations)["tidy-worker"]
        self.assertEqual((2, "New words", "Keep each change small.", {"turn_limit": 9}), (stored["version"], stored["description"], stored["configuration"]["instructions"], stored["configuration"]["limits"]))
        self.apply_ok(REGISTER, "tidy-worker", {"remove": ["limits"]}, "n2")
        stored = agents.by_id(self.store.current().agent_configurations)["tidy-worker"]
        self.assertEqual((3, False), (stored["version"], "limits" in stored["configuration"]))

    def test_register_refusals_are_the_command_lines_words_and_store_nothing(self) -> None:
        self.register(WORKER)
        version = self.store.current().version
        cases = [("tidy-worker", {"adapter": "planner-reviewer"}, "cannot change its adapter"), ("fresh", {}, "say what it is for"),
                 ("fresh", {"adapter": "worker", "remove": ["skills"]}, "not registered yet"), ("tidy-worker", {"skills": ["a"], "remove": ["skills"]}, "contradict each other"),
                 ("fresh", {"adapter": "worker", "turn_limit": 0}, ""), ("fresh", {"adapter": "planner-reviewer", "turn_limit": 5}, "")]
        for target, params, words in cases:
            with self.subTest(target=target, params=list(params)):
                blocked = self.preview_of(REGISTER, target, params)["preview"]["blocked"]
                self.assertTrue(blocked, params)
                self.assertIn(words, blocked)
        for bad in ({"unknown": 1}, {"skills": "a"}, {"runtime_limit": "5"}, {"runtime_limit": True}, {"offline_required": False}, {"instructions": 5}, {"plan_digest": "nope"}, {"reason": "a\nb"}):
            with self.subTest(bad=bad):
                self.assertEqual(400, self.preview("alex-phone", REGISTER, "tidy-worker", bad)[0])
        planned = self.service.admin._agent_plan("register", "fresh", {"adapter": "worker", "instructions": "x" * (agents.MAX_INSTRUCTIONS_CHARS + 1)})  # noqa: SLF001 - too long for the page's preview address, so asked of the service directly
        self.assertIn("4,000", planned["problem"] or "")
        self.assertEqual(version, self.store.current().version)

    def test_registering_a_17th_configuration_is_refused(self) -> None:
        for number in range(agents.MAX_CONFIGURATIONS):
            self.register({**WORKER, "id": f"w{number}"})
        blocked = self.preview_of(REGISTER, "one-too-many", {"adapter": "worker", "instructions": "One."})["preview"]["blocked"]
        self.assertIn(f"already {agents.MAX_CONFIGURATIONS}", blocked)

    def test_registering_the_same_content_again_is_blocked_and_the_confirm_refused(self) -> None:
        self.register(WORKER)
        params = {"description": WORKER["description"]}
        shown = self.preview_of(REGISTER, "tidy-worker", params)
        self.assertIn("already the current values", shown["preview"]["blocked"])
        version = self.store.current().version
        status, _body = self.confirm(REGISTER, "tidy-worker", params, shown, "u1")
        self.assertNotEqual(200, status)
        self.assertEqual(version, self.store.current().version)

    def test_register_with_settings_changed_after_the_preview_is_stale_and_stores_nothing(self) -> None:
        params = {"adapter": "worker", "instructions": "One."}
        shown = self.preview_of(REGISTER, "late", params)
        self.register(PLANNER)                                                   # the settings change between the preview and the confirm
        version = self.store.current().version
        status, body = self.confirm(REGISTER, "late", params, shown, "t1")
        self.assertNotEqual(200, status, body)
        self.assertEqual(version, self.store.current().version)
        self.assertNotIn("late", agents.by_id(self.store.current().agent_configurations))

    def test_register_is_for_administrators_only_and_needs_the_digest(self) -> None:
        params = {"adapter": "worker"}
        shown = self.preview_of(REGISTER, "who", params)
        self.assertEqual(403, self.preview("team-phone", REGISTER, "who", params)[0])
        self.assertEqual(403, self.confirm(REGISTER, "who", params, shown, "a1", "team-phone")[0])
        envelope = self.service.new_envelope(REGISTER, "who", params, idempotency_key="a2", precondition_digest=shown["precondition_digest"])     # no plan_digest
        status, body = self.post(envelope, self.people["alex-phone"])[0::2]
        self.assertNotEqual(200, status, body)
        self.assertNotIn("who", agents.by_id(self.store.current().agent_configurations))

    # ---- the preview by POST (POSTM2-P12-08d)
    def test_the_post_preview_equals_the_get_preview_for_small_params(self) -> None:
        params = {"adapter": "worker", "description": "Keep changes small", "instructions": "Short words.", "runtime_limit": 600}
        got = self.preview_of(REGISTER, "post-twin", params)
        status, posted = self.preview_by_post("alex-phone", REGISTER, "post-twin", params)
        self.assertEqual((200, got), (status, posted))
        self.assertEqual(got, self.preview_by_post("alex-phone", REGISTER, "post-twin", params)[1])
        status, bare = self.preview_by_post("alex-phone", REGISTER, "post-twin")      # params left out mean {}
        self.assertEqual((200, self.preview_of(REGISTER, "post-twin", {})), (status, bare))
        status, other = self.preview_by_post("alex-phone", "admin.session.start", "session", {})      # the same admin intents as the GET form
        self.assertEqual((200, self.preview_of("admin.session.start", "session", {})), (status, other))

    def test_four_thousand_characters_of_instructions_preview_by_post_though_not_by_get(self) -> None:
        for name, text, stored in (("plain", "a" * 4000, True), ("lines", (("word " * 7 + "\n") * 112)[:4000], True), ("accented", "é" * 2900, True),
                                   ("accented 4,000", "é" * 4000, False), ("three-byte 4,000", "漢" * 4000, False)):
            with self.subTest(name):
                params = {"adapter": "worker", "instructions": text}
                status, shown = self.preview_by_post("alex-phone", REGISTER, "long-" + name.replace(" ", "-").replace(",", ""), params)
                self.assertEqual(200, status, shown)      # (the page's body reaches the controller whole, however many bytes its characters take)
                if stored:
                    self.assertGreater(len(json.dumps(params, ensure_ascii=False)), 2048)      # (more than the GET form's address takes)
                    self.assertIsNone(shown["preview"]["blocked"], shown)
                    self.assertTrue(any("instructions: " in line and "characters" in line for line in shown["preview"]["changes"]), shown)
                else:
                    self.assertIn("6,144", shown["preview"]["blocked"] or "")      # (a record's own size limit, in plain words: 4,000 two- and three-byte characters do not fit a stored record)
                self.assertNotIn(text[:200], json.dumps(shown, ensure_ascii=False))
        self.assertEqual(400, self.preview("alex-phone", REGISTER, "long-gets", {"adapter": "worker", "instructions": "a" * 4000})[0])      # (the GET form still holds params to 2,048 characters)
        status, shown = self.preview_by_post("alex-phone", REGISTER, "long-over", {"adapter": "worker", "instructions": "a" * 4001})
        self.assertEqual(200, status)
        self.assertIn("4,000", shown["preview"]["blocked"] or "")      # the intent's own limit still decides

    def test_the_post_preview_is_refused_in_plain_words_and_changes_nothing(self) -> None:
        kinds = lambda: [row[0] for row in self.db.query("SELECT event_type FROM audit_events WHERE event_type<>'SIGN_IN' ORDER BY rowid")]  # noqa: E731  (a device's first request of a visit is noted as a sign-in, for a GET too)
        version, audits = self.store.current().version, kinds()
        intents_before = self.db.query("SELECT COUNT(*) FROM controller_intents")[0][0]
        params = {"adapter": "worker"}
        self.assertEqual(401, self.preview_by_post(None, REGISTER, "x", params)[0])      # no credential
        self.assertEqual(403, self.preview_by_post("team-phone", REGISTER, "x", params)[0])      # not an administrator
        self.assertEqual(403, self.preview_by_post("alex-reader", REGISTER, "x", params)[0])      # a read-only device
        self.assertEqual(self.preview("alex-laptop", REGISTER, "x", params)[0], self.preview_by_post("alex-laptop", REGISTER, "x", params)[0])      # no admin session on this device: as the GET form
        self.assertEqual(403, self.preview_by_post("alex-laptop", REGISTER, "x", params)[0])
        cases = {"oversize": ({"intent_type": REGISTER, "target": "x", "params": {"adapter": "worker", "instructions": "a" * 17000}}, 413),
                 "unknown key": ({"intent_type": REGISTER, "target": "x", "params": params, "extra": 1}, 400),
                 "no target": ({"intent_type": REGISTER, "params": params}, 400),
                 "no intent": ({"target": "x", "params": params}, 400),
                 "params a list": ({"intent_type": REGISTER, "target": "x", "params": ["a"]}, 400),
                 "type not text": ({"intent_type": 5, "target": "x"}, 400),
                 "not an object": (["a"], 400)}
        for name, (body, expected) in cases.items():
            with self.subTest(name):
                status, reply = self.preview_by_post("alex-phone", None, None, body=body)
                self.assertEqual(expected, status, reply)
                self.assertNotIn("aaaa", json.dumps(reply))      # the params are never echoed
        status, reply = self.preview_by_post("alex-phone", None, None, body=b"{not json")
        self.assertEqual((400, "The request body is not valid JSON."), (status, reply["message"]))
        self.assertEqual(400, self.preview_by_post("alex-phone", REGISTER, "x", params, content_type="text/plain")[0])
        self.assertEqual(400, self.preview_by_post("alex-phone", "admin.no.such", "x", {})[0])
        self.assertEqual((version, audits, intents_before), (self.store.current().version, kinds(), self.db.query("SELECT COUNT(*) FROM controller_intents")[0][0]))
        self.assertNotIn("x", agents.by_id(self.store.current().agent_configurations))

    # ---- the switch (POSTM2-P12-08c)
    def test_switch_on_previews_which_setups_apply_stores_on_and_audits_the_actor(self) -> None:
        self.register(PLANNER)
        self.apply_ok(SELECT, self.project, {"level": "project", "config_id": "careful-planner"}, "w0")
        shown = self.preview_of(SWITCH, TARGET, {"state": "on", "reason": "go"})
        self.assertIsNone(shown["preview"]["blocked"], shown)
        self.assertEqual("Switch agent setup on", shown["preview"]["title"])
        self.assertIn("careful-planner (version 1)", json.dumps(shown["preview"]["changes"]))
        self.assertFalse(self.store.current().agent_configurations_enabled)
        body = self.apply_ok(SWITCH, TARGET, {"state": "on", "reason": "go"}, "w1")
        self.assertIn("Agent setup is now on", body["result"]["words"])
        self.assertTrue(self.store.current().agent_configurations_enabled)
        row = self.audit_rows()[-1]
        self.assertEqual(self.principal("alex-phone").principal_id, row["actor"])
        self.assertEqual(("switch", "on"), (row["details"]["agent_configuration"]["action"], row["details"]["agent_configuration"]["state"]))

    def test_switch_off_says_none_is_applied_and_stores_off(self) -> None:
        self.switch("on")
        shown = self.preview_of(SWITCH, TARGET, {"state": "off"})
        self.assertIn("No agent setup is applied any more", json.dumps(shown["preview"]["changes"]))
        self.apply_ok(SWITCH, TARGET, {"state": "off"}, "w2")
        self.assertFalse(self.store.current().agent_configurations_enabled)
        row = self.audit_rows()[-1]
        self.assertEqual(("switch", "off"), (row["details"]["agent_configuration"]["action"], row["details"]["agent_configuration"]["state"]))

    def test_switch_to_the_same_state_is_blocked_and_the_confirm_refused(self) -> None:
        params = {"state": "off"}
        shown = self.preview_of(SWITCH, TARGET, params)
        self.assertIn("already the current values", shown["preview"]["blocked"])
        version = self.store.current().version
        status, _body = self.confirm(SWITCH, TARGET, params, shown, "w3")
        self.assertNotEqual(200, status)
        self.assertEqual(version, self.store.current().version)

    def test_switch_with_a_stale_digest_or_bad_input_stores_nothing(self) -> None:
        params = {"state": "on"}
        shown = self.preview_of(SWITCH, TARGET, params)
        self.register(PLANNER)                                                   # the settings change between the preview and the confirm
        version = self.store.current().version
        status, body = self.confirm(SWITCH, TARGET, params, shown, "w4")
        self.assertNotEqual(200, status, body)
        for target, bad in ((TARGET, {"state": "maybe"}), (TARGET, {}), (TARGET, {"state": "on", "extra": 1}), ("cloud.connections", {"state": "on"}), (TARGET, {"state": "on", "reason": "a\nb"})):
            self.assertEqual(400, self.preview("alex-phone", SWITCH, target, bad)[0], (target, bad))
        self.assertEqual((version, False), (self.store.current().version, self.store.current().agent_configurations_enabled))

    def test_switch_is_for_administrators_only_and_needs_the_digest(self) -> None:
        params = {"state": "on"}
        shown = self.preview_of(SWITCH, TARGET, params)
        self.assertEqual(403, self.preview("team-phone", SWITCH, TARGET, params)[0])
        self.assertEqual(403, self.confirm(SWITCH, TARGET, params, shown, "w5", "team-phone")[0])
        envelope = self.service.new_envelope(SWITCH, TARGET, params, idempotency_key="w6", precondition_digest=shown["precondition_digest"])     # no plan_digest
        self.assertNotEqual(200, self.post(envelope, self.people["alex-phone"])[0])
        self.assertFalse(self.store.current().agent_configurations_enabled)

    def test_the_overview_no_longer_names_register_as_command_only(self) -> None:
        self.assertNotIn("register", self.setup_view()["command_only"])

    def test_the_command_lines_guided_flags_and_the_pages_fields_build_the_same_spec(self) -> None:
        self.register({**WORKER, "configuration": {"instructions": "Keep each change small.", "limits": {"turn_limit": 9}}})
        import argparse
        args = argparse.Namespace(id="tidy-worker", adapter=None, description="d", instructions_file=None, skill=["a"], model=None, runtime_limit=None, turn_limit=5, context_limit=None, role=None,
                                  offline_required=False, project=["alpha"], remove=["model"])
        from_flags = agent_cli.spec_from_flags(self.store, args)
        from_fields = agent_cli.spec_from_fields(self.store, config_id="tidy-worker", adapter=None, description="d", instructions=None, skills=["a"], model=None, limits={"turn_limit": 5}, roles=None,
                                                 offline_required=False, projects=["alpha"], remove=["model"])
        self.assertEqual(from_flags, from_fields)


if __name__ == "__main__":
    unittest.main()
