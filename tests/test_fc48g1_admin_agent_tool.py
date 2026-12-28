"""FC-48g1: the Admin read answer carries the agent tool state (active / candidate / previous), and intent fleet.requalify takes an optional agent_tool_candidates."""
from __future__ import annotations

import unittest
from unittest.mock import patch

from forgecommand import doctor, fleet_requalify as fr
from forgecommand.database import CURRENT_SCHEMA_VERSION, read_only_connection
from forgecommand.errors import ConfigurationError
from forgecommand.intents import IntentInvalid, IntentService
from forgecommand.service import _agent_tool_view

from tests.test_fc48f3_candidate import MACHINE, NEW_VERSION, SOURCE_VERSION, CandidateWorld, triple_of
from tests.test_fc48f3_candidate import setUpModule  # noqa: F401  (the module's scratch databases)
from tests.test_fleet_requalify import FLEET

SHA = "ab" * 32


class ViewTests(CandidateWorld):
    def view(self, previous=None) -> dict:
        with read_only_connection(self.controller.settings.database, expected_schema_version=CURRENT_SCHEMA_VERSION, verify_integrity=False) as connection:
            return doctor.agent_tool_view(connection, self.controller.settings, previous)

    def activate_new_tool(self):
        requalifier = self.requalifier()
        started = requalifier.start("local:uid:1000", agent_tool_candidates={"controller": triple_of(NEW_VERSION, self.other_tool().sha256)})
        self.assertEqual(fr.READY_TO_ACTIVATE, started["state"], started.get("message"))
        self.assertEqual(fr.ACTIVATED, requalifier.activate("local:uid:1000", started["job_id"], started["ready"]["plan_digest"])["state"])

    def test_a_qualified_copy_and_a_candidate_source(self) -> None:
        self.activate_new_tool()
        with patch("forgecommand.runtime.acp.agent_tool_identity", return_value=(NEW_VERSION, SHA)):
            view = self.view()
        self.assertNotIn("error", view)
        (active,) = view["active"]
        self.assertEqual((self.store.lookup(active["sha256"]).sha256, True, NEW_VERSION), (active["sha256"], active["copy_intact"], active["version"]))
        self.assertEqual(SHA, view["candidate"]["sha256"])
        self.assertEqual(SHA[:12], view["candidate"]["short_sha256"])
        self.assertEqual(NEW_VERSION, view["candidate"]["version"])
        self.assertEqual("DEGRADED", view["candidate"]["status"])
        self.assertIn("not qualified", view["candidate"]["summary"])
        self.assertTrue(view["candidate"]["next_step"])
        self.assertEqual("forgecommand agent-tool rollback --plan", view["rollback_command"])
        self.assertEqual([], view["previous"])
        self.assertTrue(view["previous_note"])

    def test_a_previous_activation_names_its_tool_and_a_refusal_is_a_plain_note(self) -> None:
        self.activate_new_tool()
        previous = self.controller.fleet_lifecycle.previous_activation(FLEET)
        view = self.view(previous)
        self.assertEqual([{"short_sha256": self.active_tool.sha256[:12], "version": SOURCE_VERSION, "adapter_id": triple_of("", "")["adapter_id"]}], view["previous"])
        self.assertIsNone(view["previous_note"])
        self.assertNotEqual(self.active_tool.sha256[:12], view["active"][0]["short_sha256"])
        # through the service helper: the real lifecycle answers
        self.assertEqual(view["previous"], _agent_tool_view(self.controller)["previous"])
        refused = self.view("Fleet x has been activated only once, so there is no earlier activation.")
        self.assertEqual([], refused["previous"])
        self.assertIn("only once", refused["previous_note"])

    def test_the_service_helper_says_there_is_no_earlier_activation_in_words(self) -> None:
        view = _agent_tool_view(self.controller)
        self.assertEqual([], view["previous"])
        self.assertIn("once", view["previous_note"])

    def test_a_failure_is_a_plain_error_with_empty_lists(self) -> None:
        with patch.object(doctor, "agent_tool_report", side_effect=RuntimeError("boom")):
            view = self.view()
        self.assertIn("nothing is claimed", view["error"])
        self.assertNotIn("boom", view["error"])
        self.assertEqual(([], [], None), (view["active"], view["previous"], view["candidate"]))
        self.assertEqual("forgecommand agent-tool rollback --plan", view["rollback_command"])
        self.assertIn("error", doctor.agent_tool_view(None, None))
        with patch.object(self.controller.fleet_lifecycle.__class__, "active_activation", side_effect=ConfigurationError("x")):
            self.assertIn("error", _agent_tool_view(self.controller))


class IntentParameterTests(CandidateWorld):
    def check(self, value) -> None:
        IntentService(self.controller.db, root=self.root)._v_requalify(FLEET, {"agent_tool_candidates": value})

    def test_source_and_a_triple_are_accepted(self) -> None:
        self.check({"controller": "source"})
        self.check({MACHINE: triple_of(NEW_VERSION, SHA), "controller": "source"})
        self.check({f"m{n}": "source" for n in range(16)})

    def test_bad_values_are_refused_in_plain_words(self) -> None:
        bad_triple = {**triple_of(NEW_VERSION, SHA), "sha256": "XYZ"}
        for value in ("source", [], {}, {"bad key!": "source"}, {"../x": "source"}, {"m": "binary"}, {"m": bad_triple}, {"m": {**triple_of(NEW_VERSION, SHA), "adapter_id": "other"}},
                      {"m": {**triple_of(NEW_VERSION, SHA), "path": "/x"}}, {f"m{n}": "source" for n in range(17)}, {1: "source"}):
            with self.subTest(value=str(value)[:40]), self.assertRaises(IntentInvalid) as caught:
                self.check(value)
            self.assertTrue(str(caught.exception))

    def test_other_params_are_still_refused_and_the_plain_intent_still_validates(self) -> None:
        service = IntentService(self.controller.db, root=self.root)
        service._v_requalify(FLEET, {})
        with self.assertRaises(IntentInvalid):
            service._v_requalify(FLEET, {"other": 1})

    def test_the_candidate_reaches_start_and_a_plain_start_passes_none(self) -> None:
        service = IntentService(self.controller.db, root=self.root)
        seen: list[dict] = []

        class Spy:
            def start(self, principal_id, **kwargs):
                seen.append(kwargs)
                return {}
        service._requalifier_cache = Spy()
        principal = type("P", (), {"principal_id": "local:uid:1000"})()
        service._x_requalify(principal, FLEET, {})
        service._x_requalify(principal, FLEET, {"agent_tool_candidates": {"controller": "source"}})
        self.assertEqual([{"fleet_id": FLEET}, {"fleet_id": FLEET, "agent_tool_candidates": {"controller": "source"}}], seen)


if __name__ == "__main__":
    unittest.main()
