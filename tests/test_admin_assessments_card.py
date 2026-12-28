"""PX-1c: the Admin page's "Security assessments" card.

The overview carries the registered assessment connections (the stored key's NAME, never a value); the page sends exactly the three registry intents
(``assessments.add``, ``assessments.change``, ``assessments.remove``) through the same preview and confirmation as the other registry cards and decides nothing
itself (the controller refuses everyone but an administrator session).  These checks read the shipped markup and script, and the overview built from a record.
"""
from __future__ import annotations

import json
import re
import types
import unittest

from forgecommand import capability_views
from tests.test_request_pages import TEMPLATES, parse

SECRET = "sk-example-never-shown-1234567890"
ENTRIES = [
    {"id": "b-conn", "name": "Second", "owner": "alex", "scope": ["project:example-repo"], "url": "https://assess.example.test/api", "auth_key": "assess-key",
     "targets": ["t1", "t2"], "profiles": [{"name": "quick", "config": {"tool_configs": []}}], "status": "enabled"},
    {"id": "a-conn", "name": "First", "owner": "alex", "scope": "deployment", "url": "https://assess.example.test/api", "auth_key": "assess-key",
     "targets": ["t1"], "profiles": [{"name": "deep", "config": {}}], "status": "registered"},
]


def record(readable: bool = True) -> types.SimpleNamespace:
    return types.SimpleNamespace(readable=readable, version=9, problem=None if readable else "unreadable", skills=[], mcp_connections=[], skill_assignments=[],
                                 command_approvals=[], assessment_connections=ENTRIES if readable else [])


class OverviewTests(unittest.TestCase):
    def test_the_overview_lists_the_connections_by_id_with_the_key_name_only(self) -> None:
        view = capability_views.overview(None, record(), assessments=True)
        rows = view["assessment_connections"]
        self.assertEqual(["a-conn", "b-conn"], [row["id"] for row in rows])
        self.assertEqual(9, view["version"])
        first, second = rows
        self.assertEqual({"id", "name", "url", "auth_key", "targets", "profiles", "scope", "status"}, set(first))
        self.assertEqual("assess-key", first["auth_key"])
        self.assertEqual("deployment", first["scope"])
        self.assertEqual(["project:example-repo"], second["scope"])
        self.assertEqual([{"name": "quick", "config": {"tool_configs": []}}], second["profiles"])
        self.assertNotIn(SECRET, json.dumps(view))
        self.assertNotIn("owner", first)

    def test_the_skills_registry_view_does_not_carry_them(self) -> None:
        self.assertNotIn("assessment_connections", capability_views.overview(None, record()))

    def test_unreadable_settings_give_an_empty_list(self) -> None:
        view = capability_views.overview(None, record(False), assessments=True)
        self.assertFalse(view["readable"])
        self.assertEqual([], view["assessment_connections"])


class PageTests(unittest.TestCase):
    def test_the_card_is_static_markup_after_the_skills_card_and_closed(self) -> None:
        html, collector = parse("admin.html")
        ids = {attrs["id"] for _tag, attrs in collector.tags if attrs.get("id")}
        self.assertLessEqual({"card-assessments", "card-assessments-toggle", "card-assessments-body", "card-assessments-summary", "card-assessments-attention", "assessments", "assessments-add"}, ids)
        self.assertRegex(html, r'<div id="card-assessments-body" class="card-body" hidden>')
        self.assertIn(">Add an assessment connection</button>", html)
        self.assertLess(html.index('id="card-capabilities"'), html.index('id="card-assessments"'))
        self.assertLess(html.index('id="card-assessments"'), html.index('id="card-limits"'))
        self.assertIn("Security assessments", collector.headings)

    def test_the_page_sends_the_three_intents_by_preview_and_names_the_card_in_the_models_tab(self) -> None:
        js = (TEMPLATES / "admin.js").read_text(encoding="utf-8")
        self.assertEqual({"assessments.add", "assessments.change", "assessments.remove"}, set(re.findall(r"'(assessments\.[a-z]+)'", js)))
        self.assertIn("'keys','capabilities','assessments','plan-templates','adapters','limits'", js)
        part = js[js.index("/* ---- security assessments (PX-1c)"):js.index("/* ---- end of security assessments")]
        self.assertIn("openAction(", part)                      # the existing confirm sheet (previewApi runs inside it)
        self.assertNotIn("fetch(", part)
        self.assertNotIn("kind:'secret'", part)                # no key value is ever typed
        self.assertIn("based_on:caps.version", part)
        self.assertIn("The profiles are not written as a list", part)
        self.assertIn("The emergency administrator cannot change security assessments", part)
        self.assertIn("none registered", part)


if __name__ == "__main__":
    unittest.main()


class SessionOwnerTests(unittest.TestCase):
    """PX-1c: a connection added through a password sign-in is owned by the account id (as skills and tool connections), not by the session id, which the settings' own secret check refuses."""

    def test_a_password_session_owner_is_the_account_id(self) -> None:
        from types import SimpleNamespace
        from unittest import mock

        from forgecommand import accounts as acc
        from forgecommand.registry_intents import RegistryIntents
        registry = RegistryIntents.__new__(RegistryIntents)
        registry.service = SimpleNamespace(db=object())
        with mock.patch.object(acc, "account_of_principal", return_value={"account_id": "ac-0123456789abcdef"}):
            self.assertEqual("ac-0123456789abcdef", registry._person(SimpleNamespace(principal_id="session:" + "a" * 32)))  # noqa: SLF001 - the test reaches into the code it tests (the owner-id rule and the update path)
        self.assertEqual("alex-phone", registry._person(SimpleNamespace(principal_id="alex-phone")))  # noqa: SLF001 - the test reaches into the code it tests (the owner-id rule and the update path)

    def test_the_add_path_names_its_owner_through_the_registry_rule(self) -> None:
        import inspect

        from forgecommand import assessment_intents
        source = inspect.getsource(assessment_intents.AssessmentIntents._update)  # noqa: SLF001 - the test reaches into the code it tests (the owner-id rule and the update path)
        self.assertIn("registry_intents._person(principal)", source)
        self.assertNotIn('getattr(principal, "principal_id"', source)

    def test_the_card_previews_add_and_change_by_post_because_profiles_outgrow_an_address(self) -> None:
        line = next(line for line in (TEMPLATES / "admin.js").read_text(encoding="utf-8").splitlines() if line.startswith("const PREVIEW_BY_POST="))
        self.assertIn("'assessments.add'", line)
        self.assertIn("'assessments.change'", line)
