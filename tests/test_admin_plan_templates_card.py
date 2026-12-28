"""PX-1d: the Admin page's "Plan templates" card.

The Admin overview (administrators only) carries the plan templates as ``PlanTemplates.list`` shows them; no other reader's view does.  The page sends exactly the two plan-template
intents through the same preview and confirmation as the command line and decides nothing itself.  These checks read the shipped markup and script, and the overview built from a real ledger.
"""
from __future__ import annotations

import re
import types
import unittest

from forgecommand import capability_views
from forgecommand.admin import AdminService
from forgecommand.capabilities import TIER_ORDER
from forgecommand.work_plans import RISKS
from tests import fast_fixtures
from tests.test_plan_templates import TemplateWorld
from tests.test_request_pages import TEMPLATES, parse


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class OverviewTests(TemplateWorld):
    def test_the_admin_overview_lists_the_templates_and_no_other_view_does(self) -> None:
        self.assertEqual([], AdminService.plan_templates_overview(types.SimpleNamespace(db=self.db, _clock=self.clock)))
        made = self.confirm("dana-phone", self.spec())
        rows = AdminService.plan_templates_overview(types.SimpleNamespace(db=self.db, _clock=self.clock))
        self.assertEqual([made["template_id"]], [row["template_id"] for row in rows])
        self.assertEqual(self.templates.list(), rows)
        self.assertEqual("IN_FORCE", rows[0]["standing"])
        self.assertEqual({"template_id", "version", "principal_id", "target_kind", "target_id", "members", "risk_ceiling", "write_scope", "required_checks", "max_tier", "max_tasks", "expires_at",
                          "description", "confirmed_at", "confirmed_by", "spec_sha256", "standing", "principal_has_token"}, set(rows[0]))
        record = types.SimpleNamespace(readable=True, version=1, skills=[], mcp_connections=[], skill_assignments=[], assessment_connections=[], command_approvals=[], problem=None)
        self.assertNotIn("plan_templates", capability_views.overview(None, record))
        self.assertNotIn("plan_templates", capability_views.overview(None, record, assessments=True))

    def test_a_revoked_template_still_lists_as_revoked(self) -> None:
        made = self.confirm("dana-phone", self.spec())
        self.revoke("dana-phone", made["template_id"])
        rows = AdminService.plan_templates_overview(types.SimpleNamespace(db=self.db, _clock=self.clock))
        self.assertEqual(["REVOKED"], [row["standing"] for row in rows])


class PageTests(unittest.TestCase):
    def test_the_admin_overview_carries_the_field_in_its_capabilities_section_only(self) -> None:
        source = (TEMPLATES.parent / "admin.py").read_text(encoding="utf-8")
        self.assertEqual(1, source.count('view["plan_templates"] = self.plan_templates_overview()'))
        self.assertEqual(1, source.count("self.plan_templates_overview()"))

    def test_the_card_is_in_the_page_after_the_assessments(self) -> None:
        html, collector = parse("admin.html")
        ids = {attrs["id"] for _tag, attrs in collector.tags if attrs.get("id")}
        self.assertLessEqual({"card-plan-templates", "card-plan-templates-toggle", "card-plan-templates-body", "card-plan-templates-summary", "card-plan-templates-attention", "plan-templates", "plan-templates-add"}, ids)
        self.assertRegex(html, r'<section id="card-plan-templates" class="panel card" data-card="plan-templates"')
        self.assertIn(">Add a plan template</button>", html)
        self.assertLess(html.index('id="card-assessments"'), html.index('id="card-plan-templates"'))
        self.assertLess(html.index('id="card-plan-templates"'), html.index('id="card-limits"'))

    def test_the_page_sends_the_two_intents_by_preview_in_the_models_tab(self) -> None:
        js = (TEMPLATES / "admin.js").read_text(encoding="utf-8")
        self.assertEqual({"plan_template.set", "plan_template.revoke"}, set(re.findall(r"'(plan_template\.[a-z]+)'", js)))
        self.assertIn("'assessments','plan-templates','adapters','limits'", js)
        self.assertRegex(js, r"PREVIEW_BY_POST=new Set\(\[[^\]]*'plan_template\.set'[^\]]*\]\)")      # the long specification is previewed by POST (the list gained admin.policy.set_check in P8-04 b1b, so the test no longer pins its tail)
        part = js[js.index("/* ---- plan templates (PX-1d)"):js.index("/* ---- end of plan templates")]
        self.assertIn("openAction(", part)
        self.assertNotIn("fetch(", part)
        self.assertIn("target:'new'", part)
        self.assertIn("target:item.template_id", part)
        self.assertIn("The emergency administrator cannot change plan templates", part)
        self.assertIn("reason.length>500", part)
        self.assertIn("if(item.standing!=='REVOKED')", part)
        self.assertIn("none'", part)
        for name in ("principal_id", "target", "risk_ceiling", "write_scope", "required_checks", "max_tier", "max_tasks", "expires_at", "description"):
            self.assertIn(name + ":", part)

    def test_the_choices_match_the_controllers(self) -> None:
        js = (TEMPLATES / "admin.js").read_text(encoding="utf-8")
        self.assertIn("const PT_RISKS=" + repr(list(RISKS)).replace('"', "'").replace(" ", ""), js)
        self.assertIn("const PT_TIERS=" + repr(sorted(TIER_ORDER, key=TIER_ORDER.get)).replace('"', "'").replace(" ", ""), js)


if __name__ == "__main__":
    unittest.main()
