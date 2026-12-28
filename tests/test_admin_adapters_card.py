"""PX-1f-3: the Admin page's "Adapters" card.

The controller already decides everything (administrators only, the plan digest, the step-up proof, the audit rows; PX-1f-1 and PX-1f-2).  The page lists the adapters and sends exactly
``adapter.enable`` (after a step-up of purpose ``adapter.enable``) and ``adapter.disable``.  These checks read the shipped markup and script and the page-read table.
"""
from __future__ import annotations

import re
import unittest

from forgecommand import routes
from forgecommand.step_up import PURPOSES
from tests.test_request_pages import TEMPLATES

JS = (TEMPLATES / "admin.js").read_text(encoding="utf-8")
HTML = (TEMPLATES / "admin.html").read_text(encoding="utf-8")


def block(name: str) -> str:
    start = JS.index(f"function {name}(") if f"function {name}(" in JS else JS.index(f"async function {name}(")
    nxt = [m.start() for m in re.finditer(r"\n(?:async )?function ", JS[start + 10:])]
    return JS[start:start + 10 + (nxt[0] if nxt else len(JS))]


class CardTests(unittest.TestCase):
    def test_the_card_is_in_the_models_tab_after_the_plan_templates_card(self) -> None:
        self.assertIn('id="card-adapters"', HTML)
        self.assertIn('id="adapters-heading" class="card-title">Adapters<', HTML)
        self.assertLess(HTML.index('id="card-plan-templates"'), HTML.index('id="card-adapters"'))
        self.assertIn("'plan-templates','adapters'", JS)
        self.assertIn("renderAdapters();", JS)

    def test_the_card_lists_the_adapters_in_words(self) -> None:
        self.assertIn("api('/api/v1/adapters')", JS)
        shown = block("renderAdapters") + block("adapterEventLine") + block("adapterRoutingWords") + block("adapterConformanceWords")
        for word in ("registry_conformance", "adapterLatest(item,'ENABLED')", "adapterLatest(item,'DISABLED')", "event.actor", "recorded_at", "event.reason", "routing", "load_note", "planner_note"):
            self.assertIn(word, shown + block("adapterLatest"))
        self.assertNotIn("session:", shown)      # the controller names the person and the device; the page never builds a raw session id

    def test_enable_sends_the_intent_after_a_step_up_bound_to_the_plan_digest(self) -> None:
        self.assertIn("adapter.enable", PURPOSES)
        enable, confirm = block("adapterEnable"), block("adapterConfirm")
        self.assertIn("'/api/v1/adapters/'+encodeURIComponent(item.adapter_id)+'/enable-plan'", enable)
        self.assertIn("purpose:'adapter.enable',target:state.planDigest", confirm)
        self.assertIn("'/api/v1/step-up'", confirm)
        self.assertIn("{confirm:state.planDigest,reason:reason,step_up:state.proof}", confirm)
        self.assertIn("'adapter.enable'", confirm)
        self.assertIn("state.key=shell().act.randomKey()", confirm)      # one key from the moment the proof is earned
        self.assertIn("if(!state||state.busy||!state.ready)return;", confirm)      # one request in flight
        self.assertIn("adapterBusy(true)", confirm)
        self.assertIn("adapterShort(state.planDigest)", block("adapterShowPlan"))
        self.assertIn("forgecommand adapter enable", JS)      # no factor: the workstation command, no step-up asked
        self.assertIn("--plan", block("adapterShowPlan"))

    def test_disable_sends_the_reason_with_the_plain_precondition_digest(self) -> None:
        disable, confirm = block("adapterDisable"), block("adapterConfirm")
        self.assertIn("intents/precondition?type=adapter.disable&target=", disable)
        self.assertIn("reviewer job list", disable)
        self.assertIn("{reason:reason}", confirm)
        self.assertIn("'adapter.disable'", confirm)
        self.assertIn(">500", confirm)      # the reason is counted before anything is sent
        self.assertIn('maxlength="500"', HTML)

    def test_the_reads_are_in_the_page_read_table(self) -> None:
        literals = {read.literal for read in routes.SCRIPT_READS["admin.js"]}
        self.assertIn("/api/v1/adapters", literals)
        self.assertIn("/api/v1/adapters/", literals)
        self.assertIn("/api/v1/step-up", literals)


if __name__ == "__main__":
    unittest.main()
