"""R22-ADAPTERS item 3: the Turn off sheet says which adapter, if any, would be selected for reviews once this one is off.

Each case asks the page, then turns the adapter off through the controller and checks what selection does afterward.
"""
from __future__ import annotations

import json
import unittest

from tests import fast_fixtures
from tests.adapter_world import ADAPTERS, REPO
from tests.review_world import REVIEWERS
from tests.test_adapters_card_cloud import AFTER_PEER, BEFORE_PEER, PEER, CardCloudWorld
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node
from tests.test_cloud_enforcement import CloudStates

PLANNER = "orbit-planner-v1"
OLD_WORDS = "Later reviews pick a reviewer from the reviewer job list under the same allowlists and gates, or a person."
SHEET = r"""
(async()=>{
  let reads=0;const views=__VIEWS__;
  boot({'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':OVERVIEW,
    '/api/v1/intents/precondition?type=adapter.disable':{precondition_digest:'a'.repeat(64)},
    '/api/v1/adapters':()=>{const view=views[Math.min(reads++,views.length-1)];return view===null?response(409,{message:'the allowlist could not be read'}):view;}});
  for(let i=0;i<60;i++)await new Promise(done=>setImmediate(done));
  const cards=all(E('adapters'),n=>n.tag==='button'&&n.textContent==='Turn off');
  cards[__INDEX__].click();
  for(let i=0;i<60;i++)await new Promise(done=>setImmediate(done));
  console.log(JSON.stringify({title:said_('adapter-sheet-title'),text:all(E('adapter-sheet-body'),n=>n.tag==='p').map(n=>n.textContent),confirm:E('adapter-confirm').disabled===false}));
  process.exit(0);
})();
"""


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class TurnOffWorld(CardCloudWorld):
    adapters = {**REVIEWERS, "orbit": ADAPTERS["orbit"]}

    def setUp(self) -> None:
        super().setUp()      # PEER is turned on
        CloudStates.put(self.db, "granted")

    def sheet(self, adapter_id: str, *, views: list | None = None) -> str:
        """The words of the Turn off sheet the page opens for ``adapter_id``.  ``views`` are the answers to the successive reads of the adapters."""
        view = self.view()
        on = [item["adapter_id"] for item in view["adapters"] if item["state"] == "ENABLED"]
        script = SHEET.replace("__VIEWS__", json.dumps(views if views is not None else [view])).replace("__INDEX__", str(on.index(adapter_id)))
        seen = run_node(self, ADMIN_NODE + script, "admin.js")
        self.assertEqual((f"Turn off {adapter_id}", True), (seen["title"], seen["confirm"]), seen)
        return "\n".join(seen["text"])

    def served(self) -> str | None:
        return self.view()["routing"]["serving"]["reviewer"]

    def off(self, adapter_id: str) -> None:
        self.lifecycle.disable(adapter_id, actor="operator-one", reason="fixture")

    def pass_over(self, key: str) -> None:
        """A newer conformance result leaves the adapter turned on and passed over by selection."""
        adapter = self.adapters[key][0]
        plan = self.lifecycle.conformance_plan(adapter, conformance_id=f"conformance-{key}-again", mode="registry")
        self.lifecycle.conformance_run(plan, confirm=plan["payload_sha256"], profile_type="assistant", actor="operator-one", reason="fixture")
        self.assertIn(adapter, self.metadata().passed_over())


class SheetTests(TurnOffWorld):
    def test_the_selected_adapter_with_a_successor_names_it_and_that_is_what_happens(self) -> None:
        self.enable_reviewer("rework")
        text = self.sheet(PEER)
        self.assertIn(f"{AFTER_PEER} would be selected for reviews instead", text)
        self.assertNotIn(OLD_WORDS, text)
        self.assertIn(f"{AFTER_PEER} needs a cloud connection, so it is given a review only when that work allows cloud use", text)
        self.assertIn("Reviews already in flight keep their reviewer.", text)
        self.off(PEER)
        self.assertEqual(AFTER_PEER, self.served())
        reviewer, _outcome, router = self.review("review-successor")
        self.assertEqual(AFTER_PEER, reviewer)
        router.legacy.assert_not_called()

    def test_the_successor_is_the_lowest_id_that_passes_selections_checks(self) -> None:
        self.enable_reviewer("rework")
        self.enable_reviewer("down")      # lowest of all: selected now
        self.assertIn(f"{PEER} would be selected for reviews instead", self.sheet(BEFORE_PEER))
        self.pass_over("peer")
        self.assertIn(f"{AFTER_PEER} would be selected for reviews instead", self.sheet(BEFORE_PEER))

    def test_a_cloud_successor_with_cloud_off_is_said_to_be_given_no_review(self) -> None:
        self.enable_reviewer("rework")
        CloudStates.put(self.db, "off")
        text = self.sheet(PEER)
        self.assertIn(f"{AFTER_PEER} would be selected for reviews instead", text)
        self.assertIn(f"{AFTER_PEER} needs a cloud connection and cloud connections are off, so it is given no review now.", text)
        self.assertIn("no other adapter takes them", text)
        self.off(PEER)
        reviewer, _outcome, _router = self.review("review-cloud-off")
        self.assertEqual(0, self.invocations())
        self.assertNotEqual(AFTER_PEER, reviewer)

    def test_the_selected_adapter_without_a_successor(self) -> None:
        text = self.sheet(PEER)
        self.assertIn("No other adapter would be selected for reviews, so later reviews pick a reviewer from the reviewer job list", text)
        self.off(PEER)
        self.assertIsNone(self.served())

    def test_an_adapter_that_is_standing_by(self) -> None:
        self.enable_reviewer("rework")
        text = self.sheet(AFTER_PEER)
        self.assertIn(f"{PEER} stays selected for reviews, so turning this one off does not change which adapter is selected.", text)
        self.assertNotIn(OLD_WORDS, text)
        self.off(AFTER_PEER)
        self.assertEqual(PEER, self.served())

    def test_an_adapter_that_is_not_being_selected(self) -> None:
        self.enable_reviewer("down")
        self.pass_over("down")
        self.assertIn(f"{PEER} stays selected for reviews", self.sheet(BEFORE_PEER))
        self.off(PEER)
        text = self.sheet(BEFORE_PEER)
        self.assertIn("No adapter serves reviews now, and turning this one off does not change that.", text)

    def test_a_planner_only_adapter(self) -> None:
        self.enable_reviewer("orbit")
        text = self.sheet(PLANNER)
        self.assertIn("It does not have the reviewer role, so turning it off does not change which adapter is selected for reviews.", text)
        self.assertIn("No routing uses the planner role today.", text)
        self.assertNotIn(OLD_WORDS, text)
        self.off(PLANNER)
        self.assertEqual(PEER, self.served())

    def test_the_adapters_are_read_again_when_the_sheet_opens(self) -> None:
        stale = self.view()
        self.enable_reviewer("rework")
        fresh = self.view()
        on = [item for item in stale["adapters"] if item["state"] == "ENABLED"]
        self.assertEqual([PEER], [item["adapter_id"] for item in on])
        self.assertIn(f"{AFTER_PEER} would be selected for reviews instead", self.sheet(PEER, views=[stale, fresh]))

    def test_when_the_second_read_fails_the_adapter_can_still_be_turned_off(self) -> None:
        text = self.sheet(PEER, views=[self.view(), None])
        self.assertIn("The controller could not say what later reviews would use", text)


class FieldTests(TurnOffWorld):
    def test_only_a_turned_on_adapter_has_the_field_and_reading_it_changes_no_selection(self) -> None:
        self.prove("rework")
        items = {item["adapter_id"]: item["if_turned_off"] for item in self.view()["adapters"]}
        self.assertIsNone(items[AFTER_PEER])
        self.assertEqual((True, None), (items[PEER]["changes_selection"], items[PEER]["selected_after"]))
        self.assertEqual(PEER, self.served())

    def test_the_example_in_the_adapters_document_is_the_controllers_answer(self) -> None:
        self.enable_reviewer("rework")
        CloudStates.put(self.db, "off")
        text = (REPO / "docs" / "adapters.md").read_text(encoding="utf-8")
        example = text.split('```json\n"if_turned_off": ', 1)[1].split("\n```", 1)[0]
        self.assertEqual(next(item["if_turned_off"] for item in self.view()["adapters"] if item["adapter_id"] == PEER), json.loads(example))


if __name__ == "__main__":
    unittest.main()
