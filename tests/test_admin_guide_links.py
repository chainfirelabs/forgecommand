"""R26-ADMIN-POLISH: the Admin page's "Plan templates" and "Adapters" cards each link to their guide, and the guide is one the Docs page serves.

The page runs under node as an administrator; the guide ids come from the shipped documents index, the list the Docs page is built from.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from forgecommand import user_docs
from tests import fast_fixtures
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node

PAGE = r"""
(async()=>{
  boot({'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':Object.assign({},OVERVIEW,{capabilities:{plan_templates:[]}}),
        '/api/v1/adapters':{schema_version:'1.0',adapters:[],routing:{}}});
  await new Promise(done=>setImmediate(()=>setImmediate(done)));
  for(let i=0;i<40;i++)await new Promise(done=>setImmediate(done));
  const links=id=>all(E(id),n=>n.tag==='a').map(n=>({text:n.textContent,href:n.href}));
  console.log(JSON.stringify({'plan-templates':links('plan-templates'),adapters:links('adapters')}));
  process.exit(0);
})();
"""

CARDS = {
    "plan-templates": ("Open the guide: Let an automation submit work (plan templates)", "plan-templates"),
    "adapters": ("Open the guide: Review work with an adapter", "adapters"),
}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def served_guide_ids() -> set[str]:
    index = Path(user_docs.__file__).resolve().parent / user_docs.SHIPPED_DIR / "index.json"
    return {entry["id"] for entry in json.loads(index.read_text(encoding="utf-8"))["documents"]}


class AdminGuideLinkTests(unittest.TestCase):
    def test_each_card_links_to_a_guide_the_docs_page_serves(self) -> None:
        seen = run_node(self, ADMIN_NODE + PAGE, "admin.js")
        served = served_guide_ids()
        for card, (text, guide) in CARDS.items():
            with self.subTest(card):
                self.assertIn({"text": text, "href": f"/docs#{guide}"}, seen[card], f"the {card} card has no link {text!r} to /docs#{guide}: {seen[card]}")
                self.assertIn(guide, served, f"/docs#{guide} is not a guide the Docs page serves")


if __name__ == "__main__":
    unittest.main()
