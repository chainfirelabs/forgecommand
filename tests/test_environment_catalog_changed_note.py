"""The Environments page says how many confirmed environments cannot be queued because the check catalog changed, from ``meta.confirmed_catalog_changed`` only.

The real page script runs under node against the fake page.  The line names the cause and the two ways out (draft and confirm again, or put the checks back),
and shows only for an integer above zero, also when the list is empty.  It sits before the line for environments that can never be queued.
"""
from __future__ import annotations

import json
import unittest

from tests import fast_fixtures
from tests.modal_world import run_scenario


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SCENARIO = r"""
const ENTRY={execution_id:null,saga_id:'saga-1',recorded_at:'2026-01-01T00:00:00Z',state:'CONFIRMED'};
const META=__META__;
const DATA=__DATA__;
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/environments/repositories'))return [200,{repositories:[],note:''}];
  if(url.startsWith('/api/v1/environments'))return [200,Object.assign({data:DATA},META===undefined?{}:{meta:META})];
  if(url.startsWith('/api/v1/account'))return [200,{account:{name:'Ada'},password:{set:true},authenticator:'none'}];
  if(url.startsWith('/api/v1/session'))return [200,SESSION([])];
  if(url.startsWith('/api/v1/health-summary'))return [200,HEALTH];
  if(url.startsWith('/api/v1/work-projects'))return [200,{has_more:false,projector_unplaced:0,schema_version:'1.0',work_projects:[]}];
  if(url.startsWith('/api/v1/ui-layouts'))return [200,{folders:[],page:'sidebar-folders',project:null,schema_version:'1.0',updated_at:null,version:0}];
  return null;};
boot(['theme.js','shell.js','sidebar.js','environments.js']);await sleep(500);
out.lines=$('env-list').querySelectorAll('.confirmed-catalog-changed').map(n=>n.textContent);
out.quiet=$('env-list').querySelectorAll('.quiet').map(n=>n.textContent);
out.empty=$('env-list').querySelectorAll('.empty').map(n=>n.textContent);
"""

ONE = ("1 confirmed environment cannot be queued because the checks the controller offers changed after it was confirmed, so it is not listed. "
       "Draft and confirm it again, or put the checks back as they were.")
MANY = ("%d confirmed environments cannot be queued because the checks the controller offers changed after they were confirmed, so they are not listed. "
        "Draft and confirm them again, or put the checks back as they were.")
NEVER = "1 confirmed environment can never be queued, so it is not listed."


class CatalogChangedNoteTests(unittest.TestCase):
    def run_page(self, meta: str, data: str = "[ENTRY]") -> dict:
        return run_scenario(self, "environments.html", "/environments", SCENARIO.replace("__META__", meta).replace("__DATA__", data))

    def test_one_is_said_in_the_singular(self) -> None:
        self.assertEqual([ONE], self.run_page(json.dumps({"confirmed_catalog_changed": 1}))["lines"])

    def test_four_are_said_in_the_plural(self) -> None:
        self.assertEqual([MANY % 4], self.run_page(json.dumps({"confirmed_catalog_changed": 4}))["lines"])

    def test_nothing_is_said_for_zero_absent_or_not_a_whole_number(self) -> None:
        for meta in (json.dumps({"confirmed_catalog_changed": 0}), "{}", "undefined", '{"confirmed_catalog_changed": "2"}', '{"confirmed_catalog_changed": -1}',
                     '{"confirmed_catalog_changed": 1.5}', '{"confirmed_catalog_changed": null}'):
            with self.subTest(meta=meta):
                self.assertEqual([], self.run_page(meta)["lines"])

    def test_it_sits_before_the_never_queued_line(self) -> None:
        out = self.run_page(json.dumps({"confirmed_catalog_changed": 1, "confirmed_unqueueable": 1}))
        self.assertEqual([ONE, NEVER], [line for line in out["quiet"] if line in (ONE, NEVER)])

    def test_an_empty_list_with_this_count_does_not_claim_there_are_none(self) -> None:
        out = self.run_page(json.dumps({"confirmed_catalog_changed": 2}), "[]")
        self.assertEqual(["No environment can be queued or opened yet."], out["empty"])
        self.assertEqual([MANY % 2, "Draft one below."], out["quiet"])


if __name__ == "__main__":
    unittest.main()
