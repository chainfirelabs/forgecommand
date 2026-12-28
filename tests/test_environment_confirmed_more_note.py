"""The Environments page says how many more confirmed environments the read left out, from ``meta.confirmed_more`` and nothing else.

The real page script runs under node against the fake page.  The note shows only for an integer above zero.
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
ROUTES=(url,method,body)=>{
  if(url.startsWith('/api/v1/environments/repositories'))return [200,{repositories:[],note:''}];
  if(url.startsWith('/api/v1/environments'))return [200,Object.assign({data:[ENTRY]},META===undefined?{}:{meta:META})];
  if(url.startsWith('/api/v1/account'))return [200,{account:{name:'Ada'},password:{set:true},authenticator:'none'}];
  if(url.startsWith('/api/v1/session'))return [200,SESSION([])];
  if(url.startsWith('/api/v1/health-summary'))return [200,HEALTH];
  if(url.startsWith('/api/v1/work-projects'))return [200,{has_more:false,projector_unplaced:0,schema_version:'1.0',work_projects:[]}];
  if(url.startsWith('/api/v1/ui-layouts'))return [200,{folders:[],page:'sidebar-folders',project:null,schema_version:'1.0',updated_at:null,version:0}];
  return null;};
boot(['theme.js','shell.js','sidebar.js','environments.js']);await sleep(500);
out.lines=$('env-list').querySelectorAll('.confirmed-more').map(n=>n.textContent);
out.rows=$('env-list').querySelectorAll('button').length;
"""

ONE = "1 older confirmed environment is not shown. It can appear here when a listed one is queued."
MANY = "%d older confirmed environments are not shown. Some can appear here as listed ones are queued."


class ConfirmedMoreNoteTests(unittest.TestCase):
    def seen(self, meta: str) -> list:
        out = run_scenario(self, "environments.html", "/environments", SCENARIO.replace("__META__", meta))
        self.assertGreaterEqual(out["rows"], 1)
        return out["lines"]

    def test_one_more_is_said_in_the_singular(self) -> None:
        self.assertEqual([ONE], self.seen(json.dumps({"confirmed_more": 1})))

    def test_five_more_is_said_in_the_plural(self) -> None:
        self.assertEqual([MANY % 5], self.seen(json.dumps({"confirmed_more": 5})))

    def test_nothing_is_said_for_zero(self) -> None:
        self.assertEqual([], self.seen(json.dumps({"confirmed_more": 0})))

    def test_nothing_is_said_when_the_field_is_absent(self) -> None:
        self.assertEqual([], self.seen("{}"))
        self.assertEqual([], self.seen("undefined"))

    def test_nothing_is_said_for_a_string_a_negative_or_a_fraction(self) -> None:
        for value in ('"5"', "-3", "2.5", "null", "true", "[5]"):
            with self.subTest(value=value):
                self.assertEqual([], self.seen('{"confirmed_more": %s}' % value))


if __name__ == "__main__":
    unittest.main()
