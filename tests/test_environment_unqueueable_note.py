"""The Environments page says how many confirmed environments can never be queued, from ``meta.confirmed_unqueueable`` and nothing else.

The real page script runs under node against the fake page.  The line shows only for an integer above zero, also when the list is empty.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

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
out.lines=$('env-list').querySelectorAll('.confirmed-unqueueable').map(n=>n.textContent);
out.more=$('env-list').querySelectorAll('.confirmed-more').map(n=>n.textContent);
out.rows=$('env-list').querySelectorAll('button').length;
out.empty=$('env-list').querySelectorAll('.empty').map(n=>n.textContent);
out.quiet=$('env-list').querySelectorAll('.quiet').map(n=>n.textContent);
"""

ONE = "1 confirmed environment can never be queued, so it is not listed."
MANY = "%d confirmed environments can never be queued, so they are not listed."
NONE_USABLE = "No environment can be queued or opened yet."
DRAFT = "Draft one below."
PLAIN = "No environments yet. Draft one below."
MORE ="2 older confirmed environments are not shown. Some can appear here as listed ones are queued."


class UnqueueableNoteTests(unittest.TestCase):
    def run_page(self, meta: str, data: str = "[ENTRY]") -> dict:
        return run_scenario(self, "environments.html", "/environments", SCENARIO.replace("__META__", meta).replace("__DATA__", data))

    def seen(self, meta: str) -> list:
        out = self.run_page(meta)
        self.assertGreaterEqual(out["rows"], 1)
        return out["lines"]

    def test_one_is_said_in_the_singular(self) -> None:
        self.assertEqual([ONE], self.seen(json.dumps({"confirmed_unqueueable": 1})))

    def test_three_are_said_in_the_plural(self) -> None:
        self.assertEqual([MANY % 3], self.seen(json.dumps({"confirmed_unqueueable": 3})))

    def test_nothing_is_said_for_zero(self) -> None:
        self.assertEqual([], self.seen(json.dumps({"confirmed_unqueueable": 0})))

    def test_nothing_is_said_when_the_field_is_absent(self) -> None:
        self.assertEqual([], self.seen("{}"))
        self.assertEqual([], self.seen("undefined"))

    def test_nothing_is_said_for_a_string_a_negative_or_a_fraction(self) -> None:
        for value in ('"5"', "-3", "2.5", "null", "true", "[5]"):
            with self.subTest(value=value):
                self.assertEqual([], self.seen('{"confirmed_unqueueable": %s}' % value))

    def test_both_notes_show_together_with_this_one_last(self) -> None:
        out = self.run_page(json.dumps({"confirmed_more": 2, "confirmed_unqueueable": 1}))
        self.assertEqual([MORE], out["more"])
        self.assertEqual([ONE], out["lines"])

    def test_the_line_shows_for_an_empty_list(self) -> None:
        out = self.run_page(json.dumps({"confirmed_unqueueable": 2}), "[]")
        self.assertEqual([MANY % 2], out["lines"])

    def test_an_empty_list_with_no_count_has_no_line(self) -> None:
        self.assertEqual([], self.run_page("{}", "[]")["lines"])

    def test_an_empty_list_with_a_count_does_not_claim_there_are_none(self) -> None:
        out = self.run_page(json.dumps({"confirmed_unqueueable": 2}), "[]")
        self.assertEqual([NONE_USABLE], out["empty"])
        self.assertEqual([MANY % 2, DRAFT], out["quiet"])
        self.assertNotIn("No environments yet", json.dumps(out))

    def test_an_empty_list_with_zero_or_no_count_keeps_the_plain_sentence(self) -> None:
        for meta in (json.dumps({"confirmed_unqueueable": 0}), "{}", "undefined", '{"confirmed_unqueueable": 2.5}'):
            with self.subTest(meta=meta):
                out = self.run_page(meta, "[]")
                self.assertEqual([PLAIN], out["empty"])
                self.assertEqual([], out["quiet"])


class NoteInsetTests(unittest.TestCase):
    def test_the_list_notes_have_the_same_side_inset_as_the_rows(self) -> None:
        css = (Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates" / "dashboard.css").read_text(encoding="utf-8")
        self.assertIn("#env-list>p.quiet{padding-inline:.75rem}", css)
        self.assertIn(".item{min-inline-size:0;padding:.75rem", css.replace(".facts div,.count-grid div,", ""))


if __name__ == "__main__":
    unittest.main()
