"""ECO-D-252: a stored skill entry, variant or fixture run that names the pane runtime's former id as its kind still matches the neutral kind.

The former id is never spelled here: it is ``runtime.omp.LEGACY_ALIASES[0]``.
"""
from __future__ import annotations

import json
import sqlite3
import unittest

from forgecommand import skill_adapters, skill_fixtures, skill_lint, skill_variants
from forgecommand.runtime import acp, omp

LEGACY = omp.LEGACY_ALIASES[0]
NEUTRAL = omp.RUNTIME_ADAPTER_ID
OLD_ENTRY = {"id": "old-skill", "adapter_kinds": [LEGACY]}


class _Rows:
    """Just enough of the database for ``FixtureRuns`` reads."""

    def __init__(self) -> None:
        self.connection = sqlite3.connect(":memory:")
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("CREATE TABLE skill_fixture_runs(sequence_id INTEGER PRIMARY KEY, skill_id TEXT, fixture_name TEXT, adapter_kind TEXT, result TEXT, outcome_json TEXT)")

    def add(self, kind: str, result: str) -> None:
        self.connection.execute("INSERT INTO skill_fixture_runs(skill_id,fixture_name,adapter_kind,result,outcome_json) VALUES('s','f',?,?,?)", (kind, result, json.dumps({})))

    def query(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        return self.connection.execute(sql, params).fetchall()


class StoredSkillKindTests(unittest.TestCase):
    def test_new_steps_use_the_neutral_kind(self) -> None:
        self.assertEqual(NEUTRAL, skill_lint.step_adapter_kind(object()))
        self.assertIn(NEUTRAL, skill_lint.ADAPTER_TOOLS)
        self.assertNotIn(LEGACY, skill_lint.ADAPTER_TOOLS)

    def test_an_old_declared_kind_matches_the_neutral_kind(self) -> None:
        self.assertEqual([], skill_lint.unmatched_kinds(OLD_ENTRY))
        self.assertIsNone(skill_lint.unmatched_note(OLD_ENTRY))
        self.assertEqual([NEUTRAL], skill_lint.reachable_kinds(OLD_ENTRY))
        self.assertTrue(skill_lint.declares_kind(OLD_ENTRY, NEUTRAL))
        self.assertFalse(skill_lint.declares_kind(OLD_ENTRY, acp.RUNTIME_ADAPTER_ID))
        self.assertTrue(skill_lint.declares_kind({"adapter_kinds": []}, acp.RUNTIME_ADAPTER_ID))

    def test_the_old_kind_finds_the_same_adapter_and_tools(self) -> None:
        self.assertIs(skill_adapters.IDENTITY, skill_adapters.for_kind(LEGACY))
        self.assertIs(skill_adapters.for_kind(NEUTRAL), skill_adapters.for_kind(LEGACY))
        old = skill_lint.lint_package({}, declared_tools=list(omp.OMP_AGENT_TOOLS), declared_executables=[], adapter_kind=LEGACY, host={})
        self.assertFalse([item for item in old.findings if item["rule"] == skill_lint.RULE_TOOLS], old.findings)

    def test_an_old_variant_is_found_for_the_neutral_kind(self) -> None:
        stored = [{"skill": "old-skill", "source_digest": "a" * 64, "adapter_kind": LEGACY, "adapter_id": "identity", "adapter_version": 1}]
        found = skill_variants.active_for(stored, skill_id="old-skill", digest="a" * 64, adapter_kind=NEUTRAL, adapter=("identity", 1))
        self.assertIs(stored[0], found)

    def test_old_fixture_runs_read_as_the_neutral_kind(self) -> None:
        rows = _Rows()
        rows.add(LEGACY, "FAIL")
        rows.add(LEGACY, "PASS")
        rows.add(acp.RUNTIME_ADAPTER_ID, "PASS")
        runs = skill_fixtures.FixtureRuns(rows)
        self.assertEqual(["PASS", "FAIL"], [row["result"] for row in runs.history("s", "f", NEUTRAL)])
        self.assertEqual({NEUTRAL}, {row["adapter_kind"] for row in runs.history("s", "f", NEUTRAL)})
        newest = runs.newest("s", "f")
        self.assertEqual([acp.RUNTIME_ADAPTER_ID, NEUTRAL], [row["adapter_kind"] for row in newest])
        rows.add(NEUTRAL, "FAIL")
        newest = runs.newest("s", "f")
        self.assertEqual([(NEUTRAL, "FAIL"), (acp.RUNTIME_ADAPTER_ID, "PASS")], [(row["adapter_kind"], row["result"]) for row in newest])


if __name__ == "__main__":
    unittest.main()
