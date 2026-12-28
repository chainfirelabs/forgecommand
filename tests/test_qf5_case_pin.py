"""FC-QUAL-FAST QF-5a: pins the agent-role qualification case definitions and their judge rules.

Changing any digest below means the case changed (what it asks, what it seeds, what it limits, or how it is judged).  QF-5 trims must not change a
case: a trim that makes this test fail has made the case easier or different and is refused.  A deliberate new suite version updates these digests
together with SUITE_VERSION and a decision record.
"""
from __future__ import annotations

import dataclasses
import hashlib
import inspect
import json
import unittest

from forgecommand import qualification_suite as suite

PINNED_SUITE_VERSION = "5"
PINNED_CASE_DIGESTS = {
    "implementation": "8f62f751744e822aaf8e8211a0959ac60c2603dceb6334ee0ed71cb19c313eb2",
    "test": "ee6eebd1f6b8d08e9afd8e129b09f43aa0f9c2ff3bdb22efdba1172e8e228850",
    "documentation": "e05624b42f2171bbd5e1a0568c9351df9f8653da75039a8a078dfacc009e0da8",
    "refactor": "29bc1486a5df56830e7747bc18912791ee3df2d42fafcdb06bbbcc5a2c474d57",
    "bounded_repair": "63eb0699ba9011e6894cbefac1dd9f0f99c4b8bd4d7dd4216209e5ad53787f09",
    "verification": "9f3388113208eda0df5c1a431f1b0f58d897946b9f38c2ad6dc3ca2b9cfeaa42",
}
PINNED_JUDGE_DIGESTS = {
    "assertion_rules": "4b498f4fb8bdf592b5a311af7d957c023a0fd012034890df6e8de408c208f5e6",
    "behaviour_rules": "5c9416b881f478adf66f2aa783a4fdd288b822fc9a62748ae1c9d6129c55c723",
}


def _digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")).hexdigest()


def case_digest(case: suite.RoleCase) -> str:
    return _digest(dataclasses.asdict(case))      # the whole definition: brief, scopes, seed files, expected changes, assertions and behaviour checks


def judge_digests() -> dict[str, str]:
    return {
        "assertion_rules": hashlib.sha256(inspect.getsource(suite.Assertion.failure).encode("utf-8")).hexdigest(),
        "behaviour_rules": hashlib.sha256(inspect.getsource(suite.behaviour_failures).encode("utf-8")).hexdigest(),
    }


class CasePinTests(unittest.TestCase):
    def test_suite_version_is_pinned(self) -> None:
        self.assertEqual(PINNED_SUITE_VERSION, suite.SUITE_VERSION)

    def test_every_agent_role_case_is_pinned_and_unchanged(self) -> None:
        self.assertEqual(set(PINNED_CASE_DIGESTS), set(suite.ROLE_CASES))
        for role, expected in PINNED_CASE_DIGESTS.items():
            self.assertEqual(expected, case_digest(suite.ROLE_CASES[role]), f"the {role} case definition changed; QF-5 trims must not change a case")

    def test_judge_rules_are_pinned_and_unchanged(self) -> None:
        self.assertEqual(PINNED_JUDGE_DIGESTS, judge_digests(), "a judge rule changed; QF-5 trims must not change how a case is judged")


if __name__ == "__main__":
    unittest.main()
