"""The Fleet qualification guide names every role case and job case the suite has, and no case that is gone.

The real case names are read from the suite code on this tree (never written out here): the role cases from ``qualification_suite``, the job cases by putting a stand-in model
that cannot answer to ``job_qualification.run_job_cases``, which reports each case's own name.  The guide's tables are read as written: the first cell of each row of the role table
and the second cell of each row of the job table.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

from forgecommand import job_qualification as jq
from forgecommand import qualification_suite as suite
from forgecommand.connections import JOBS
from forgecommand.structured_agents import StructuredAgentMalformed

GUIDE = Path(__file__).resolve().parent.parent / "docs" / "guides" / "fleet-qualification.md"


class _CannotAnswer:
    """A stand-in model: every question fails the way an unusable reply does, so each case reports under its own name."""

    def complete(self, _request):
        raise StructuredAgentMalformed("no reply")

    def review(self, _request):
        raise StructuredAgentMalformed("no reply")

    def advise(self, _request):
        raise StructuredAgentMalformed("no reply")

    def converse(self, _system, _text):
        return ""


def real_role_cases() -> set[str]:
    return {suite.ANSWER_ROLE, suite.VISION_ROLE, *suite.JOB_ROLES, *suite.ROLE_CASES}


def real_job_cases() -> set[str]:
    names: set[str] = set()
    for job in JOBS:
        names.update(result.name for result in jq.run_job_cases(job, _CannotAnswer(), created_at="2000-01-01T00:00:00+00:00"))
    return names


def section(text: str, heading: str) -> str:
    start = text.index("## " + heading + "\n") + len("## " + heading)
    following = re.search(r"^## ", text[start:], re.MULTILINE)
    return text[start:start + following.start()] if following else text[start:]


def names_in_column(table_text: str, column: int) -> set[str]:
    names: set[str] = set()
    for line in table_text.splitlines():
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) <= column or set(cells[0]) <= set("-: "):
            continue
        names.update(re.findall(r"`([a-z0-9_-]+)`", cells[column]))
    names.discard("")
    return names


class FleetQualificationGuideTests(unittest.TestCase):
    def setUp(self) -> None:
        self.assertTrue(GUIDE.is_file(), f"{GUIDE.name} does not exist")
        self.text = GUIDE.read_text(encoding="utf-8")

    def test_real_cases_are_found(self) -> None:
        self.assertGreaterEqual(len(real_role_cases()), 11)
        self.assertGreaterEqual(len(real_job_cases()), 7)

    def test_role_table_names_every_role_case_and_no_other(self) -> None:
        # The first cell of the role table holds the role; the header row has no backticks.
        found = names_in_column(section(self.text, "One case for each role"), 0)
        real = real_role_cases()
        self.assertEqual(real - found, set(), "the guide's role table does not name these roles")
        self.assertEqual(found - real, set(), "the guide's role table names roles that have no case")

    def test_job_table_names_every_job_case_and_no_other(self) -> None:
        found = names_in_column(section(self.text, "Job cases for cloud connections"), 1)
        real = real_job_cases()
        self.assertEqual(real - found, set(), "the guide's job table does not name these cases")
        self.assertEqual(found - real, set(), "the guide's job table names cases that no longer exist")

    def test_job_table_names_every_job(self) -> None:
        self.assertEqual(set(JOBS) - names_in_column(section(self.text, "Job cases for cloud connections"), 0), set())


if __name__ == "__main__":
    unittest.main()
