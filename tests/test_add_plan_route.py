"""RC-ADD-PLAN-ROUTE: the Add a project sheet asks for its plan with setup=empty-commit, and the route has to take that name.

One test reads dashboard.js and checks every query name it sends to a /api/v1/projects/ route against the names routes.py allows.  The others
send the sheet's own request over real HTTP and compare it with the same request without the name.
"""
from __future__ import annotations

import json
import re
import unittest
from importlib.resources import files
from typing import Any
from urllib.parse import parse_qs, urlsplit

from forgecommand import routes
from tests import fast_fixtures
from tests.test_route_matrix import MatrixWorld

JS = files("forgecommand").joinpath("templates").joinpath("dashboard.js").read_text(encoding="utf-8")
PLAN = "/api/v1/projects/add-plan"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def sent_names() -> dict[str, set[str]]:
    """Every query name dashboard.js writes after a /api/v1/projects/ path, by path (a name joined with '&name=' or '?name=' in the string, or set on a params object next to it)."""
    found: dict[str, set[str]] = {}
    for literal in re.findall(r"""['"`](/api/v1/projects/[^'"`]*)['"`]([^;\n]*)""", JS):
        path, rest = literal[0], literal[1]
        names = set(parse_qs(urlsplit(path).query, keep_blank_values=True))
        names |= set(re.findall(r"""['"]&([a-z_]+)=""", rest))
        found.setdefault(urlsplit(path).path, set()).update(names)
    return found


class SheetQueryNames(unittest.TestCase):
    def test_every_query_name_the_page_sends_to_a_projects_route_is_allowed(self) -> None:
        sent = sent_names()
        self.assertIn(PLAN, sent, "the sheet reads the plan")
        self.assertIn("setup", sent[PLAN], "the sheet asks for the setup facts")
        for path, names in sent.items():
            row = routes.lookup("GET", path, "network")
            self.assertIsNotNone(row, path)
            self.assertEqual(set(), names - set(row.options), f"{path}: the page sends a name the route does not allow")


class SheetPlanRead(MatrixWorld):
    def read(self, query: str) -> tuple[int, dict[str, Any]]:
        connection = self.connection("network")
        connection.request("GET", PLAN + "?" + query, headers=self.bearer(self.people["alex-phone"]))
        response = connection.getresponse()
        body = json.loads(response.read() or b"{}")
        connection.close()
        return response.status, body

    def test_the_sheets_request_is_judged_like_the_same_request_without_the_name(self) -> None:
        plain_status, plain = self.read("path=nothing")
        sheet_status, sheet = self.read("path=nothing&setup=empty-commit")
        self.assertEqual(plain_status, sheet_status, sheet)
        self.assertEqual(plain.get("code"), sheet.get("code"), sheet)

    def test_a_name_the_route_does_not_know_is_still_refused(self) -> None:
        status, body = self.read("path=nothing&setup=empty-commit&other=1")
        self.assertEqual(400, status, body)


if __name__ == "__main__":
    unittest.main()
