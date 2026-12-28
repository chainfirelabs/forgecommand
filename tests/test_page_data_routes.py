"""FC-37.5b: each page asks only for what the listener it is served on serves.

``routes.PAGE_READS`` says what each page's scripts read; this module reads the scripts and the table and fails when they disagree:

(i)   the scripts a template loads are the scripts in ``PAGE_READS``, every ``/api/v1/`` literal in them is an entry that resolves to a route row, and no entry is stale;
(ii)  on every shape that serves a page, each read is served there by the table, or is in ``NOT_ASKED_HERE`` with a reason; and no entry there is stale;
(iii) over real HTTP, on all four shapes, each GET that the table says is served is answered by its handler and not by the unserved 404 (no write is sent);
(iv)  on a listener with no sign-in, a page whose own script reads something and none of it served is not served: it gets the statement (Decision 6).
"""
from __future__ import annotations

import re
import unittest
from importlib.resources import files
from typing import Any

from forgecommand import routes, service
from forgecommand.routes import LOOPBACKS, NOT_ASKED_HERE, PAGE_READS, ROUTES, SCRIPT_READS, SHAPES, Route
from tests import fast_fixtures
from tests.test_route_matrix import MatrixWorld

TEMPLATES = files("forgecommand").joinpath("templates")
TEMPLATE_OF = {"DASHBOARD": "dashboard", "STATUS": "status", "ADMIN": "admin", "ACCOUNT_PAGE": "account", "SKILLS_PAGE": "skills", "DOCS_PAGE": "docs", "AGENT_MAP": "agent-map",
               "REVIEW": "review", "SIGN_IN_PAGE": "sign-in", "ENVIRONMENTS_PAGE": "environments"}
EMERGENCY_PREFIX = "/api/v1/admin/emergency/"
REASONS = {"signal", "behind_sign_in", "no_browser", "emergency_only"}
IDENTITY = {"loopback": "none", "loopback-emergency": "none", "socket": "peer", "network": "admin"}
STATEMENTS = {"ACCOUNT_NEEDS_SIGN_IN_PAGE": ("Your account needs sign-in", "see your account", "It holds no accounts", "To see your account, open"),
              "SKILLS_NEED_SIGN_IN_PAGE": ("Skills need sign-in", "see your skills", "It holds no skills", "To see your skills, open"),
              "DOCS_NEED_SIGN_IN_PAGE": ("Documents need sign-in", "read the documents", "It holds no documents", "To read the documents, open"),
              "ADMIN_NEEDS_SIGN_IN_PAGE": ("Administration needs sign-in", "administer this controller", "It holds no administration", "To administer this controller, open")}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def text_of(name: str) -> str:
    return TEMPLATES.joinpath(name).read_text(encoding="utf-8")


def literals(script: str) -> set[str]:
    """Every ``/api/v1/`` literal that starts a quoted string in ``script`` (a comment's mention has no quote before it), cut at a ``${`` or the end of the string."""
    return {found.split("${")[0] for found in re.findall(r"""['"`](/api/v1/[^'"`]*)""", text_of(script))}


def served(method: str, path: str, shape: str) -> bool:
    """The table serves ``path`` on ``shape`` with a handler of its own (the row that answers 404 by design on a listener with no sign-in does not count)."""
    row = routes.lookup(method, path.split("?")[0], shape)
    if shape not in LOOPBACKS and path.startswith(EMERGENCY_PREFIX):
        return False      # a signed-in listener's `admin/` namespace row matches it, and its handler answers the unserved 404: the table cannot tell the two apart, the page does not ask there
    return row is not None and row.handler != "not_found"


def page_shapes() -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for row in ROUTES:
        if row.kind == "page" and row.handler in PAGE_READS:
            found.setdefault(row.handler, set()).update(row.shapes)
    return found


def pages_with_no_data(rows: tuple[Route, ...]) -> list[tuple[str, str]]:
    """(iv): the (page, shape) pairs on a listener with no sign-in whose own script reads something, none of it served there."""
    found = []
    for row in rows:
        if row.kind != "page" or row.handler not in routes.OWN_SCRIPT:
            continue
        own = SCRIPT_READS[routes.OWN_SCRIPT[row.handler]]
        for shape in sorted(row.shapes & LOOPBACKS):
            if own and not any(served(read.method, read.example, shape) for read in own):
                found.append((row.handler, shape))
    return found


class ReadTableTests(unittest.TestCase):
    def test_the_scripts_of_each_page_are_the_scripts_of_its_template(self) -> None:
        for page, entry in PAGE_READS.items():
            with self.subTest(page):
                loaded = tuple(src.rsplit("/", 1)[1] for src in re.findall(r'<script src="([^"]+)"', text_of(f"{TEMPLATE_OF[page]}.html")) if not src.endswith("/theme.js"))
                self.assertEqual(sorted(loaded), sorted(entry.scripts))
                self.assertEqual(TEMPLATE_OF[page] + ".js", entry.scripts[0])
                if page == "SIGN_IN_PAGE":
                    self.assertEqual(("sign-in.js",), entry.scripts)

    def test_every_literal_in_the_scripts_is_an_entry_and_every_entry_is_in_its_script(self) -> None:
        for script, reads in SCRIPT_READS.items():
            with self.subTest(script):
                self.assertEqual(literals(script), {read.literal for read in reads}, "a literal with no entry, or an entry the script no longer has")
        for page, entry in PAGE_READS.items():
            with self.subTest(page):
                self.assertEqual(set().union(*(literals(script) for script in entry.scripts)), {read.literal for read in entry.reads})

    def test_every_entry_resolves_to_a_row(self) -> None:
        for script, reads in SCRIPT_READS.items():
            for read in reads:
                with self.subTest(script=script, read=read.example):
                    self.assertTrue(read.example.startswith(read.literal), "the example is built from the literal")
                    self.assertIn(read.method, routes.METHODS)
                    rows = [routes.lookup(read.method, read.example.split("?")[0], shape) for shape in SHAPES]
                    self.assertTrue(any(row is not None for row in rows), f"{read.method} {read.example} is served on no shape")

    def test_a_prefix_literal_has_one_entry_for_each_route_it_builds(self) -> None:
        for script, reads in SCRIPT_READS.items():
            seen = [(read.method, read.example) for read in reads]
            self.assertEqual(len(seen), len(set(seen)), f"{script}: an example listed twice")

    def test_each_read_is_served_where_its_page_is_or_is_declared_not_asked(self) -> None:
        declared = {(page, shape, route): reason for page, shape, route, reason in NOT_ASKED_HERE}
        self.assertEqual(len(NOT_ASKED_HERE), len(declared), "a (page, shape, route) declared twice")
        used = set()
        for page, shapes in page_shapes().items():
            for shape in sorted(shapes):
                for read in PAGE_READS[page].reads:
                    key = (page, shape, read.example)
                    with self.subTest(page=page, shape=shape, read=read.example):
                        if served(read.method, read.example, shape):
                            self.assertNotIn(key, declared, "declared not asked, but it is served: a stale entry")
                        else:
                            self.assertIn(key, declared, f"{page} on {shape} asks for {read.method} {read.example}, which is not served there")
                            used.add(key)
        self.assertEqual([], sorted(set(declared) - used), "NOT_ASKED_HERE entries for a page, shape or route that do not exist")
        self.assertLessEqual({reason for reason in declared.values()}, REASONS)

    def test_a_page_with_none_of_its_data_on_a_listener_with_no_sign_in_is_not_served_there(self) -> None:      # Decision 6
        self.assertEqual([], pages_with_no_data(ROUTES))

    def test_the_rule_fails_for_a_page_that_is_served_with_none_of_its_data(self) -> None:
        row = Route("GET", "/account", "page", LOOPBACKS, "none", routes.DEFAULT_QUERY, "ACCOUNT_PAGE")
        self.assertEqual([("ACCOUNT_PAGE", "loopback"), ("ACCOUNT_PAGE", "loopback-emergency")], pages_with_no_data((*ROUTES, row)))
        row = Route("GET", "/account", "page", frozenset({"loopback"}), "none", routes.DEFAULT_QUERY, "ACCOUNT_PAGE")
        self.assertEqual([("ACCOUNT_PAGE", "loopback")], pages_with_no_data((*ROUTES, row)))

    def test_the_pages_that_pass_the_rule_are_the_ones_expected(self) -> None:
        on_loopbacks = {(row.pattern, shape): row.handler for row in ROUTES if row.kind == "page" for shape in row.shapes & LOOPBACKS}
        for shape in sorted(LOOPBACKS):
            self.assertEqual("STATUS", on_loopbacks[("/status", shape)])
            self.assertEqual("DOCS_NEED_SIGN_IN_PAGE", on_loopbacks[("/docs", shape)])      # FC-40.1b3a: its documents are read behind sign-in
            self.assertEqual("ACCOUNT_NEEDS_SIGN_IN_PAGE", on_loopbacks[("/account", shape)])
            self.assertEqual("SKILLS_NEED_SIGN_IN_PAGE", on_loopbacks[("/skills", shape)])
            self.assertNotIn(("/agent-map", shape), on_loopbacks)
        self.assertEqual("ADMIN_NEEDS_SIGN_IN_PAGE", on_loopbacks[("/admin", "loopback")])
        self.assertEqual("ADMIN", on_loopbacks[("/admin", "loopback-emergency")])
        for shape in ("socket", "network"):
            self.assertEqual("ADMIN", next(row.handler for row in ROUTES if row.pattern == "/admin" and shape in row.shapes))


class StatementTests(unittest.TestCase):
    def test_the_three_statements_say_their_words_and_load_nothing_but_the_theme(self) -> None:
        base = service.PROJECTS_NEED_SIGN_IN_PAGE
        for name, (title, heading, holds, how) in STATEMENTS.items():
            with self.subTest(name):
                body = getattr(service, name)
                self.assertIn(f"<title>ForgeCommand: {title}</title>", body)
                self.assertIn(f"<h1>{title}</h1>", body)
                self.assertIn(heading, body)
                self.assertIn(holds, body)
                self.assertIn(how, body)
                self.assertNotIn("projects", body.lower().replace("projects-need", ""))
                self.assertEqual(["/assets/theme.js"], re.findall(r'<script src="([^"]+)"', body))
                self.assertEqual(1, body.count("<script"))
                self.assertEqual(name, next(row.handler for row in ROUTES if row.shapes & LOOPBACKS and row.pattern == {"ACCOUNT": "/account", "SKILLS": "/skills", "DOCS": "/docs", "ADMIN": "/admin"}[name.split("_")[0]]))
        self.assertEqual(5, len({getattr(service, name) for name in STATEMENTS} | {base}))

    def test_work_and_sign_in_keep_the_bytes_of_the_template(self) -> None:
        template = TEMPLATES.joinpath("projects-need-sign-in.html").read_bytes()
        for shape in sorted(LOOPBACKS):
            for path in ("/work", "/sign-in", "/work/pj-0123456789abcdef", "/work/pj-0123456789abcdef/m-0123456789abcdef"):
                row = routes.lookup("GET", path, shape)
                self.assertIsNotNone(row)
                assert row is not None
                self.assertEqual("PROJECTS_NEED_SIGN_IN_PAGE", row.handler, path)
                self.assertEqual(template, getattr(service, row.handler).encode("utf-8"))


class ReadsOverHttpTests(MatrixWorld):
    def test_each_get_that_the_table_serves_is_answered_by_its_handler_on_all_four_shapes(self) -> None:
        asked = 0
        for shape in SHAPES:
            identity = IDENTITY[shape]
            unserved = self.send(shape, identity, "GET", "/api/v1/nothing")
            self.assertEqual(404, unserved["status"])
            for page, shapes in page_shapes().items():
                for read in PAGE_READS[page].reads:
                    if read.method != "GET" or not served("GET", read.example, shape):
                        continue
                    with self.subTest(shape=shape, read=read.example):
                        got = self.send(shape, identity, "GET", read.example)
                        asked += 1
                        self.assertNotEqual(self.unserved_form(unserved), self.unserved_form(got), f"GET {read.example} on {shape} is answered as if there were no such route")
        self.assertGreater(asked, 40)

    @staticmethod
    def unserved_form(answer: dict[str, Any]) -> tuple[Any, ...]:
        meaning = answer.get("json") or {}
        return (answer["status"], meaning.get("error"), meaning.get("message"), answer.get("type"))


if __name__ == "__main__":
    unittest.main()
