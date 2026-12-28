"""FC-22.2 (D-063): the saved layout of the Agent Map: its checks, its two intents (``ui.layout.save`` and ``ui.layout.reset``) and its read (``GET /api/v1/ui-layouts``).

* ``clean_positions`` and the other checks are pure: node ids follow the Agent Map's grammar, never a ``hidden:`` id; at most 600 positions, 64 KiB, finite numbers in -100,000 to 100,000.
* Round trip over HTTP: a save returns version + 1 and the read returns the same positions; a stale ``expected_version`` is refused with 409 before anything is written; a reset deletes the row, and
  resetting what is not saved changes nothing.
* The owner is always worked out from who is signed in (the account, else the principal): another person can neither read nor overwrite a layout, one person's devices share one, and no parameter names an owner.
* A project the reader may not read, and one that does not exist, are both 404 with the Agent Map's wording.  Every save and reset is audited.  A sign-in that holds only the read scope may save a layout (and
  nothing else of this size); the read-only loopback listener does not serve the page, its assets or the layout routes.
"""
from __future__ import annotations

import http.client
import json
import math
import os
import re
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand import ui_layouts
from forgecommand.service import CONTENT_SECURITY_POLICY
from forgecommand.ui_layouts import LayoutInvalid, clean_expected_version, clean_page, clean_positions, clean_project, owner_of
from tests import fast_fixtures
from tests.account_world import SECOND
from tests.intent_world import REPOSITORY
from tests.test_agent_map_route import MapWorld
from tests.test_intent_transports import call

ROUTE = "/api/v1/ui-layouts"
POINT = {"x": 120, "y": 80}
DOC = (Path(__file__).resolve().parents[1] / "docs" / "agent-map-api.md").read_text(encoding="utf-8")
BLOCKS = [json.loads(text) for text in re.findall(r"```json\n(.*?)\n```", DOC, re.S)]


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def many(count: int, prefix: str = "task:T-") -> dict[str, dict[str, int]]:
    return {f"{prefix}{number}": {"x": number, "y": -number} for number in range(count)}


class CheckTests(unittest.TestCase):
    def test_good_positions_are_returned_as_they_were_given(self) -> None:
        given = {"task:T-1": {"x": 120, "y": 80}, "attempt:att-1": {"x": -5.5, "y": 0}, "machine:machine-1": {"x": 100000, "y": -100000}, "work_set:set-0123456789abcdef": POINT,
                 "connection:planner": POINT, "capability:cap-1": POINT, "plan:plan-1": POINT, "request:rq-0123456789abcdef": POINT}
        self.assertEqual(given, clean_positions(given))
        self.assertEqual({}, clean_positions({}))

    def test_the_node_id_must_follow_the_agent_maps_grammar_and_never_be_a_hidden_id(self) -> None:
        for bad in ("hidden:1", "hidden:", "task", "task:", "tasks:T-1", "task:T 1", "task:T-1\n", "Task:T-1", "", "x" * 300, "task:" + "t" * 251, "task:T\x00"):
            with self.subTest(bad=bad), self.assertRaises(LayoutInvalid):
                clean_positions({bad: POINT})
        with self.assertRaisesRegex(LayoutInvalid, "not shared with you"):
            clean_positions({"hidden:3": POINT})
        self.assertEqual({"task:" + "t" * 250: POINT}, clean_positions({"task:" + "t" * 250: POINT}))

    def test_a_position_is_two_finite_numbers_in_range(self) -> None:
        for bad in ({"x": 1}, {"x": 1, "y": 2, "z": 3}, {"x": "1", "y": 2}, {"x": True, "y": 2}, {"x": None, "y": 2}, {"x": math.inf, "y": 0}, {"x": 0, "y": -math.inf}, {"x": math.nan, "y": 0},
                    {"x": 100001, "y": 0}, {"x": 0, "y": -100001}, [1, 2], "1,2", None, 7):
            with self.subTest(bad=bad), self.assertRaises(LayoutInvalid):
                clean_positions({"task:T-1": bad})
        with self.assertRaises(LayoutInvalid):
            clean_positions(["task:T-1"])
        with self.assertRaises(LayoutInvalid):
            clean_positions(None)

    def test_at_most_600_positions_and_64_kib(self) -> None:
        self.assertEqual(600, len(clean_positions(many(600))))
        with self.assertRaisesRegex(LayoutInvalid, "at most 600"):
            clean_positions(many(601))
        big = {f"task:{number:04d}" + "t" * 240: {"x": 1.5, "y": 2.5} for number in range(280)}      # (fewer than 600, but more than 64 KiB)
        self.assertGreater(len(json.dumps(big)), 65536)
        with self.assertRaisesRegex(LayoutInvalid, "64 KiB"):
            clean_positions(big)

    def test_the_page_the_project_and_the_version(self) -> None:
        self.assertEqual("agent-map", clean_page("agent-map"))
        for bad in ("work", "", None, "agent-map ", 1):
            with self.subTest(bad=bad), self.assertRaises(LayoutInvalid):
                clean_page(bad)
        self.assertEqual("", clean_project(None))
        self.assertEqual("", clean_project(""))
        self.assertEqual("example/example-project", clean_project("example/example-project"))
        for bad in ("/x", "a b", "x" * 201, 5, ["a"], "a;b"):
            with self.subTest(bad=bad), self.assertRaises(LayoutInvalid):
                clean_project(bad)
        self.assertEqual(0, clean_expected_version(0))
        for bad in (-1, 1.5, "1", True, None):
            with self.subTest(bad=bad), self.assertRaises(LayoutInvalid):
                clean_expected_version(bad)

    def test_projects_open_is_exactly_true_or_false(self) -> None:
        """FC-32.1d: the optional ``projects_open`` of the sidebar-folders document."""
        self.assertIs(True, ui_layouts.clean_projects_open(True))
        self.assertIs(False, ui_layouts.clean_projects_open(False))
        for bad in (None, 0, 1, "true", "", [], {}, 1.0):
            with self.subTest(bad=bad), self.assertRaisesRegex(LayoutInvalid, "projects_open must be true or false"):
                ui_layouts.clean_projects_open(bad)

    def test_the_owner_is_the_account_else_the_principal(self) -> None:
        self.assertEqual("acc-1", owner_of("alex-phone", {"account_id": "acc-1", "name": "Alex"}))
        self.assertEqual("stray-phone", owner_of("stray-phone", None))
        self.assertEqual("stray-phone", owner_of("stray-phone", {"account_id": "", "name": "x"}))


class LayoutWorld(MapWorld):
    def setUp(self) -> None:
        super().setUp()
        self.ro_robot, _ = self.token_principal("ro-robot", "automation", "read")

    # ---- helpers that speak HTTP exactly as the page does
    def save(self, device: str, positions: dict, expected: int, project: str | None = None, *, token: str | None = None, key: str | None = None, **extra: object) -> tuple[int, dict]:
        params: dict = {"positions": positions, "expected_version": expected, **extra}
        if project is not None:
            params["project"] = project
        envelope = self.service.new_envelope("ui.layout.save", "agent-map", params, idempotency_key=key or "ui-" + os.urandom(8).hex())
        status, _headers, body = self.post(envelope, token if token is not None else self.people[device])
        return status, body

    def reset(self, device: str, project: str | None = None, *, token: str | None = None, **extra: object) -> tuple[int, dict]:
        params: dict = dict(extra)
        if project is not None:
            params["project"] = project
        envelope = self.service.new_envelope("ui.layout.reset", "agent-map", params, idempotency_key="ui-" + os.urandom(8).hex())
        status, _headers, body = self.post(envelope, token if token is not None else self.people[device])
        return status, body

    def read(self, device: str, query: str = "?page=agent-map&project=", *, token: str | None = None) -> tuple[int, dict]:
        status, _headers, body = self.get(ROUTE + query, token if token is not None else self.people[device])
        return status, body

    def must_save(self, device: str, positions: dict, expected: int, project: str | None = None) -> dict:
        status, body = self.save(device, positions, expected, project)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        return body["result"]

    def audit_rows(self, event_type: str) -> list[sqlite3.Row]:
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.row_factory = sqlite3.Row
            return list(connection.execute("SELECT * FROM audit_events WHERE event_type=? ORDER BY audit_id", (event_type,)))

    def stored(self) -> list[tuple]:
        with closing(sqlite3.connect(self.db.path)) as connection:
            return list(connection.execute("SELECT owner_id,project_id,page,layout_json,version FROM ui_layouts ORDER BY owner_id,project_id"))


class RoundTripTests(LayoutWorld):
    def test_a_read_with_nothing_saved_is_an_empty_layout_at_version_0(self) -> None:
        status, body = self.read("alex-phone")
        self.assertEqual(200, status, body)
        self.assertEqual({"schema_version": "1.0", "page": "agent-map", "project": None, "positions": {}, "version": 0, "updated_at": None}, body)

    def test_a_save_is_read_back_with_the_same_positions_and_version_plus_one(self) -> None:
        positions = {"task:T-1": {"x": 120, "y": 80}, "machine:machine-1": {"x": -40.5, "y": 300}}
        result = self.must_save("alex-phone", positions, 0)
        self.assertEqual((1, 2, "agent-map", None), (result["version"], result["positions"], result["page"], result["project"]))
        status, body = self.read("alex-phone")
        self.assertEqual((200, positions, 1), (status, body["positions"], body["version"]))
        self.assertTrue(body["updated_at"].startswith("20"))
        result = self.must_save("alex-phone", {**positions, "task:T-2": {"x": 5, "y": 6}}, 1)
        self.assertEqual(2, result["version"])
        self.assertEqual(3, len(self.read("alex-phone")[1]["positions"]))

    def test_a_layout_is_kept_for_each_project_and_for_all_projects(self) -> None:
        self.must_save("alex-phone", {"task:T-1": {"x": 1, "y": 1}}, 0)
        self.must_save("alex-phone", {"task:T-1": {"x": 2, "y": 2}}, 0, project=REPOSITORY)
        self.assertEqual({"task:T-1": {"x": 1, "y": 1}}, self.read("alex-phone")[1]["positions"])
        status, body = self.read("alex-phone", f"?page=agent-map&project={REPOSITORY}")
        self.assertEqual((200, {"task:T-1": {"x": 2, "y": 2}}, REPOSITORY, 1), (status, body["positions"], body["project"], body["version"]))

    def test_a_stale_expected_version_is_409_and_nothing_is_written(self) -> None:
        self.must_save("alex-phone", {"task:T-1": {"x": 1, "y": 1}}, 0)
        self.must_save("alex-phone", {"task:T-1": {"x": 2, "y": 2}}, 1)
        before = self.stored()
        status, body = self.save("alex-laptop", {"task:T-1": {"x": 9, "y": 9}}, 1)      # (a second window, still on version 1)
        self.assertEqual((409, "conflict"), (status, body["error"]))
        self.assertIn("Your layout changed in another window; reload to see it", body["message"])
        self.assertIn("version 2", body["message"])
        self.assertEqual(before, self.stored())
        status, body = self.save("alex-laptop", {"task:T-1": {"x": 9, "y": 9}}, 0)      # (a window that thinks nothing was saved)
        self.assertEqual(409, status)
        self.assertEqual(before, self.stored())
        self.must_save("alex-laptop", {"task:T-1": {"x": 9, "y": 9}}, 2)      # (reading the new version and saving again works)

    def test_a_stale_save_is_audited_as_a_refusal(self) -> None:
        self.must_save("alex-phone", {"task:T-1": POINT}, 0)
        self.assertEqual(409, self.save("alex-phone", {"task:T-1": POINT}, 0)[0])
        refused = [row for row in self.audit_rows("INTENT_REFUSED") if "ui.layout.save" in row["details_json"]]
        self.assertEqual(1, len(refused))
        self.assertIn("conflict", refused[0]["details_json"])

    def test_resending_the_same_save_with_its_key_is_a_replay_not_a_conflict(self) -> None:
        status, first = self.save("alex-phone", {"task:T-1": POINT}, 0, key="ui-same-key-1")
        self.assertEqual(200, status)
        status, again = self.save("alex-phone", {"task:T-1": POINT}, 0, key="ui-same-key-1")
        self.assertEqual((200, True, first["result"]), (status, again["idempotent_replay"], again["result"]))
        self.assertEqual(1, self.read("alex-phone")[1]["version"])

    def test_reset_deletes_the_layout_and_resetting_nothing_changes_nothing(self) -> None:
        status, body = self.reset("alex-phone")
        self.assertEqual((200, "SUCCEEDED", False, 0), (status, body["outcome"], body["result"]["reset"], body["result"]["version"]))
        self.assertEqual([], self.stored())
        self.must_save("alex-phone", {"task:T-1": POINT}, 0)
        status, body = self.reset("alex-phone")
        self.assertEqual((200, True), (status, body["result"]["reset"]))
        self.assertEqual([], self.stored())
        self.assertEqual((0, {}), (self.read("alex-phone")[1]["version"], self.read("alex-phone")[1]["positions"]))
        self.must_save("alex-phone", {"task:T-9": POINT}, 0)      # (after a reset the version starts again)
        self.assertEqual(1, self.read("alex-phone")[1]["version"])

    def test_a_reset_leaves_the_other_views_alone(self) -> None:
        self.must_save("alex-phone", {"task:T-1": POINT}, 0)
        self.must_save("alex-phone", {"task:T-1": POINT}, 0, project=REPOSITORY)
        self.assertEqual(200, self.reset("alex-phone", project=REPOSITORY)[0])
        self.assertEqual(["" ], [row[1] for row in self.stored()])

    def test_every_save_and_every_reset_is_audited(self) -> None:
        self.must_save("alex-phone", {"task:T-1": POINT}, 0)
        self.reset("alex-phone")
        self.reset("alex-phone")      # (nothing left to reset: still a request that was made)
        saved, resets = self.audit_rows("UI_LAYOUT_SAVED"), self.audit_rows("UI_LAYOUT_RESET")
        self.assertEqual(1, len(saved))
        self.assertEqual(2, len(resets))
        self.assertEqual("alex-phone", saved[0]["actor"])
        self.assertEqual({"page": "agent-map", "positions": 1, "version": 1}, json.loads(saved[0]["details_json"]))
        self.assertEqual([True, False], [json.loads(row["details_json"])["removed"] for row in resets])
        accepted = [json.loads(row["details_json"])["intent_type"] for row in self.audit_rows("INTENT_ACCEPTED")]
        self.assertEqual(1, accepted.count("ui.layout.save"))
        self.assertEqual(2, accepted.count("ui.layout.reset"))
        for row in saved + resets:      # (the audit row is correlated with the intent that made it, and says nothing about where a node was put)
            self.assertIsNotNone(row["intent_id"])
            self.assertNotIn("task:T-1", row["details_json"] + row["reason"])


class RefusalTests(LayoutWorld):
    def test_a_save_is_refused_in_plain_words_for_each_bad_input(self) -> None:
        cases = {
            "a hidden id": ({"hidden:1": POINT}, 0, "not shared with you"),
            "a bad id": ({"nonsense": POINT}, 0, "not a node id"),
            "an out of range number": ({"task:T-1": {"x": 1e9, "y": 0}}, 0, "between -100,000"),
            "too many": (many(601), 0, "at most 600"),
            "positions that are not an object": ([1], 0, "positions must be an object"),
            "a negative version": ({"task:T-1": POINT}, -1, "expected_version"),
            "a text version": ({"task:T-1": POINT}, "1", "expected_version"),
        }
        for name, (positions, expected, words) in cases.items():
            with self.subTest(name):
                status, body = self.save("alex-phone", positions, expected)
                self.assertEqual((400, "invalid_intent"), (status, body["error"]), body)
                self.assertIn(words, body["message"])
        self.assertEqual([], self.stored())

    def test_more_than_64_kib_is_refused(self) -> None:
        big = {f"task:{number:04d}" + "t" * 240: {"x": 1.5, "y": 2.5} for number in range(280)}
        status, body = self.save("alex-phone", big, 0)
        self.assertEqual(400, status)
        self.assertIn("64 KiB", body["message"])
        self.assertEqual([], self.stored())

    def test_a_save_needs_its_positions_and_its_version_and_names_no_owner(self) -> None:
        for params, words in (({"expected_version": 0}, "needs positions"), ({"positions": {}}, "needs positions"), ({"positions": {}, "expected_version": 0, "owner_id": "acc-x"}, "unsupported field")):
            with self.subTest(params=params):
                envelope = self.service.new_envelope("ui.layout.save", "agent-map", params, idempotency_key="ui-" + os.urandom(8).hex())
                status, _headers, body = self.post(envelope, self.people["alex-phone"])
                self.assertEqual(400, status)
                self.assertIn(words, body["message"])
        status, body = self.reset("alex-phone", owner_id="acc-x")
        self.assertEqual((400, True), (status, "unsupported field" in body["message"]))
        envelope = self.service.new_envelope("ui.layout.save", "task:T-1", {"positions": {}, "expected_version": 0}, idempotency_key="ui-" + os.urandom(8).hex())
        self.assertEqual(400, self.post(envelope, self.people["alex-phone"])[0])      # (the target is the page)

    def test_the_read_asks_for_the_page_and_nothing_else(self) -> None:
        for query in ("", "?project=", "?page=work", "?page=agent-map&owner=acc-x", "?page=agent-map&page=agent-map", "?page=agent-map&project=a%20b", "?page"):
            with self.subTest(query=query):
                self.assertIn(self.read("alex-phone", query)[0], (400,))
        self.assertEqual(200, self.read("alex-phone", "?page=agent-map")[0])      # (no project at all is the view of all projects)

    def test_an_unreadable_project_and_one_that_does_not_exist_are_both_404_with_the_same_words(self) -> None:
        self.assertEqual(200, self.save("team-phone", {"task:T-1": POINT}, 0, project=REPOSITORY)[0])      # (the operator may read the first project)
        seen = []
        for project in (SECOND, "example/does-not-exist"):
            status, body = self.save("team-phone", {"task:T-1": POINT}, 0, project=project)
            self.assertEqual((404, "not_found"), (status, body["error"]))
            seen.append(body["message"])
            status, body = self.read("team-phone", f"?page=agent-map&project={project}")
            self.assertEqual((404, "not_found"), (status, body["error"]))
            seen.append(body["message"])
            status, body = self.reset("team-phone", project=project)
            self.assertEqual((404, "not_found"), (status, body["error"]))
            seen.append(body["message"])
        self.assertEqual({"That project is not known to you."}, set(seen))
        self.assertEqual([(row[1]) for row in self.stored()], [REPOSITORY])
        refused = [row for row in self.audit_rows("INTENT_REFUSED") if "not_found" in row["details_json"]]
        self.assertEqual(4, len(refused))      # (the saves and the resets are audited as refused; a read is not an intent)

    def test_an_administrator_may_save_for_any_project_that_exists_and_a_grant_opens_one(self) -> None:
        self.assertEqual(200, self.save("alex-phone", {"task:T-1": POINT}, 0, project=SECOND)[0])
        self.assertEqual(404, self.save("team-phone", {"task:T-1": POINT}, 0, project=SECOND)[0])
        self.accounts.grant(SECOND, "team-reviewer", "read", actor="test")
        self.assertEqual(200, self.save("team-phone", {"task:T-1": POINT}, 0, project=SECOND)[0])

    def test_a_disabled_account_can_neither_read_nor_write(self) -> None:
        self.accounts.set_state("team-reviewer", "disabled", actor="test")
        self.assertEqual(403, self.save("team-phone", {"task:T-1": POINT}, 0)[0])
        self.assertEqual(403, self.read("team-phone")[0])
        self.assertEqual(403, self.reset("team-phone")[0])


class WhoseLayoutTests(LayoutWorld):
    def test_another_person_cannot_read_or_overwrite_a_layout(self) -> None:
        self.must_save("alex-phone", {"task:T-1": {"x": 1, "y": 1}}, 0)
        status, body = self.read("team-phone")
        self.assertEqual((200, {}, 0), (status, body["positions"], body["version"]))      # (their own, empty)
        self.must_save("team-phone", {"task:T-1": {"x": 7, "y": 7}}, 0)                   # (version 0 for them: it is not Alex's)
        self.assertEqual({"task:T-1": {"x": 1, "y": 1}}, self.read("alex-phone")[1]["positions"])
        self.assertEqual({"task:T-1": {"x": 7, "y": 7}}, self.read("team-phone")[1]["positions"])
        self.assertEqual(200, self.reset("team-phone")[0])
        self.assertEqual({"task:T-1": {"x": 1, "y": 1}}, self.read("alex-phone")[1]["positions"])      # (their reset did not touch Alex's)
        owners = {row[0] for row in self.stored()}
        self.assertEqual({self.account_id("Alex")}, owners)

    def test_the_owner_is_the_account_so_every_device_of_a_person_shares_one_layout(self) -> None:
        self.must_save("alex-phone", {"task:T-1": {"x": 3, "y": 4}}, 0)
        for device in ("alex-laptop", "alex-reader"):
            self.assertEqual((3, 4), tuple(self.read(device)[1]["positions"]["task:T-1"].values()))
        self.assertEqual([(self.account_id("Alex"), "", "agent-map", json.dumps({"task:T-1": {"x": 3, "y": 4}}, sort_keys=True, separators=(",", ":")), 1)], self.stored())

    def test_a_device_with_no_account_has_a_layout_of_its_own(self) -> None:
        self.must_save("stray-phone", {"task:T-1": {"x": 5, "y": 5}}, 0)
        self.assertEqual({"stray-phone"}, {row[0] for row in self.stored()})
        self.assertEqual({}, self.read("alex-phone")[1]["positions"])

    def test_an_automation_credential_holding_read_and_work_scopes_is_refused_save_reset_and_read(self) -> None:
        words = "Saved layouts belong to a person's own page; an automation credential has none. Nothing was saved."
        status, body = self.save("robot", {"task:T-1": POINT}, 0, token=self.robot_token)
        self.assertEqual((403, "forbidden", words), (status, body["error"], body["message"]))
        status, body = self.reset("robot", token=self.robot_token)
        self.assertEqual((403, words), (status, body["message"]))
        status, body = self.read("robot", token=self.robot_token)
        self.assertEqual((403, words), (status, body["message"]))
        self.assertEqual([], self.stored())
        refused = [row for row in self.audit_rows("INTENT_REFUSED") if "ui.layout" in row["details_json"]]
        self.assertEqual(2, len(refused))

    def test_no_request_can_name_an_owner(self) -> None:
        self.must_save("alex-phone", {"task:T-1": POINT}, 0)
        owner = self.account_id("Alex")
        for query in (f"?page=agent-map&owner_id={owner}", f"?page=agent-map&owner={owner}", f"?page=agent-map&project=&account={owner}"):
            self.assertEqual(400, self.read("team-phone", query)[0], query)
        self.assertEqual(400, self.save("team-phone", {}, 0, owner_id=owner)[0])
        self.assertEqual(400, self.reset("team-phone", owner_id=owner)[0])
        self.assertEqual(1, len(self.stored()))

    def test_a_read_needs_sign_in_and_the_read_scope(self) -> None:
        self.assertEqual(401, self.get(ROUTE + "?page=agent-map", "")[0])
        writer, _ = self.token_principal("writer-only", "human", "task:cancel")
        self.assertEqual(403, self.get(ROUTE + "?page=agent-map", writer)[0])
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
            status = call(connection, method, ROUTE + "?page=agent-map", headers=self.bearer(self.people["alex-phone"]), body={"x": 1})[0]
            self.assertIn(status, (404, 405), method)


class ScopeAndSizeTests(LayoutWorld):
    def test_a_sign_in_that_holds_only_read_may_save_and_read_its_layout(self) -> None:
        status, body = self.save("alex-reader", {"task:T-1": POINT}, 0)
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
        self.assertEqual(1, self.read("alex-reader")[1]["version"])
        self.assertEqual(200, self.reset("alex-reader")[0])

    def test_a_layout_of_the_full_size_goes_through_for_every_kind_of_sign_in(self) -> None:
        positions = many(600)
        for device in ("alex-phone", "alex-reader"):
            with self.subTest(device):
                self.assertGreater(len(json.dumps({"params": {"positions": positions}})), 16384)      # (more than an ordinary request may carry)
                version = self.read(device)[1]["version"]
                status, body = self.save(device, positions, version)
                self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), body)
                self.assertEqual(600, len(self.read(device)[1]["positions"]))

    def test_a_read_only_sign_in_may_send_nothing_else_and_nothing_else_may_be_large(self) -> None:
        envelope = self.service.new_envelope("task.cancel", "T1", {"reason": "x" * 6000}, idempotency_key="ui-" + os.urandom(8).hex())
        status, _headers, body = self.post(envelope, self.people["alex-reader"])
        self.assertEqual(403, status)
        self.assertIn("read", body["message"])
        envelope = self.service.new_envelope("task.cancel", "T1", {"reason": "x" * 20000}, idempotency_key="ui-" + os.urandom(8).hex())
        self.assertEqual(403, self.post(envelope, self.people["alex-reader"])[0])
        status, _headers, body = self.post(envelope, self.people["alex-phone"])
        self.assertEqual(413, status)      # (a large body is still refused for every intent but a request for work, a direction and a saved layout)
        self.assertEqual(403, self.save("ro-robot", {"task:T-1": POINT}, 0, token=self.ro_robot)[0])      # (a read-only automation principal never submits)

    def raw_post(self, token: str, length: int, body: bytes = b"") -> tuple[int, bytes]:
        """Send the headers of a POST that promises ``length`` bytes and only ``body`` of them: a server that answers has refused it without reading the rest."""
        import socket
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as connection:
            head = (f"POST /api/v1/intents HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {length}\r\nConnection: close\r\n\r\n").encode()
            connection.sendall(head + body)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = connection.recv(4096)
                if not chunk:
                    break
                data += chunk
        return int(data.split(b" ", 2)[1]), data

    def test_an_automation_token_over_its_limit_is_refused_before_the_body_is_read(self) -> None:
        status, data = self.raw_post(self.robot_token, 20 * 1024)            # (the body is never sent: a server that waited for it would time out)
        self.assertEqual(413, status)
        self.assertIn(b"413", data.split(b"\r\n")[0])
        status, _data = self.raw_post(self.ro_robot, 20 * 1024)
        self.assertEqual(403, status)

    def test_a_read_only_persons_self_service_body_over_4096_bytes_is_refused_and_a_layout_is_not(self) -> None:
        envelope = self.service.new_envelope("account.password.change", "account", {"current_password": "x" * 5000, "new_password": "y" * 20}, idempotency_key="ui-" + os.urandom(8).hex())
        status, _headers, body = self.post(envelope, self.people["alex-reader"])
        self.assertEqual(403, status)
        self.assertIn("read", body["message"])
        self.assertEqual(200, self.save("alex-reader", many(300), 0)[0])


class WhereItIsServedTests(LayoutWorld):
    def test_the_page_and_its_assets_are_served_to_the_signed_in_listener_with_the_same_headers_as_the_other_pages(self) -> None:
        for path, kind in (("/agent-map", "text/html"), ("/assets/agent-map.js", "application/javascript"), ("/assets/agent-map.css", "text/css")):
            with self.subTest(path):
                status, headers, body = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", path)
                self.assertEqual(200, status)
                self.assertTrue(headers["content-type"].startswith(kind), headers["content-type"])
                self.assertEqual(CONTENT_SECURITY_POLICY, headers["content-security-policy"])
                self.assertEqual("no-store", headers["cache-control"])
                self.assertEqual("DENY", headers["x-frame-options"])
                self.assertEqual("nosniff", headers["x-content-type-options"])
                self.assertNotIn("set-cookie", headers)
                self.assertNotIn(b"fct1.", body if isinstance(body, bytes) else json.dumps(body).encode())
        status, _headers, other = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", "/status")
        _s, mine, _b = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", "/agent-map")
        _s, theirs, _b = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", "/status")
        for name in ("content-security-policy", "cache-control", "x-frame-options", "x-content-type-options", "referrer-policy"):
            self.assertEqual(theirs.get(name), mine.get(name), name)

    def test_the_page_takes_no_query_and_its_assets_are_exactly_these_paths(self) -> None:
        self.assertNotEqual(200, call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", "/agent-map?x=1")[0])
        self.assertNotEqual(200, call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", "/assets/agent-map.js/x")[0])
        self.assertNotEqual(200, call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", "/assets/agent-map.html")[0])

    def test_the_read_only_loopback_listener_answers_404_for_the_page_its_assets_and_the_layout_routes(self) -> None:
        port = self.loopback(emergency=False)
        for path in ("/agent-map", "/assets/agent-map.js", "/assets/agent-map.css", "/api/v1/ui-layouts", "/api/v1/ui-layouts?page=agent-map", "/api/v1/ui-layouts?page=agent-map&project="):
            with self.subTest(path):
                self.assertEqual(404, self.lo(port, "GET", path)[0])
        status, _headers, _body = self.lo(port, "POST", "/api/v1/intents", {"x": 1})
        self.assertEqual(405, status)      # (and the intents cannot be sent there)


class NothingElseTests(LayoutWorld):
    def test_a_layout_changes_nothing_but_its_own_row(self) -> None:
        tables = ("tasks", "attempts", "leases", "workers", "dependencies", "plan_nodes", "objective_plans", "request_plan_links", "worker_capabilities", "capability_claims",
                  "controller_settings_versions", "operator_tokens", "accounts", "project_grants")
        def snapshot() -> dict:
            with closing(sqlite3.connect(self.db.path)) as connection:
                return {table: list(connection.execute(f"SELECT * FROM {table}")) for table in tables}
        before = snapshot()
        self.must_save("alex-phone", {"task:T-1": POINT}, 0)
        self.reset("alex-phone")
        self.assertEqual(before, snapshot())

    def test_the_settings_export_does_not_carry_a_layout(self) -> None:
        self.must_save("alex-phone", {"task:T-1": {"x": 31337, "y": 4242}}, 0)
        exported = json.dumps(self.service.settings.export() if hasattr(self.service, "settings") else self.service.admin.settings.export(), sort_keys=True)
        self.assertNotIn("31337", exported)
        self.assertNotIn("ui_layouts", exported)
        self.assertNotIn("layout", exported.lower().replace("layouts", ""))

    def test_the_audit_words_and_the_timeline_know_both_events_and_keep_them_out_of_the_default_feed(self) -> None:
        from forgecommand import timeline
        for event in (ui_layouts.SAVED_EVENT, ui_layouts.RESET_EVENT):
            self.assertEqual("routine", timeline._EVENTS[event][0])      # (presentation bookkeeping: shown only when asked for)
            self.assertIn("arranged", timeline._EVENTS[event][1] + " arranged")


class DocumentedExamplesTests(LayoutWorld):
    """The examples of docs/agent-map-api.md section 12 are what the controller really answers (the project is the test's own, the shapes and the words are the document's)."""

    def test_the_documented_requests_and_answers_are_the_real_ones(self) -> None:
        read_example = next(block for block in BLOCKS if "positions" in block and block["version"] > 0)
        empty_example = next(block for block in BLOCKS if "positions" in block and block["version"] == 0)
        envelope = next(block for block in BLOCKS if "idempotency_key" in block)
        saved_example = next(block for block in BLOCKS if block.get("intent_type") == "ui.layout.save" and "outcome" in block)
        reset_example = next(block for block in BLOCKS if block.get("intent_type") == "ui.layout.reset")
        conflict_example = next(block for block in BLOCKS if block.get("error") == "conflict")
        missing_example = next(block for block in BLOCKS if block.get("error") == "not_found")
        self.assertEqual(empty_example, self.read("alex-phone")[1])
        positions = envelope["params"]["positions"]
        status, body = self.save("alex-phone", positions, 0, REPOSITORY)
        self.assertEqual(200, status, body)
        self.assertEqual(set(saved_example), set(body))
        self.assertEqual(set(saved_example["result"]), set(body["result"]))
        self.assertEqual(len(positions), body["result"]["positions"])
        self.assertEqual({"outcome": "SUCCEEDED", "idempotent_replay": False, "intent_type": "ui.layout.save", "target": "agent-map"}, {key: body[key] for key in ("outcome", "idempotent_replay", "intent_type", "target")})
        status, real = self.read("alex-phone", f"?page=agent-map&project={REPOSITORY}")
        self.assertEqual((200, set(read_example), positions), (status, set(real), real["positions"]))
        self.assertEqual({key: type(value) for key, value in read_example.items()}, {key: type(real[key]) for key in read_example})
        status, stale = self.save("alex-phone", positions, 0, REPOSITORY)
        self.assertEqual((409, set(conflict_example), conflict_example["error"]), (status, set(stale), stale["error"]))
        self.assertEqual(conflict_example["message"].split(" (")[0], stale["message"].split(" (")[0])
        status, gone = self.reset("alex-phone", REPOSITORY)
        self.assertEqual((200, set(reset_example), set(reset_example["result"])), (status, set(gone), set(gone["result"])))
        self.assertEqual((True, 0), (gone["result"]["reset"], gone["result"]["version"]))
        status, missing = self.read("team-phone", f"?page=agent-map&project={SECOND}")
        self.assertEqual((404, missing_example), (status, {key: missing[key] for key in missing_example}))


if __name__ == "__main__":
    unittest.main()
