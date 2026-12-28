"""FC-22.5 (D-068): the acceptance suite of the Agent Map, one test (or a small class) for each observable criterion of ECOSYSTEM_PLAN section 10.

Every test goes through the real service: a real controller root and database, the HTTP read ``GET /api/v1/agent-map`` and the intent pipeline (``POST /api/v1/intents``), with fake runtimes (a
fake pane runtime that exits late or never, a fake planner and a fake model endpoint) as the earlier packages used.  The pure builder matrix of FC-22.4 is not repeated here: these tests show that
what the builder promises is what a person gets over HTTP.

====  =====================================================================================================  =====================================================================
 A1   Every state in the table is reproducible with fakes                                                     ``A1EveryStateIsReproducible``
 A2   Steering gives an orange node only on re-plan, and only for the steered task                            ``A2SteeringTurnsOneNodeOrangeOnlyOnAReplan``
 A3   Approval of revision N is refused after revision N+1 exists                                            ``A3AnOlderRevisionCannotBeApproved``
 A4   Stop shows its three states against a runtime that exits late or never                                 ``A4TheThreeStopStates``
 A5   Red nodes show the cause words of the stopped-work summary                                             ``A5RedNodesSpeakTheStoppedWorkWords``
 A6   Respond reaches the same handlers as the Work page (same plan and corrected plan)                      ``A6RespondReachesTheWorkPageHandlers``
 A7   Red and orange at once render both                                                                     ``A7RedAndOrangeAtOnce``
 A8   Recovery with an unavailable dependency stays red, names it and allows another response                ``A8AnUnavailableDependencyIsNamed``
 A9   Every edge's task link opens the right task                                                            ``A9EveryEdgeLinkOpensItsTask``
 A10  Capability assignment (skills, tool connections) is listed in the panel                                ``A10CapabilityAssignmentIsInThePanel``
 A11  The layout is saved per account and project and survives a restart                                     ``A11TheLayoutSurvivesARestart``
 A12  Map, command line and Work page write the same audit rows                                              ``A12SameAuditRows``
====  =====================================================================================================  =====================================================================

One clock.  Every time-dependent test reads the map on the service's own ``MovableClock`` (``self.clock``: the wall clock plus an offset the test moves), and places "now" relative to a time the
controller RECORDED (the audit row of the stop request, the expiry of a plan).  No test compares a recorded time with a separate ``datetime.now`` of its own (the FC-22.4 race).

Command line.  Every action has a command (FC-22.6): ``task cancel``, ``task retry-with-directions``, ``task hold``, ``task release-hold``, ``requests direction`` and ``changeset stop``.  The
comparison runs the real ``forgecommand`` entry point (``cli.main``) against the same root, and compares the audit event types it writes with the map's envelope and the Work page's (or, where the Work
page has no control, the same intent sent without the map's ``attempt_id``).
"""
from __future__ import annotations

import http.client
import contextlib
import io
import json
import os
import time
import unittest
from contextlib import redirect_stderr
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import jsonschema

from forgecommand import agent_map, stopped_work, visibility
from forgecommand.cli import _controller_intents, _submit_local, build_parser, main
from forgecommand.controller import Controller
from forgecommand.errors import ConductorError
from forgecommand.intents import IntentService, OperatorTokens
from forgecommand.service import build_api_server
from forgecommand.settings_store import STOP_UNCONFIRMED, SettingsStore
from forgecommand.skill_loading import CapabilityUnavailable
from forgecommand.stopped_work import StoppedWork
from tests import fast_fixtures
from tests.account_world import SECOND
from tests.group_world import GroupWorld
from tests.intent_world import REPOSITORY
from tests.test_admin_pages import run_node
from tests.test_agent_map_actions_page import PRELUDE as ACTION_PRELUDE
from tests.test_agent_map_page import MAP_NODE, page_elements
from tests.test_attempt_binding import BindingWorld
from tests.test_capability_views import GIVEN_CONNECTION, GIVEN_SKILL, ViewWorld, frozen
from tests.test_intent_transports import call
from tests.test_plan_checks import RUNNABLE
from tests.test_steering import DIRECTION
from tests.test_stopped_work import StoppedWorld
from tests.test_ui_layouts import LayoutWorld

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schemas" / "agent-map-v1.schema.json").read_text(encoding="utf-8"))
ROUTE = "/api/v1/agent-map"
WAIT_WORDS = agent_map.REVIEW_REQUIRED_WORDS


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def page(case: unittest.TestCase, answer: dict, body: str, shell: str = "") -> dict:
    """Run the real ``agent-map.js`` under node against a fake page and ``answer`` (a REAL answer of the service, not the documented fixture), then ``body``; the last line it prints is the result."""
    script = MAP_NODE.replace("%PAGE%", json.dumps(page_elements())).replace("%FIXTURE%", json.dumps(answer))
    return run_node(case, script + shell + "\n(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})().catch(e=>{console.error(e&&e.stack||e);process.exit(1);});", "agent-map.js")


def cli_intent(world: Any, argv: tuple[str, ...], intent: str | None = None, expect: int = 0) -> tuple[str, str]:
    """Run the real ``forgecommand`` entry point against the world's root (JSON output); return ``(id of the one intent of that type it wrote, or "", its standard output)``."""
    before = {row["intent_id"] for row in world.intent_rows()}
    out, err = io.StringIO(), io.StringIO()
    with patch.dict(os.environ, {"FORGECOMMAND_OUTPUT": "json"}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        status = main(["--root", str(world.root), *argv])
    world.assertEqual(expect, status, out.getvalue() + err.getvalue())
    found = [row["intent_id"] for row in world.intent_rows() if row["intent_id"] not in before and (intent is None or row["intent_type"] == intent)]
    world.assertLessEqual(len(found), 1, found)
    return (found[0] if found else ""), out.getvalue()


def orange(node: dict) -> bool:
    """Orange on the page: the condition ``REVIEW_REQUIRED`` (a task that is not red) or the badge ``REVIEW_REQUIRED`` beside a red condition."""
    return node.get("condition") == "REVIEW_REQUIRED" or node.get("badge") == "REVIEW_REQUIRED"


class AcceptanceWorld(BindingWorld, StoppedWorld):
    """The real service with a fake planner, a fake model endpoint and a fake pane runtime, and the helpers every criterion uses."""

    def setUp(self) -> None:
        super().setUp()
        self.validator = jsonschema.Draft202012Validator(SCHEMA)
        self.reader, _ = self.token_principal("acceptance-reader", "human", "read", seconds=300 * 86_400)      # (lives past every move of the clock a test makes)

    # ---- the read: HTTP, validated against the published schema
    def read_map(self, query: str = "", token: str | None = None) -> dict:
        status, _headers, body = self.get(ROUTE + query, token if token is not None else self.reader)
        self.assertEqual(200, status, body)
        self.validator.validate(body)
        return body

    def record_audit(self, connection: Any, task_id: str, event_type: str, details: dict | None = None) -> None:
        """One audit row for a task, as the controller writes it (the same columns, so the approval rule reads it exactly as it reads a person's approval)."""
        connection.execute(
            "INSERT INTO audit_events(occurred_at,actor,event_type,repository_id,task_id,reason,policy_version,controller_version,details_json) VALUES(?,?,?,?,?,?,?,?,?)",
            (datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), "person", event_type, REPOSITORY, task_id, "test", "test", "test", json.dumps(details or {})))

    def history(self) -> str:
        """Every task that was touched in the last day, ended or not: the one query that shows red, orange and finished work together."""
        since = (datetime.now(UTC) + self.clock.offset - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return f"?filter=history&since={since}"

    def nodes(self, body: dict) -> dict[str, dict]:
        return {node["id"]: node for node in body["nodes"]}

    def task_node(self, body: dict, task_id: str) -> dict:
        found = [node for node in body["nodes"] if node.get("task_id") == task_id and node["kind"] == "task"]
        self.assertEqual(1, len(found), f"task {task_id} is not on the map")
        return found[0]

    # ---- the one clock
    def place_clock(self, recorded: str, seconds_after: float) -> datetime:
        """Move the service's clock so that it reads ``recorded`` plus ``seconds_after`` (``recorded`` is a time the controller wrote down)."""
        wanted = datetime.fromisoformat(recorded).astimezone(UTC) + timedelta(seconds=seconds_after)
        self.clock.offset = wanted - datetime.now(UTC)
        return wanted

    def stop_requested_at(self, task_id: str) -> str:
        rows = self.db.query("SELECT occurred_at FROM audit_events WHERE task_id=? AND event_type='TASK_STATE_CHANGED' AND details_json LIKE '%\"CANCEL_REQUESTED\"%' ORDER BY audit_id DESC LIMIT 1",
                             (task_id,))
        self.assertTrue(rows, "the controller recorded no stop request")
        return str(rows[0]["occurred_at"])

    def set_stop_deadline(self, seconds: int) -> None:
        store = SettingsStore(self.db)
        store.change({STOP_UNCONFIRMED: seconds}, based_on=store.current().version, actor="admin", reason="a short deadline for the acceptance test", may_remove_lock=False)

    # ---- a fake pane runtime that never exits, or exits late
    def runtime_never_exits(self) -> list[str]:
        asked: list[str] = []

        def refuse(workspace_id: str, *args: Any, **kwargs: Any) -> dict:
            asked.append(workspace_id)
            raise ConductorError("the runtime did not answer")
        self.controller.herdr.close_workspace = refuse
        return asked

    def runtime_exits(self) -> None:
        self.controller.herdr.close_workspace = lambda *args, **kwargs: {}

    # ---- records
    def decision_of(self, request_id: str) -> str | None:
        """What the planner decided (the controller records it on the direction; the decision is made right after the intent is accepted)."""
        deadline = time.monotonic() + 10
        while True:
            decision = self.directions(request_id)[-1]["decision"]
            if decision is not None or time.monotonic() > deadline:
                return decision
            time.sleep(0.05)

    def state_of(self, task_id: str) -> str:
        return str(self.db.query("SELECT state FROM tasks WHERE task_id=?", (task_id,))[0]["state"])

    def attempt_ids(self, task_id: str) -> list[str]:
        return [row["attempt_id"] for row in self.db.query("SELECT attempt_id FROM attempts WHERE task_id=? ORDER BY attempt_number", (task_id,))]

    def event_types(self, intent_id: str) -> list[str]:
        return [row["event_type"] for row in self.db.query("SELECT event_type FROM audit_events WHERE intent_id=? ORDER BY audit_id", (intent_id,))]

    def corrected_plan(self, task_id: str, request_id: str, directions: str = "check with python3 -m py_compile") -> dict:
        """The task stopped for a plan defect and a person asked for a corrected plan: it waits for a person to confirm (revision 1 of the correction)."""
        self.stop(task_id, "plan")
        self.script = [["python3 -m py_compile x.py"]]
        status, body = self.post_intent("task.retry_with_directions", task_id, {"directions": directions})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        view = self.view(request_id)
        self.assertEqual("PLAN_READY", view["state"])
        return view

    def confirm_plan(self, view: dict) -> tuple[int, dict]:
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            return self.intent("work.confirm", view["plan_id"], {"plan_digest": view["plan"]["plan_digest"]})


# ============================================================================================ A1: every state of the table, over the real service
class A1EveryStateIsReproducible(AcceptanceWorld):
    """Each of the sixteen conditions and each corrected-plan badge, on a node the real controller built from real records, read over HTTP.  Work is made the way people and runtimes make it: requests
    that are asked for, planned and confirmed, a worker that is really dispatched (a fake pane runtime), stops and holds that go through the intent pipeline, corrected plans that wait for a
    person, and the stored states of the controller (``ACCEPTED``, ``FAILED``, a state this version does not know).  The reads are taken at the moments the conditions exist (a stop request is
    "requested" first and "unable to confirm" later), and the union of what they show is the whole table."""

    def make_agents_available(self) -> None:
        """The fake fleet: two worker capabilities that report in (fresh observation) and one that does not (as the controller's own records would say)."""
        now = datetime.now(UTC)
        with self.db.transaction() as connection:
            for capability in ("omp-acp:local-primary", "omp-acp:local-small"):
                connection.execute("UPDATE worker_capabilities SET availability='AVAILABLE',observed_at=?,stale_after=? WHERE capability_id=?",
                                   ((now - timedelta(minutes=1)).isoformat(timespec="seconds"), (now + timedelta(days=2)).isoformat(timespec="seconds"), capability))
            connection.execute("UPDATE worker_capabilities SET availability='UNAVAILABLE' WHERE capability_id='omp-acp:local-large'")

    def claim_capability(self, task_id: str, capability: str) -> None:
        """The controller-owned runtime claims the capability of the endpoint it uses; the pane runtime of this fake claims its own, so the claim is pointed at the endpoint's capability."""
        with self.db.transaction() as connection:
            connection.execute("UPDATE capability_claims SET capability_id=? WHERE task_id=?", (capability, task_id))

    def conditions(self, body: dict) -> dict[str, list[dict]]:
        out: dict[str, list[dict]] = {}
        for node in body["nodes"]:
            if "condition" in node:
                out.setdefault(node["condition"], []).append(node)
        return out

    def test_every_condition_and_the_badges_all_appear_on_nodes_built_by_the_real_controller(self) -> None:
        self.set_stop_deadline(30)
        shown: dict[str, dict] = {}                     # condition -> the first node that showed it
        by_condition: dict[str, set[str]] = {}          # condition -> every task that showed it
        badges: dict[str, dict] = {}

        def collect(body: dict) -> None:
            for node in body["nodes"]:
                if "condition" in node and not node.get("anonymous"):
                    shown.setdefault(node["condition"], node)
                    by_condition.setdefault(node["condition"], set()).add(str(node.get("task_id") or node["id"]))
                if node.get("badge"):
                    badges.setdefault(node["badge"], node)

        # ---- the work, by its own route
        _request, running = self.running_request("Tidy the docs", real=True)                      # RUNNING, with a live attempt on the fake fleet
        self.make_agents_available()                                                              # (after the dispatch: it looks at the fleet itself)
        self.claim_capability(running, "omp-acp:local-primary")
        _request, held_running = self.running_request("Tidy the notes")                           # marked running; a person holds it
        status, body = self.send("task.hold", held_running, {"mode": "FINISH_STEP", "reason": "look at the plan first"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        status, body = self.send("task.hold", "T1", {"mode": "FINISH_STEP", "reason": "not yet"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)                     # HELD: a queued task a person holds
        steered_request, steered = self.running_request("Tidy the readme")                        # steered: the planner decides a re-plan (a corrected plan waits)
        self.steer_content = json.dumps({"apply": "replan", "reason": "The approach changes."})
        status, _headers, body = self.act("request.direction", steered_request, {"direction": DIRECTION})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("replan", self.decision_of(steered_request))
        blocked_request, blocked_with_plan, _view = self.confirmed_with("Fix the docs")           # stopped for a plan defect, and a corrected plan waits: red + orange badge
        self.corrected_plan(blocked_with_plan, blocked_request)
        replanning_request, replanning, _view = self.confirmed_with("Fix the notes")              # stopped, and a corrected plan is still being prepared
        self.stop(replanning, "plan")
        self.script = [["python3 -m py_compile x.py"]]
        with patch.object(type(self.service.work_plans), "_plan", lambda *args, **kwargs: None):
            self.post_intent("task.retry_with_directions", replanning, {"directions": "check with python3 -m py_compile"})
        plain_blocked = self.fresh("B-1")
        self.stop(plain_blocked, "worker", state="BLOCKED", attempts=1)                           # BLOCKED: stopped with a recorded cause
        waiting = self.fresh("W-1")                                                                # WAITING
        unknown = self.fresh("U-1")
        approved_task = self.fresh("P-1")
        failed = "T4"
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state='SOMETHING_NEW' WHERE task_id=?", (unknown,))      # a state this version does not know (written by a newer one)
            connection.execute("UPDATE tasks SET state='HUMAN_APPROVAL_REQUIRED' WHERE task_id='T2'")      # NEEDS_PERSON
            connection.execute("UPDATE tasks SET state='HUMAN_APPROVAL_REQUIRED' WHERE task_id=?", (approved_task,))      # APPROVED_NOT_PUBLISHED, once an approval is recorded (next line)
            self.record_audit(connection, approved_task, "TASK_APPROVED")
            connection.execute("UPDATE tasks SET state='ACCEPTED' WHERE task_id='T3'")                     # DONE
            connection.execute("UPDATE tasks SET state='FAILED' WHERE task_id=?", (failed,))               # FAILED: no cause recorded
        # ---- read 1: everything that exists without a stop
        body = self.read_map(self.history())
        collect(body)
        expect = {"RUNNING": running, "HOLD_REQUESTED": held_running, "HELD": "T1", "BLOCKED": plain_blocked, "REVIEW_REQUIRED": steered, "NEEDS_PERSON": "T2", "APPROVED_NOT_PUBLISHED": approved_task, "WAITING": waiting,
                  "DONE": "T3", "FAILED": failed, "UNKNOWN": unknown}
        for condition, task_id in expect.items():
            with self.subTest(condition=condition):
                self.assertIn(task_id, by_condition[condition], f"{condition} should be shown by {task_id}")
        self.assertEqual("REVIEW_REQUIRED", self.task_node(body, blocked_with_plan)["badge"])      # (red stays red; the badge is beside it)
        self.assertEqual(("BLOCKED", "REVIEW_REQUIRED"), (self.task_node(body, blocked_with_plan)["condition"], self.task_node(body, blocked_with_plan)["badge"]))
        self.assertEqual(("BLOCKED", "REPLANNING"), (self.task_node(body, replanning)["condition"], self.task_node(body, replanning)["badge"]))
        self.assertEqual("ACTIVE_AGENT", self.nodes(body)["capability:omp-acp:local-primary"]["condition"])
        self.assertEqual("IDLE", self.nodes(body)["capability:omp-acp:local-small"]["condition"])
        self.assertEqual("UNAVAILABLE", self.nodes(body)["capability:omp-acp:local-large"]["condition"])
        # ---- read 2 and 3: the running task is stopped through the map, by a runtime that never answers
        self.runtime_never_exits()
        self.assertEqual("FAILED", self.send("task.cancel", running, {"attempt_id": self.current(running), "reason": "Canceled in the test"})[1]["outcome"])
        requested = self.stop_requested_at(running)
        self.place_clock(requested, 10)
        collect(self.read_map())
        self.assertEqual("STOP_REQUESTED", self.task_node(self.read_map(), running)["condition"])
        self.place_clock(requested, 90)
        collect(self.read_map())
        self.assertEqual("STOP_UNCONFIRMED", self.task_node(self.read_map(), running)["condition"])
        # ---- read 4: the corrected plans were not confirmed for 30 minutes
        self.place_clock(requested, 31 * 60)
        late = self.read_map()
        collect(late)
        self.assertEqual("PLAN_EXPIRED", self.task_node(late, blocked_with_plan)["badge"])
        # ---- read 5: the runtime exits after all
        self.place_clock(requested, 120)
        self.runtime_exits()
        self.assertEqual("SUCCEEDED", self.send("task.cancel", running, {"attempt_id": self.current(running), "reason": "Canceled in the test"})[1]["outcome"])
        self.clock.offset = timedelta(seconds=5)
        collect(self.read_map(self.history()))
        self.assertEqual("STOPPED", self.task_node(self.read_map(self.history()), running)["condition"])
        # ---- the whole table, and nothing outside it
        self.assertEqual(set(agent_map.CONDITIONS), set(shown))
        self.assertEqual(set(agent_map.BADGES), set(badges))
        for condition, node in shown.items():
            self.assertTrue(node["condition_words"], condition)

    def confirmed_with(self, text: str) -> tuple[str, str, dict]:
        self.script = [[RUNNABLE]]
        request_id, view = self.confirmed_request(text)
        return request_id, view["tasks"][0]["task_id"], view


# ============================================================================================ A4: the three stop states
class F19ApprovedInShadowMode(AcceptanceWorld):
    """Row 11e F19: after a person approves a task in SHADOW mode the task stays in its decision state, and the map says so with its own condition, never NEEDS_PERSON."""

    def waiting_for(self, task_id: str, state: str = "HUMAN_APPROVAL_REQUIRED") -> str:
        self.fresh(task_id)
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (state, task_id))
        return task_id

    def node(self, task_id: str) -> dict:
        return self.task_node(self.read_map(), task_id)

    def test_an_approved_task_is_approved_not_published_and_needs_no_person(self) -> None:
        for state in ("HUMAN_APPROVAL_REQUIRED", "PUBLICATION_REVIEW_REQUIRED"):
            task_id = self.waiting_for(f"F19-{state[:5]}", state)
            self.assertEqual("NEEDS_PERSON", self.node(task_id)["condition"], state)
            with self.db.transaction() as connection:
                self.record_audit(connection, task_id, "TASK_APPROVED")
            node = self.node(task_id)
            self.assertEqual("APPROVED_NOT_PUBLISHED", node["condition"], state)
            self.assertNotIn("needs_human", node)
            self.assertIn("Approved, not published", node["condition_words"])

    def test_an_approval_made_stale_by_a_new_decision_needs_a_person_again(self) -> None:
        task_id = self.waiting_for("F19-stale")
        with self.db.transaction() as connection:
            self.record_audit(connection, task_id, "TASK_APPROVED")
        self.assertEqual("APPROVED_NOT_PUBLISHED", self.node(task_id)["condition"])
        with self.db.transaction() as connection:      # a new candidate: the task reached its decision state again after the approval
            self.record_audit(connection, task_id, "TASK_STATE_CHANGED", {"to": "HUMAN_APPROVAL_REQUIRED"})
        node = self.node(task_id)
        self.assertEqual("NEEDS_PERSON", node["condition"])
        self.assertTrue(node["needs_human"])

    def test_an_unapproved_task_stays_needs_a_person(self) -> None:
        node = self.node(self.waiting_for("F19-plain"))
        self.assertEqual(("NEEDS_PERSON", True), (node["condition"], node["needs_human"]))


class A4TheThreeStopStates(AcceptanceWorld):
    """A person stops running work.  The runtime is a fake pane runtime the controller asks to close: one that never answers, and one that answers late."""

    def stop_through_the_map(self, task_id: str) -> tuple[int, dict]:
        return self.send("task.cancel", task_id, {"attempt_id": self.current(task_id), "reason": "Canceled in the test"})

    def test_a_runtime_that_never_exits_is_stop_requested_and_then_unable_to_confirm_and_never_stopped(self) -> None:
        self.set_stop_deadline(30)
        _request, task_id = self.running_request(real=True)
        asked = self.runtime_never_exits()
        status, body = self.stop_through_the_map(task_id)
        self.assertEqual(422, status, body)
        self.assertEqual("FAILED", body["outcome"], body)                                    # (the controller could not confirm the worker stopped: it says so, it does not pretend)
        self.assertIn("worker stop could not be confirmed", body["error"]["message"])
        self.assertEqual(1, len(asked))
        self.assertEqual("CANCEL_REQUESTED", self.state_of(task_id))
        requested = self.stop_requested_at(task_id)
        # 1. a stop was asked for 10 seconds ago and the deadline is 30: "Stop requested", in red, and never "Stopped"
        self.place_clock(requested, 10)
        node = self.task_node(self.read_map(), task_id)
        self.assertEqual(("STOP_REQUESTED", "Stop requested", "CANCEL_REQUESTED"), (node["condition"], node["condition_words"], node["state"]))
        self.assertNotIn("stopped_by_kind", node)
        # 2. 60 seconds after the request: past the deadline, with nothing proving the worker stopped: "Unable to confirm"
        self.place_clock(requested, 60)
        node = self.task_node(self.read_map(), task_id)
        self.assertEqual(("STOP_UNCONFIRMED", agent_map.STOP_UNCONFIRMED_WORDS), (node["condition"], node["condition_words"]))
        # 3. a day later it still is: time alone never makes a stop "Stopped"
        self.place_clock(requested, 86_400)
        late = self.read_map()
        self.assertEqual("STOP_UNCONFIRMED", self.task_node(late, task_id)["condition"])
        attempts = [node for node in late["nodes"] if node["kind"] == "attempt" and node.get("task_id") == task_id]
        self.assertEqual(["RUNNING"], [node["state"] for node in attempts])                    # (the attempt has not ended; the map shows the controller's record, not a hope)
        self.assertEqual("CANCEL_REQUESTED", self.state_of(task_id))                           # (and showing "Unable to confirm" changed nothing)

    def test_a_runtime_that_exits_late_is_unconfirmed_until_it_does_and_then_stopped(self) -> None:
        self.set_stop_deadline(30)
        _request, task_id = self.running_request(real=True)
        self.runtime_never_exits()
        self.assertEqual("FAILED", self.stop_through_the_map(task_id)[1]["outcome"])
        requested = self.stop_requested_at(task_id)
        self.place_clock(requested, 10)
        self.assertEqual("STOP_REQUESTED", self.task_node(self.read_map(), task_id)["condition"])
        self.place_clock(requested, 90)
        self.assertEqual("STOP_UNCONFIRMED", self.task_node(self.read_map(), task_id)["condition"])
        # the runtime exits after all, and the person asks again: the controller now proves the stop and records it
        self.runtime_exits()
        status, body = self.stop_through_the_map(task_id)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("CANCELED", self.state_of(task_id))
        self.clock.offset = timedelta(seconds=5)                                              # (after every record the controller wrote)
        found = self.read_map(self.history())
        node = self.task_node(found, task_id)
        self.assertEqual("STOPPED", node["condition"])
        self.assertTrue(node["condition_words"].startswith("Stopped by "), node["condition_words"])
        self.assertEqual("person", node["stopped_by_kind"])
        attempt = next(item for item in found["nodes"] if item["kind"] == "attempt" and item.get("task_id") == task_id)
        self.assertEqual(("CANCELED", "STOPPED"), (attempt["state"], attempt["condition"]))
        self.assertNotIn("STOP_UNCONFIRMED", {item.get("condition") for item in found["nodes"] if item.get("task_id") == task_id})

    def test_a_runtime_that_exits_in_time_is_stopped_at_once_and_a_stop_request_alone_is_never_stopped(self) -> None:
        _request, task_id = self.running_request(real=True)
        self.runtime_exits()
        status, body = self.stop_through_the_map(task_id)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.clock.offset = timedelta(seconds=5)
        self.assertEqual("STOPPED", self.task_node(self.read_map(self.history()), task_id)["condition"])
        # a task whose stop was only requested, however old the request, is never Stopped (the pure rule, here over the real records of a second task)
        _request, other = self.running_request("Tidy the notes", real=True)
        self.runtime_never_exits()
        self.assertEqual("FAILED", self.stop_through_the_map(other)[1]["outcome"])
        for seconds in (1, 3_600, 10_000_000):
            self.place_clock(self.stop_requested_at(other), seconds)
            self.assertNotEqual("STOPPED", self.task_node(self.read_map(), other)["condition"], seconds)


# ============================================================================================ A5: red nodes speak the stopped-work words
class A5RedNodesSpeakTheStoppedWorkWords(AcceptanceWorld):
    """For every cause the classifier can give, the red node's words are the label ``stopped_work.describe`` gives for the same task, compared as strings (one deliberate exception, UNKNOWN, below)."""

    def capability_blocked(self, task_id: str) -> None:
        self.stop(task_id, "none", state="BLOCKED", attempts=1)
        self.event(task_id, "CAPABILITY_UNAVAILABLE", reason="assigned capability unavailable: example-skill", kind="package",
                   capability={"type": "skill", "id": "example-skill", "digest": "a" * 64}, detail="its stored package is missing or damaged")

    def stopped_for_every_cause(self) -> dict[str, str]:
        request_id, plan_task, _view = self.confirmed()
        tasks = {stopped_work.PLAN_DEFECT: plan_task}
        self.stop(plan_task, "plan", attempts=1)
        for cause, label in ((stopped_work.WORKER_OUTCOME, "worker"), (stopped_work.TEMPORARY, "temporary"), (stopped_work.UNKNOWN, "unknown")):
            tasks[cause] = self.fresh(f"C-{label}")
            self.stop(tasks[cause], label, attempts=1)
        tasks[stopped_work.CAPABILITY_UNAVAILABLE] = self.fresh("C-capability")
        self.capability_blocked(tasks[stopped_work.CAPABILITY_UNAVAILABLE])
        self.request_id = request_id
        return tasks

    def test_every_cause_the_classifier_produces_is_on_the_map_in_the_words_of_the_summary(self) -> None:
        tasks = self.stopped_for_every_cause()
        self.assertEqual({stopped_work.PLAN_DEFECT, stopped_work.WORKER_OUTCOME, stopped_work.TEMPORARY, stopped_work.CAPABILITY_UNAVAILABLE, stopped_work.UNKNOWN}, set(tasks))
        body = self.read_map()
        for cause, task_id in tasks.items():
            with self.subTest(cause=cause):
                summary = self.describe(task_id)
                node = self.task_node(body, task_id)
                self.assertEqual(cause, summary["cause"])
                self.assertEqual(cause, node["cause"])                                           # (the classifier's cause, not the map's own)
                self.assertEqual("BLOCKED", node["condition"])                                    # (red)
                if cause == stopped_work.UNKNOWN:
                    continue
                self.assertEqual(summary["cause_label"], node["cause_label"])                     # (by string)
                self.assertEqual("Blocked: " + summary["cause_label"], node["condition_words"])

    def test_an_unknown_cause_is_reason_unknown_on_the_map_and_never_a_guess(self) -> None:
        """The one place the two surfaces differ in WORDS, by design (ECOSYSTEM_PLAN section 10: "``UNKNOWN`` is displayed as 'reason unknown'"): the stopped-work summary says "The cause is not
        recorded" and explains at length (what, why, what will help); the map's node has one line and says "reason unknown".  Both say the same thing (the cause is ``UNKNOWN``, nothing is guessed);
        this test pins the exact words of both so a change to either is a decision, not an accident (reported to the planner as a deviation from the literal reading of A5)."""
        tasks = self.stopped_for_every_cause()
        task_id = tasks[stopped_work.UNKNOWN]
        summary = self.describe(task_id)
        node = self.task_node(self.read_map(), task_id)
        self.assertEqual(("UNKNOWN", "The cause is not recorded"), (summary["cause"], summary["cause_label"]))
        self.assertEqual(("UNKNOWN", "reason unknown", "Blocked: reason unknown"), (node["cause"], node["cause_label"], node["condition_words"]))
        self.assertIn("do not say why", summary["what"])
        self.assertIn("will not guess", summary["why"])
        self.assertNotIn("guess", node["condition_words"])
        # and the Respond action is refused for it in the controller's words (the map offers it, the page shows the refusal): it does not invent a cause either
        status, body = self.post_intent("task.retry_with_directions", task_id, {"directions": "Please try again."})
        self.assertIn(status, {400, 409, 422}, body)

    def test_the_work_page_says_the_same_words_as_the_map_for_the_same_task(self) -> None:
        tasks = self.stopped_for_every_cause()
        node = self.task_node(self.read_map(), tasks[stopped_work.PLAN_DEFECT])
        shown = next(item for item in self.view(self.request_id)["tasks"] if item["task_id"] == tasks[stopped_work.PLAN_DEFECT])
        self.assertEqual(shown["stopped"]["cause"], node["cause"])
        self.assertEqual(shown["stopped"]["cause_label"], node["cause_label"])                  # (the request card on the Work page)
        facts = {fact["label"]: fact["value"] for fact in self.attention_item(tasks[stopped_work.PLAN_DEFECT])["facts"]}
        self.assertEqual(shown["stopped"]["what"], facts["What happened"])

    def test_the_words_follow_the_records_when_the_cause_changes(self) -> None:
        _request, task_id, _view = self.confirmed()
        self.stop(task_id, "worker", attempts=1)
        self.assertEqual(stopped_work.CAUSE_LABELS[stopped_work.WORKER_OUTCOME], self.task_node(self.read_map(), task_id)["cause_label"])
        self.event(task_id, "PLAN_DEFECT_FOUND", kind="check", command="pytest -q", detail="not one the sandbox can run")      # (a newer record: the classifier now says plan defect)
        self.assertEqual(stopped_work.CAUSE_LABELS[stopped_work.PLAN_DEFECT], self.task_node(self.read_map(), task_id)["cause_label"])


# ============================================================================================ A2: steering is orange only on a re-plan, and only for the steered task
class A2SteeringTurnsOneNodeOrangeOnlyOnAReplan(AcceptanceWorld):
    """Steer from the map: the envelope carries the ``attempt_id`` of the node.  The planner (a fake model endpoint) decides ``next_step``, ``interrupt`` or ``replan``."""

    def two_running_requests(self) -> tuple[tuple[str, str], tuple[str, str]]:
        """The first is really dispatched (it has a worker, a lease and an attempt, so a command can be aimed at it); the project allows one live claim at a time, so the second is only marked running."""
        return self.running_request("Tidy the docs", real=True), self.running_request("Tidy the notes")

    def steer(self, request_id: str, task_id: str, apply: str) -> dict:
        self.steer_content = json.dumps({"apply": apply, "reason": "Decided for the acceptance test."})
        status, body = self.send("request.direction", request_id, {"direction": DIRECTION, "attempt_id": self.current(task_id)})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(apply, self.decision_of(request_id))
        return body

    def oranges(self) -> list[str]:
        return sorted(node["task_id"] for node in self.read_map()["nodes"] if node["kind"] == "task" and orange(node))

    def test_a_direction_decided_as_the_next_step_leaves_every_node_non_orange(self) -> None:
        (request_a, task_a), (_request_b, task_b) = self.two_running_requests()
        self.assertEqual([], self.oranges())
        self.steer(request_a, task_a, "next_step")
        body = self.read_map()
        self.assertEqual([], self.oranges())
        for task_id in (task_a, task_b):
            node = self.task_node(body, task_id)
            self.assertEqual("RUNNING", node["condition"])
            self.assertNotIn("badge", node)
            self.assertNotIn("pending_plan", node)

    def test_a_direction_decided_as_an_interruption_leaves_every_node_non_orange(self) -> None:
        (request_a, task_a), (_request_b, task_b) = self.two_running_requests()
        self.steer(request_a, task_a, "interrupt")
        body = self.read_map()
        self.assertEqual([], self.oranges())
        steered, sibling = self.task_node(body, task_a), self.task_node(body, task_b)
        self.assertEqual(("WAITING", "QUEUED"), (steered["condition"], steered["state"]))      # (stopped and queued to start again with the direction: waiting, not review)
        self.assertEqual("RUNNING", sibling["condition"])
        self.assertEqual(["INTERRUPTED"], [item["status"] for item in self.attempts(task_a)])

    def test_a_direction_decided_as_a_replan_turns_exactly_the_steered_task_orange_until_it_is_confirmed(self) -> None:
        (request_a, task_a), (request_b, task_b) = self.two_running_requests()
        self.steer(request_a, task_a, "replan")
        body = self.read_map()
        self.assertEqual([task_a], self.oranges())                                              # (and no sibling: the other running request is untouched)
        steered, sibling = self.task_node(body, task_a), self.task_node(body, task_b)
        self.assertEqual(("REVIEW_REQUIRED", WAIT_WORDS), (steered["condition"], steered["condition_words"]))
        self.assertEqual("READY", steered["pending_plan"]["status"])
        self.assertEqual("RUNNING", steered["state"])                                          # (the running step is NOT stopped before the person confirms)
        self.assertEqual(("RUNNING", False), (sibling["condition"], "pending_plan" in sibling))
        view = self.view(request_a)
        self.assertEqual(view["plan_id"], steered["pending_plan"]["plan_id"])
        self.assertEqual(request_a, steered["pending_plan"]["request_id"])
        self.assertEqual("RUNNING", self.task_node(self.read_map(), task_b)["condition"])
        # the page draws that one node orange and no other (the real answer, the real page script)
        seen = page(self, body, "boot(ROUTES());await sleep(60);out.orange=nodes().filter(n=>classes(n).includes('cond-review-required')).map(n=>n.attrs['aria-label']);"
                                "out.tasks=nodes().filter(n=>/^Task: /.test(n.attrs['aria-label']||'')).length;")
        self.assertEqual(1, len(seen["orange"]), seen["orange"])
        self.assertIn(steered["label"], seen["orange"][0])
        self.assertIn("Review required", seen["orange"][0])
        # only the person's confirmation starts the corrected plan; afterwards nothing is orange
        status, confirmed = self.confirm_plan(view)
        self.assertEqual((200, "SUCCEEDED"), (status, confirmed["outcome"]), confirmed)
        self.assertEqual([], self.oranges())
        self.assertEqual("RUNNING", self.task_node(self.read_map(), task_b)["condition"])

    def test_a_direction_given_without_the_map_is_decided_the_same_way_and_the_map_shows_the_same(self) -> None:
        (request_a, task_a), (_request_b, task_b) = self.two_running_requests()
        self.steer_content = json.dumps({"apply": "replan", "reason": "Decided for the acceptance test."})
        status, _headers, body = self.act("request.direction", request_a, {"direction": DIRECTION})          # (the Work page: no attempt_id)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("replan", self.decision_of(request_a))
        self.assertEqual([task_a], self.oranges())


class A2SteeringAMemberOfASet(GroupWorld):
    """Inside ONE request: a set of work with a step in two repositories, both running.  Steering the step of the second repository must not turn the step of the first one orange (the re-plan used
    to be anchored on the first unfinished step; FC-22.5 anchors it on the step the person aimed at)."""

    def running_members(self) -> tuple[dict, dict, dict]:
        made = self.confirmed_set()
        first, second = sorted(made["tasks"], key=lambda item: item["repository_id"])
        with self.db.transaction() as connection:
            for index, task in enumerate((first, second)):
                connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status,started_at) "
                                   "VALUES(?,?,1,?,?,'/x','{}','v','p','1','RUNNING',?)", (f"attempt-member-{index}", task["task_id"], f"dispatch-member-{index}", "0" * 40, "2026-10-21T00:00:00+00:00"))
                connection.execute("UPDATE tasks SET state='RUNNING',current_attempt=1 WHERE task_id=?", (task["task_id"],))
        return made, first, second

    def steer(self, request_id: str, attempt_id: str, apply: str = "replan") -> dict:
        def decided(flow, record, row, tasks, handle):
            return apply, "planner", "Decided for the acceptance test.", "test planner"
        token = self.people["bob-phone"]
        digest = self.get(f"/api/v1/intents/precondition?type=request.direction&target={request_id}&attempt_id={attempt_id}", token)[2]["precondition_digest"]
        envelope = self.service.new_envelope("request.direction", request_id, {"direction": DIRECTION, "attempt_id": attempt_id}, idempotency_key="ui-acceptance-" + attempt_id, precondition_digest=digest)
        with patch("forgecommand.request_flow.RequestFlow._ask_planner", decided):
            status, _headers, body = self.post(envelope, token)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        return body

    def oranges(self) -> dict[str, str]:
        status, body = self.read("root-phone", ROUTE)
        self.assertEqual(200, status)
        return {node["task_id"]: node["repository_id"] for node in body["nodes"] if node["kind"] == "task" and "task_id" in node and orange(node)}

    def test_only_the_member_that_was_steered_waits_for_a_confirmation(self) -> None:
        made, first, second = self.running_members()
        self.assertEqual({}, self.oranges())
        self.steer(made["request_id"], "attempt-member-1")                                      # (the second repository's step)
        self.assertEqual({second["task_id"]: second["repository_id"]}, self.oranges())
        self.assertNotIn(first["task_id"], self.oranges())

    def test_and_the_other_member_when_that_one_is_steered(self) -> None:
        made, first, second = self.running_members()
        self.steer(made["request_id"], "attempt-member-0")
        self.assertEqual({first["task_id"]: first["repository_id"]}, self.oranges())


# ============================================================================================ A3: an older revision cannot be approved
class A3AnOlderRevisionCannotBeApproved(AcceptanceWorld):
    """``work.confirm`` is bound to the digest of the exact plan a person saw.  A newer revision replaces the older one; confirming the older one (by its id, or with its digest on the newer id)
    is refused in plain words and starts nothing; confirming the newer one is accepted."""

    def reading(self, plan_id: str) -> str:
        """The precondition digest a page reads for ``work.confirm`` while ``plan_id`` is the plan it shows (what a person's page holds until they press the button)."""
        status, _headers, body = self.get(f"/api/v1/intents/precondition?type=work.confirm&target={plan_id}")
        self.assertEqual(200, status, body)
        return body["precondition_digest"]

    def confirm_with(self, plan: dict, precondition: str, *, plan_id: str | None = None) -> tuple[int, dict]:
        """The page's envelope for ``work.confirm``: the plan digest of the revision the person saw, and the precondition digest read while they looked at it."""
        target = plan_id or plan["plan_id"]
        envelope = self.service.new_envelope("work.confirm", target, {"plan_digest": plan["plan"]["plan_digest"]}, idempotency_key="ui-acceptance-" + precondition[:12] + target[-6:],
                                             precondition_digest=precondition)
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            status, _headers, body = self.post(envelope)
        return status, body

    def test_a_revision_made_before_confirmation_replaces_the_one_before_it(self) -> None:
        self.sort_content = json.dumps({"kind": "WORK", "reason": "work", "repository": REPOSITORY, "new_project": None})
        request_id = self.ask("Tidy the docs", risk="LOW")["request_id"]
        first = self.view(request_id)
        self.assertEqual("PLAN_READY", first["state"])
        held_by_the_page = self.reading(first["plan_id"])                                       # (the page that shows revision 1 holds this digest)
        before = self.counts()
        status, body = self.direct(request_id)                                                  # (a direction on a plan nobody confirmed yet: revision 2)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        second = self.view(request_id)
        self.assertNotEqual(first["plan_id"], second["plan_id"])
        self.assertNotEqual(first["plan"]["plan_digest"], second["plan"]["plan_digest"])
        # revision 1, by its own id and with the digests its page holds: refused ("changed since it was prepared"), and nothing starts
        status, refused = self.confirm_with(first, held_by_the_page)
        self.assertEqual((412, "precondition_failed"), (status, refused["error"]), refused)
        self.assertIn("changed since this request was prepared, so nothing was done", refused["message"])
        # a page that reads again gets the plain reason instead: the plan was discarded
        status, discarded = self.confirm_with(first, self.reading(first["plan_id"]))
        self.assertEqual((422, "FAILED"), (status, discarded["outcome"]), discarded)
        self.assertEqual("This plan is discarded, so it cannot be confirmed. Describe the work again if you still want it done.", discarded["error"]["message"])
        # revision 1's digests on revision 2's plan: a different plan than the person saw: refused too
        status, stale = self.confirm_with(first, held_by_the_page, plan_id=second["plan_id"])
        self.assertEqual((412, "precondition_failed"), (status, stale["error"]), stale)
        self.assertEqual(before, self.counts())                                                 # (no task, no plan, nothing was started by either refusal)
        self.assertEqual([], self.dispatched)
        self.assertFalse([node for node in self.read_map()["nodes"] if node["kind"] == "task" and node["label"] == "Tidy the docs"])
        # revision 2, read now and confirmed: accepted, and its step starts
        status, accepted = self.confirm_with(second, self.reading(second["plan_id"]))
        self.assertEqual((200, "SUCCEEDED"), (status, accepted["outcome"]), accepted)
        self.assertEqual(1, accepted["result"]["dispatched_count"])
        started = accepted["result"]["dispatched_tasks"]
        self.assertEqual(started, self.dispatched)
        self.assertEqual(started, [node["task_id"] for node in self.read_map()["nodes"] if node["kind"] == "task" and node["task_id"] in started])

    def test_a_third_revision_makes_the_first_two_unusable(self) -> None:
        self.sort_content = json.dumps({"kind": "WORK", "reason": "work", "repository": REPOSITORY, "new_project": None})
        request_id = self.ask("Tidy the docs", risk="LOW")["request_id"]
        revisions = [self.view(request_id)]
        held = [self.reading(revisions[0]["plan_id"])]
        for note in ("Keep the change small.", "Also mention the helper in the notes."):
            self.assertEqual("SUCCEEDED", self.direct(request_id, note)[1]["outcome"])
            revisions.append(self.view(request_id))
            held.append(self.reading(revisions[-1]["plan_id"]))
        self.assertEqual(3, len({item["plan_id"] for item in revisions}))
        for older, digest in zip(revisions[:2], held[:2]):
            status, refused = self.confirm_with(older, digest)
            self.assertEqual((412, "precondition_failed"), (status, refused["error"]), refused)
            status, discarded = self.confirm_with(older, self.reading(older["plan_id"]))
            self.assertEqual((422, "FAILED"), (status, discarded["outcome"]), discarded)
        self.assertEqual([], self.dispatched)
        status, accepted = self.confirm_with(revisions[2], held[2])
        self.assertEqual((200, "SUCCEEDED"), (status, accepted["outcome"]), accepted)

    def test_a_corrected_plan_that_expired_cannot_be_approved_after_a_newer_correction_exists_and_the_map_shows_the_newer_one(self) -> None:
        request_id, task_id, _view = self.confirmed()
        first = self.corrected_plan(task_id, request_id)                                        # (revision N of the correction: waits for a person)
        held_by_the_page = self.reading(first["plan_id"])
        self.assertEqual(first["plan_id"], self.task_node(self.read_map(), task_id)["pending_plan"]["plan_id"])
        self.clock.advance(minutes=31)                                                           # (the plan lasts 30 minutes; nobody confirmed it)
        self.assertEqual("PLAN_EXPIRED", self.task_node(self.read_map(), task_id)["badge"])
        self.view(request_id)                                                                    # (the request is looked at again: the earlier plan is restored)
        self.script = [["python3 -m py_compile x.py"]]
        status, body = self.post_intent("task.retry_with_directions", task_id, {"directions": "check with python3 -m py_compile, and keep it small"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)                   # (the person asks again: revision N+1)
        second = self.view(request_id)
        self.assertEqual("PLAN_READY", second["state"])
        self.assertNotEqual(first["plan_id"], second["plan_id"])
        node = self.task_node(self.read_map(), task_id)
        self.assertEqual((second["plan_id"], "REVIEW_REQUIRED"), (node["pending_plan"]["plan_id"], node["badge"]))      # (the map points at the revision that can be approved)
        before = self.counts()
        status, refused = self.confirm_with(first, held_by_the_page)
        self.assertEqual((412, "precondition_failed"), (status, refused["error"]), refused)
        status, expired = self.confirm_with(first, self.reading(first["plan_id"]))
        self.assertEqual((422, "FAILED"), (status, expired["outcome"]), expired)
        self.assertIn("expired", expired["error"]["message"])
        self.assertEqual(before, self.counts())
        self.assertEqual("STALLED", self.state_of(task_id))                                      # (the stopped task was not replaced by a refused approval)
        status, accepted = self.confirm_with(second, self.reading(second["plan_id"]))
        self.assertEqual((200, "SUCCEEDED"), (status, accepted["outcome"]), accepted)
        self.assertEqual("CANCELED", self.state_of(task_id))                                     # (the accepted revision replaced the stopped task)


# ============================================================================================ A6: Respond reaches the handlers of the Work page
class A6RespondReachesTheWorkPageHandlers(AcceptanceWorld):
    """"Respond" on a red node is ``task.retry_with_directions``: the intent the Work page's "Retry with directions" and "Plan again with directions" buttons send.  The controller chooses, from the
    cause, between a new attempt of the same plan (``SAME_PLAN``) and a corrected plan that waits for a person (``REPLAN``), whoever sent the command."""

    DIRECTIONS = "Keep the change small and check with python3 -m py_compile."

    def stopped(self, text: str, cause: str) -> tuple[str, str]:
        """A task that was really running, was stopped by its person (interrupted: partial work kept) and stopped for ``cause`` (``worker``: same plan; ``plan``: corrected plan)."""
        request_id, task_id = self.running_request(text, real=True)
        self.controller.interrupt_task(task_id)
        if cause == "worker":
            self.event(task_id, "RETRY_DECISION_RECORDED", failure_class="FAILED_DETERMINISTIC_CHECK", action="FAIL", retry_count=0)
        else:
            self.event(task_id, "PLAN_DEFECT_FOUND", kind="check", command="pytest -q", detail="not one the sandbox can run")
        return request_id, task_id

    def respond(self, task_id: str, *, from_the_map: bool) -> tuple[dict, list, list[str]]:
        """Send the response and return (the intent's body, the calls the stopped-work handler received, the audit event types of the intent)."""
        params: dict[str, Any] = {"directions": self.DIRECTIONS}
        if from_the_map:
            params["attempt_id"] = self.current(task_id)
        original = StoppedWork.retry_with_directions
        with patch.object(StoppedWork, "retry_with_directions", autospec=True, side_effect=original) as handler:
            status, body = self.send("task.retry_with_directions", task_id, params)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        return body, handler.call_args_list, self.event_types(body["intent_id"])

    def both_ways(self, cause: str, mode: str) -> None:
        _request, by_page = self.stopped("Tidy the docs", cause)
        page_body, page_calls, page_events = self.respond(by_page, from_the_map=False)
        if mode == "SAME_PLAN":
            self.controller.cancel_task(by_page)                                                 # (the new attempt is queued: end it so the next one can run)
        _request, by_map = self.stopped("Tidy the notes", cause)
        map_body, map_calls, map_events = self.respond(by_map, from_the_map=True)
        # the same handler, the same arguments (apart from the task), the same outcome and the same audit trail
        self.assertEqual((1, 1), (len(page_calls), len(map_calls)))
        page_args, map_args = page_calls[0], map_calls[0]
        self.assertEqual(page_args.args[1:3], map_args.args[1:3])                                # (who asked, and whether the workstation did)
        self.assertEqual((by_page, self.DIRECTIONS), page_args.args[3:5])
        self.assertEqual((by_map, self.DIRECTIONS), map_args.args[3:5])
        self.assertEqual(page_args.kwargs, {key: value for key, value in map_args.kwargs.items() if key != "attempt_id"})      # (the map adds the attempt it was aimed at, and nothing else)
        self.assertEqual(self.attempt_ids(by_map)[-1], map_args.kwargs["attempt_id"])
        self.assertEqual(mode, page_body["result"]["action"])
        self.assertEqual(mode, map_body["result"]["action"])
        self.assertEqual(page_body["result"]["message"], map_body["result"]["message"])
        self.assertEqual(page_events, map_events)
        self.assertIn("TASK_DIRECTIONS_RECORDED", map_events)
        if mode == "REPLAN":
            self.assertIn("REQUEST_REPLANNED", map_events)                                        # (the corrected plan was asked for; nothing starts until a person confirms it)
            self.assertEqual("STALLED", self.state_of(by_map))

    def test_a_response_to_a_worker_outcome_is_a_new_attempt_of_the_same_plan_from_either_surface(self) -> None:
        self.both_ways("worker", "SAME_PLAN")

    def test_a_response_to_a_plan_defect_is_a_corrected_plan_that_waits_for_a_person_from_either_surface(self) -> None:
        self.both_ways("plan", "REPLAN")

    def test_there_is_one_intent_one_spec_and_the_pages_send_it_by_the_same_name(self) -> None:
        spec = self.service.specs["task.retry_with_directions"]
        self.assertEqual(("task:review", True), (spec.scope, spec.human_only))                     # (a person's decision, bound to the state they saw; there is no second, map-only door)
        self.assertEqual("_x_retry_directions", spec.execute.__name__)
        templates = ROOT / "src" / "forgecommand" / "templates"
        for name in ("dashboard.js", "review.js", "agent-map.js"):
            self.assertIn("task.retry_with_directions", (templates / name).read_text(encoding="utf-8"), name)
        self.assertFalse([path.name for path in templates.glob("*.js") if "task.respond" in path.read_text(encoding="utf-8")])      # (no map-only intent exists)

    def test_the_respond_dialog_of_the_page_sends_an_envelope_the_controller_accepts_and_routes_to_that_handler(self) -> None:
        for cause, mode in (("worker", "SAME_PLAN"), ("plan", "REPLAN")):
            with self.subTest(mode=mode):
                _request, task_id = self.stopped("Tidy the docs " + mode, cause)
                answer = self.read_map()
                node = self.task_node(answer, task_id)
                self.assertTrue(node.get("cause"), node)
                status, _headers, reading = self.get(f"/api/v1/intents/precondition?type=task.retry_with_directions&target={task_id}")
                self.assertEqual(200, status, reading)
                seen = page(self, answer, """
                  facts=%s;
                  boot(ROUTES());await sleep(60);
                  pick('Respond\\u2026',%s);await sleep(20);
                  out.label=ids['map-sheet-text-label'].textContent;
                  ids['map-sheet-text'].value=%s;click('map-sheet-confirm');await sleep(30);
                  out.sent=intents.slice();""" % (json.dumps(reading["facts"]), json.dumps(node["label"]), json.dumps(self.DIRECTIONS)), ACTION_PRELUDE)
                (sent,) = seen["sent"]
                self.assertEqual("Your directions for the next attempt (at most 1,000 characters)", seen["label"])
                self.assertEqual(("task.retry_with_directions", task_id), (sent["intent_type"], sent["target"]))
                self.assertEqual(self.DIRECTIONS, sent["params"]["directions"])
                aimed = sent["params"].get("attempt_id")                                                  # (the page aims the response at the attempt the node stands for, when it shows one)
                self.assertEqual(self.current(task_id), aimed)
                status, _headers, again = self.get(f"/api/v1/intents/precondition?type=task.retry_with_directions&target={task_id}&attempt_id={aimed}")
                self.assertEqual(200, status, again)
                original = StoppedWork.retry_with_directions
                envelope = self.service.new_envelope(sent["intent_type"], sent["target"], sent["params"], idempotency_key="ui-page-" + mode.lower(),
                                                     precondition_digest=again["precondition_digest"])
                with patch.object(StoppedWork, "retry_with_directions", autospec=True, side_effect=original) as handler:
                    status, _headers, body = self.post(envelope)
                self.assertEqual((200, "SUCCEEDED", mode), (status, body["outcome"], body["result"]["action"]), body)
                self.assertEqual(1, handler.call_count)
                if mode == "SAME_PLAN":
                    self.controller.cancel_task(task_id)


# ============================================================================================ A7: red and orange at once
class A7RedAndOrangeAtOnce(AcceptanceWorld):
    """A task that is stopped (red) while a corrected plan for it waits for a person (orange): the read model has both, and the page draws both, in words as well as colour."""

    def test_the_read_model_has_the_red_condition_and_the_badge_and_the_page_draws_both(self) -> None:
        request_id, task_id, _view = self.confirmed()
        view = self.corrected_plan(task_id, request_id)
        answer = self.read_map()
        node = self.task_node(answer, task_id)
        self.assertEqual("BLOCKED", node["condition"])                                           # red: the task is stopped and the cause is shown
        self.assertEqual("REVIEW_REQUIRED", node["badge"])                                       # orange: a corrected plan waits (beside it, not instead of it)
        self.assertEqual({"status": "READY", "expires_at": node["pending_plan"]["expires_at"], "plan_id": view["plan_id"], "request_id": request_id}, node["pending_plan"])
        self.assertEqual("Blocked: The plan cannot run. " + WAIT_WORDS, node["condition_words"])      # both texts, in the one line a screen reader gets
        seen = page(self, answer, """
          boot(ROUTES());await sleep(60);
          const n=nodeWith('Task: '+%s);
          out.classes=classes(n);
          out.mark=all(n,x=>x.className==='map-state-badge').map(b=>texts(b).join(''));
          out.tag=all(n,x=>(x.className||'').startsWith('map-plan-badge')).map(b=>texts(b).join(''));
          out.label=n.attrs['aria-label'];out.words=all(n,x=>x.className==='map-words').map(x=>x.textContent);
          down(n,10,10);up(10,10);out.flags=ids['map-panel-flags'].textContent;out.state=ids['map-panel-state'].textContent;
          dispatch(ids['map-list-toggle'],'click');out.list=ids['map-list-nodes'].textContent;
        """ % json.dumps(node["label"]))
        self.assertIn("cond-blocked", seen["classes"])                                           # the blocked look (since FC-33.3 the warning colour, no longer red)
        self.assertIn("badge-review-required", seen["classes"])                                  # and the orange one, on the same node
        self.assertEqual(["!"], seen["mark"])                                                    # (a mark, so the state is not told by colour alone)
        self.assertEqual(["Review"], seen["tag"])                                                # (and a label for the badge, in words)
        self.assertIn("Blocked: The plan cannot run", seen["label"])
        self.assertIn("Review required: a corrected plan is waiting for confirmation", seen["label"])
        self.assertIn("Blocked: The plan cannot run", seen["flags"] + seen["state"])
        self.assertIn("Review required", seen["flags"] + seen["state"])
        self.assertIn("Blocked: The plan cannot run", seen["list"])                              # the list view says both too
        self.assertIn("Review required", seen["list"])

    def test_confirming_the_plan_takes_the_orange_away_and_the_red_task_is_replaced(self) -> None:
        request_id, task_id, _view = self.confirmed()
        view = self.corrected_plan(task_id, request_id)
        self.assertEqual("REVIEW_REQUIRED", self.task_node(self.read_map(), task_id)["badge"])
        status, confirmed = self.confirm_plan(view)
        self.assertEqual((200, "SUCCEEDED"), (status, confirmed["outcome"]), confirmed)
        self.clock.offset = timedelta(seconds=5)
        body = self.read_map(self.history())
        old = self.task_node(body, task_id)
        self.assertNotIn("badge", old)
        self.assertEqual("STOPPED", old["condition"])
        self.assertEqual([], [node for node in body["nodes"] if orange(node)])


# ============================================================================================ A8: an unavailable dependency is named
class A8AnUnavailableDependencyIsNamed(AcceptanceWorld):
    """A task that was really running stopped, and something it depended on is no longer there.  The map keeps the task red, names the dependency in its panel, and the person can respond; the
    controller does not start the work anywhere else behind their back."""

    def stopped_on(self, capability: str | None = None, machine: str | None = None) -> str:
        """A really dispatched task, interrupted for a temporary cause (the model that does the work was not available), whose attempt used ``capability`` and/or ran on ``machine``."""
        _request, task_id = self.running_request("Tidy the docs", real=True)
        if capability:
            self.claim_capability(task_id, capability)
        self.controller.interrupt_task(task_id)
        if machine:                                                                              # (the attempt that was interrupted had run on this machine)
            with self.db.transaction() as connection:
                connection.execute("INSERT INTO machine_identities(machine_id,kind,state,qualification,enrolled_at,state_changed_at,approval_json) VALUES(?,'SSH','APPROVED','PASSED',?,?,'{}')",
                                   (machine, "2026-10-01T00:00:00+00:00", "2026-10-01T00:00:00+00:00"))
                connection.execute("UPDATE leases SET machine_id=? WHERE attempt_id IN (SELECT attempt_id FROM attempts WHERE task_id=?)", (machine, task_id))
        self.event(task_id, "RETRY_DECISION_RECORDED", failure_class="UNAVAILABLE_INFERENCE_ENDPOINT", action="FAIL", retry_count=0)
        return task_id

    def claim_capability(self, task_id: str, capability: str) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE capability_claims SET capability_id=? WHERE task_id=?", (capability, task_id))

    def make_available(self, *capabilities: str, down: tuple[str, ...] = ()) -> None:
        now = datetime.now(UTC)
        with self.db.transaction() as connection:
            for capability in capabilities:
                connection.execute("UPDATE worker_capabilities SET availability='AVAILABLE',observed_at=?,stale_after=? WHERE capability_id=?",
                                   ((now - timedelta(minutes=1)).isoformat(timespec="seconds"), (now + timedelta(days=2)).isoformat(timespec="seconds"), capability))
            for capability in down:
                connection.execute("UPDATE worker_capabilities SET availability='UNAVAILABLE' WHERE capability_id=?", (capability,))

    def panel(self, answer: dict, task_id: str) -> dict:
        node = self.task_node(answer, task_id)
        return page(self, answer, """
          boot(ROUTES());await sleep(60);
          const n=nodeWith('Task: '+%s);
          down(n,10,10);up(10,10);
          out.agents=ids['map-panel-agents'].textContent;out.menu=actionsOnly(menuLabels('Task: '+%s));
        """ % (json.dumps(node["label"]), json.dumps(node["label"])), ACTION_PRELUDE)

    def test_a_capability_that_went_down_is_named_in_the_panel_and_the_task_stays_red_with_a_response_offered(self) -> None:
        self.make_available("omp-acp:local-primary", "omp-acp:local-small")
        task_id = self.stopped_on(capability="omp-acp:local-primary")
        self.make_available(down=("omp-acp:local-primary",))                                    # (the fake runtime reports the endpoint down)
        answer = self.read_map()
        node = self.task_node(answer, task_id)
        self.assertEqual(("BLOCKED", "STALLED"), (node["condition"], node["state"]))              # (red: the task is stopped)
        by_id = self.nodes(answer)
        attempt = next(item for item in answer["nodes"] if item["kind"] == "attempt" and item.get("task_id") == task_id)
        self.assertEqual("capability:omp-acp:local-primary", attempt["capability_id"] and "capability:" + attempt["capability_id"])
        capability = by_id["capability:omp-acp:local-primary"]
        self.assertEqual(("UNAVAILABLE", "local-primary"), (capability["condition"], capability["label"]))
        self.assertIn(("uses", attempt["id"], capability["id"]), [(edge["kind"], edge["from"], edge["to"]) for edge in answer["edges"]])      # (the read model links the task to what it used)
        seen = self.panel(answer, task_id)
        self.assertIn("An agent this work depends on is not available: local-primary (Not available)", seen["agents"])      # (the panel names it)
        self.assertIn("Nothing is reassigned automatically, and there is no reassignment action here", seen["agents"])
        self.assertIn("Respond…", seen["menu"])                                                  # (and a response is offered)

    def test_a_machine_that_is_no_longer_approved_is_named_too_and_a_machine_nobody_used_is_not_on_the_map(self) -> None:
        task_id = self.stopped_on(machine="machine-ex")
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO machine_identities(machine_id,kind,state,qualification,enrolled_at,state_changed_at) VALUES('machine-never-used','SSH','REVOKED','NONE','2026-10-01T00:00:00+00:00','2026-10-01T00:00:00+00:00')")
            connection.execute("UPDATE machine_identities SET state='REVOKED' WHERE machine_id='machine-ex'")      # (the machine the task ran on is revoked)
        answer = self.read_map()
        ids = self.nodes(answer)
        machine = ids["machine:machine-ex"]
        self.assertEqual(("REVOKED", "UNAVAILABLE", "A machine whose approval was withdrawn"), (machine["state"], machine["condition"], machine["condition_words"]))
        self.assertNotIn("machine:machine-never-used", ids)
        self.assertEqual("BLOCKED", self.task_node(answer, task_id)["condition"])
        seen = self.panel(answer, task_id)
        self.assertIn("An agent this work depends on is not available: machine-ex (A machine whose approval was withdrawn)", seen["agents"])
        # a reader who may not read the task is not told which machine its work used
        limited = self.read_map(token=self.hidden_reader())
        self.assertNotIn("machine:machine-ex", self.nodes(limited))

    def hidden_reader(self) -> str:
        """A person with an account and no access to the project: every task is only a shape to them."""
        token, _principal = self.token_principal("nobody-in-particular", "human", "read", seconds=300 * 86_400)
        self.service.accounts.create("Nobody", "operator", actor="test")
        self.service.accounts.attach("nobody-in-particular", "Nobody", actor="test")
        return token

    def test_a_response_while_the_dependency_is_down_is_accepted_and_nothing_is_started_anywhere_else(self) -> None:
        self.make_available("omp-acp:local-primary", "omp-acp:local-small")
        task_id = self.stopped_on(capability="omp-acp:local-primary")
        self.make_available(down=("omp-acp:local-primary", "omp-acp:local-small", "omp-acp:local-large"))
        before = self.attempt_ids(task_id)
        status, body = self.send("task.retry_with_directions", task_id, {"directions": "Please try again.", "attempt_id": self.current(task_id)})
        self.assertEqual((200, "SUCCEEDED", "SAME_PLAN"), (status, body["outcome"], body["result"]["action"]), body)      # (the controller accepts the response)
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            self.controller.refresh_ready()
            with self.assertRaises(ConductorError) as refused:
                self.controller.dispatch_task(task_id)                                          # (and will not start it on an endpoint that is down)
        self.assertIn("unavailable", str(refused.exception))
        self.assertEqual(before, self.attempt_ids(task_id))                                      # (no attempt was made anywhere else)
        node = self.task_node(self.read_map(), task_id)
        self.assertEqual("WAITING", node["condition"])                                           # (it waits: it is queued, not running, and not "done")
        self.assertIn("Ready: waiting for a worker", node["condition_words"])
        seen = self.panel(self.read_map(), task_id)
        self.assertIn("local-primary (Not available)", seen["agents"])                           # (and the panel still names what it used)

    def blocked_for_a_skill(self, task_id: str) -> None:
        self.stop(task_id, "none", state="BLOCKED", attempts=1)
        self.event(task_id, "CAPABILITY_UNAVAILABLE", reason="assigned capability unavailable: example-skill", kind="package",
                   capability={"type": "skill", "id": "example-skill", "digest": "a" * 64}, detail="its stored package is missing or damaged")

    def test_a_skill_that_stays_unavailable_keeps_the_task_red_through_every_response_and_another_response_is_always_offered(self) -> None:
        """FC-20.4a: a step is never started without a skill it was assigned.  Respond (a plain retry with directions) re-queues it; the controller looks at the skill again before starting
        anything; the skill is still unavailable, so the task is BLOCKED again, red, and a response is offered again."""
        _request, task_id, _view = self.confirmed()
        self.blocked_for_a_skill(task_id)
        for round_number in (1, 2):
            with self.subTest(round=round_number):
                node = self.task_node(self.read_map(), task_id)
                self.assertEqual(("BLOCKED", "CAPABILITY_UNAVAILABLE"), (node["condition"], node["cause"]))
                seen = self.panel(self.read_map(), task_id)
                self.assertIn("Respond…", seen["menu"])
                self.assertIn("assigned capability unavailable: example-skill", self.describe(task_id)["what"])      # (the stopped-work summary names the skill)
                status, body = self.post_intent("task.retry_with_directions", task_id, {"directions": f"Try again, round {round_number}."})
                self.assertEqual((200, "SUCCEEDED", "SAME_PLAN"), (status, body["outcome"], body["result"]["action"]), body)
                self.assertEqual("QUEUED", self.state_of(task_id))
                with self.db.transaction() as connection:
                    connection.execute("UPDATE tasks SET state='READY' WHERE task_id=?", (task_id,))
                self.controller._record_capability_unavailable(task_id, CapabilityUnavailable("example-skill", "its stored package is missing or damaged", kind="package"))
                self.assertEqual("BLOCKED", self.state_of(task_id))                              # (not started: red again)
        self.assertEqual(3, len([row for row in self.audit("CAPABILITY_UNAVAILABLE") if row["task_id"] == task_id]))


# ============================================================================================ A9: every edge's task link opens the right task
class A9EveryEdgeLinkOpensItsTask(GroupWorld):
    """A realistic map: a request across two repositories (a set of work with two steps, a plan and a request node, every step at its human decision with a verified attempt), and one more step that
    no request made (added at the command line) at its human decision.  Seen by every kind of reader: an administrator, the asker, an approver, a reviewer, a person who may read two of the three
    repositories (and so cannot open the set's request), and a person with no account."""

    READERS = ("root-phone", "bob-phone", "dana-phone", "fay-phone", "erin-phone", "carol-phone")

    def setUp(self) -> None:
        super().setUp()
        self.made = self.confirmed_set()
        self.members = [task["task_id"] for task in self.made["tasks"]]
        for task_id in self.members:
            self.waiting_for_decision(task_id)                                                    # (a real candidate commit and a verified attempt: the step waits at its human decision)
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            asked = self.ask("alice-phone", "Tidy the lone docs")
            (self.lone,) = self.confirm("alice-phone", asked)
        self.waiting_for_decision(self.lone)
        self.service.requests._path(asked["request_id"]).unlink()                                 # (a request older than the controller keeps requests: its page cannot be opened any more, its step still waits)

    def open_link(self, device: str, link: str, task_id: str) -> str:
        """Follow ``link`` the way the browser would, as ``device``; return how it resolved.  The page answers 200 and what it loads holds ``task_id``."""
        status, headers, _body = self.get(link, self.people[device])
        self.assertEqual(200, status, f"{link} did not open for {device}")
        if link.startswith("/review/"):
            self.assertIn("text/html", headers.get("content-type", ""))
            status, request = self.read(device, "/api/v1/requests/" + link.rsplit("/", 1)[1])
            self.assertEqual(200, status, f"the request behind {link} did not open for {device}")
            self.assertIn(task_id, [task["task_id"] for task in request["request"]["tasks"]])      # (the page the link opens is the request that holds this very task)
            return "request"
        self.assertEqual(visibility.NEEDS_YOU_LINK, link)
        status, attention = self.read(device, "/api/v1/attention")
        self.assertEqual(200, status)
        subjects = {item["subject"] for item in attention["items"]}
        held_by = {task_id, *(row["set_id"] for row in self.db.query("SELECT m.set_id FROM work_set_members m JOIN plan_nodes pn ON pn.plan_id=m.objective_plan_id WHERE pn.task_id=?", (task_id,)))}
        self.assertTrue(subjects & held_by, f"the Work page lists nothing for {task_id} to {device}: {sorted(subjects)}")      # (the page's "User attention required" holds this task, or the set it is part of)
        return "attention"

    def edges_with_a_task(self, answer: dict) -> list[dict]:
        return [edge for edge in answer["edges"] if "task_id" in edge]

    def test_every_link_opens_the_page_or_request_that_holds_the_task_and_is_absent_where_the_reader_may_not_open_it(self) -> None:
        import jsonschema
        resolved: dict[str, dict[str, str]] = {}
        for device in self.READERS:
            with self.subTest(device=device):
                status, answer = self.read(device, ROUTE)
                self.assertEqual(200, status)
                jsonschema.Draft202012Validator(SCHEMA).validate(answer)
                visible = {node["task_id"] for node in answer["nodes"] if node["kind"] == "task" and not node.get("anonymous")}
                for edge in answer["edges"]:
                    if "task_id" not in edge:
                        self.assertNotIn("link", edge)                                          # (an edge of work the reader may not read has neither)
                        continue
                    self.assertIn(edge["task_id"], visible)                                      # (the edge names a task this reader sees)
                    if "link" in edge:
                        resolved.setdefault(device, {})[edge["task_id"]] = self.open_link(device, edge["link"], edge["task_id"])
                    elif edge["task_id"] in self.members:                                       # no link: then the reader cannot open the request behind it
                        self.assertEqual(404, self.read(device, "/api/v1/requests/" + self.made["request_id"])[0], f"{device} may open the request but the edge has no link")
        for device in ("root-phone", "bob-phone", "dana-phone", "fay-phone"):
            self.assertEqual({task_id: "request" for task_id in self.members} | {self.lone: "attention"}, resolved[device], device)
        self.assertEqual({self.lone: "attention"}, resolved["erin-phone"])                       # (she reads the lone step; the set's steps are not hers to open or decide)
        self.assertNotIn("carol-phone", resolved)                                                # (a person with no account sees only shapes: no task, no link)

    def test_a_reader_who_cannot_open_the_request_is_not_sent_to_a_page_that_does_not_list_the_work(self) -> None:
        status, answer = self.read("erin-phone", ROUTE)
        self.assertEqual(200, status)
        self.assertEqual(404, self.read("erin-phone", "/api/v1/requests/" + self.made["request_id"])[0])      # (she may read two of the three repositories; the request is not hers to open)
        links = {edge["task_id"]: edge.get("link") for edge in self.edges_with_a_task(answer) if edge["kind"] in {"plan_task", "set_task", "task_attempt"}}
        self.assertEqual({*self.members, self.lone}, set(links))
        for task_id in self.members:
            self.assertIsNone(links[task_id], task_id)                                           # (the Work page lists a set for readers of every repository in it: not for her)
        self.assertEqual(visibility.NEEDS_YOU_LINK, links[self.lone])                           # (a step that no request made: the Work page's list, which does show it to her)

    def test_the_panel_of_the_page_links_the_same_place_the_edge_does(self) -> None:
        status, answer = self.read("root-phone", ROUTE)
        self.assertEqual(200, status)
        task_edges = {edge["task_id"]: edge["link"] for edge in self.edges_with_a_task(answer) if "link" in edge}
        self.assertEqual({*self.members, self.lone}, set(task_edges))
        for task_id, link in task_edges.items():
            node = next(item for item in answer["nodes"] if item.get("task_id") == task_id and item["kind"] == "task")
            seen = page(self, answer, "boot(ROUTES());await sleep(60);const n=nodeWith('Task: '+%s);down(n,10,10);up(10,10);"
                                      "out.hrefs=all(ids['map-panel-link'],x=>x.tag==='a').map(a=>a.attrs.href);" % json.dumps(node["label"]))
            self.assertEqual([link], seen["hrefs"], task_id)


# ============================================================================================ A10: capability assignment is in the panel
class A10CapabilityAssignmentIsInThePanel(ViewWorld):
    """What a step was given (the skills and tool connections frozen into its packet when it was dispatched) is read from ``GET /api/v1/tasks/<id>/capabilities`` (FC-20.6) and listed in the panel
    of the task's node.  Run here over the real answers of the service."""

    def map_for(self, device: str) -> dict:
        status, _headers, body = self.get(ROUTE, self.people[device])
        self.assertEqual(200, status, body)
        return body

    def panel(self, device: str, task_id: str) -> dict:
        answer = self.map_for(device)
        node = next(item for item in answer["nodes"] if item.get("task_id") == task_id and item["kind"] == "task")
        status, given = self.step(device, task_id)
        routes = {f"/api/v1/tasks/{task_id}/capabilities": given} if status == 200 else {}      # (a reader who may not read the step is told it is not known: the page lists nothing)
        script = ("boot(ROUTES(%s));await sleep(60);const n=nodeWith('Task: '+%s);down(n,10,10);up(10,10);await sleep(60);"
                  "out.hidden=ids['map-panel-capabilities'].hidden;out.text=ids['map-panel-capabilities-body'].textContent;out.reads=fetches.filter(f=>f.url.includes('/capabilities')&&f.url.includes('/tasks/')).length;"
                  % (json.dumps(routes), json.dumps(node["label"])))
        seen = page(self, answer, script)
        seen["status"] = status
        return seen

    def test_the_skills_and_the_tool_connections_a_step_was_given_are_listed_in_the_panel_with_their_reasons(self) -> None:
        self.attempt("T1", 1, frozen(skills=[GIVEN_SKILL], connections=[GIVEN_CONNECTION]))
        seen = self.panel("alex-phone", "T1")
        self.assertEqual((200, False, 1), (seen["status"], seen["hidden"], seen["reads"]))
        self.assertIn("Skill: Proj (allowed for the project example/forgecommand)", seen["text"])
        self.assertIn("Connection: Proj tools (not loaded); allowed for the whole deployment", seen["text"])
        for forbidden in ("PACKET-", "operator_directions", "read_scope", ".forgecommand", "a" * 64):      # (the panel shows the assignment, never the packet)
            self.assertNotIn(forbidden, seen["text"])

    def test_the_route_answers_from_the_frozen_block_of_the_latest_attempt_only(self) -> None:
        self.attempt("T1", 1, frozen(skills=[GIVEN_SKILL]))
        self.attempt("T1", 2, frozen(connections=[GIVEN_CONNECTION]))
        status, body = self.step("alex-phone", "T1")
        self.assertEqual((200, 2, [], ["proj-tools"]), (status, body["attempt_number"], body["skills"], [item["id"] for item in body["connections"]]))
        seen = self.panel("alex-phone", "T1")
        self.assertNotIn("Skill: Proj", seen["text"])
        self.assertIn("Connection: Proj tools", seen["text"])

    def test_a_step_with_no_attempt_and_a_step_given_nothing_say_so_in_words(self) -> None:
        self.assertIn("No attempt has started yet, so nothing has been given to this task.", self.panel("alex-phone", "T2")["text"])
        self.attempt("T3", 1, frozen())
        self.assertIn("This task was given no skills, tool connections or directories.", self.panel("alex-phone", "T3")["text"])

    def test_a_reader_who_may_not_read_the_step_is_shown_a_shape_and_nothing_is_listed(self) -> None:
        self.attempt("T1", 1, frozen(skills=[GIVEN_SKILL]))
        self.operator_level(None)
        answer = self.map_for("team-phone")
        self.assertFalse([node for node in answer["nodes"] if node.get("task_id") == "T1"])        # (T1 is only a shape for her)
        self.assertEqual(404, self.step("team-phone", "T1")[0])
        self.assertNotIn("proj-skill", json.dumps(answer))
        self.operator_level("read")
        self.assertEqual(200, self.step("team-phone", "T1")[0])                                   # (reading the project is enough)
        self.assertIn("Skill: Proj", self.panel("team-phone", "T1")["text"])


# ============================================================================================ A11: the layout survives a restart
class A11TheLayoutSurvivesARestart(LayoutWorld):
    """A layout is presentation: positions saved for an account and a project.  Save, stop everything, start a new controller and a new service over the same database, and read it back."""

    def restart(self) -> int:
        """A new controller, a new intent service, a new token reader and a new listener over the SAME database; nothing of the old service is used again."""
        controller = Controller.from_root(self.root)
        controller.herdr.health = lambda: {"healthy": False, "reason": "test offline"}
        service = IntentService(controller.db, root=self.root, controller_provider=lambda: controller, clock=self.clock)
        server = build_api_server("127.0.0.1:0", database_path=str(controller.db.path), safe_settings=None, intents=service, tokens=OperatorTokens(controller.db, clock=self.clock))
        self.start(server, "restarted-api")
        self.assertIsNot(service, self.service)
        self.assertIsNot(controller, self.controller)
        return server.server_address[1]

    def read_at(self, port: int, device: str, query: str = "?page=agent-map&project=") -> tuple[int, dict]:
        status, _headers, body = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/api/v1/ui-layouts" + query, headers=self.bearer(self.people[device]))
        return status, body

    def test_a_saved_layout_is_read_back_after_a_restart_per_account_and_per_project(self) -> None:
        alex_all = {"task:T1": {"x": 120, "y": 80}, "machine:machine-1": {"x": -40.5, "y": 300}}
        alex_project = {"task:T1": {"x": 7, "y": 9}}
        team_all = {"task:T1": {"x": 500, "y": 600}}
        self.must_save("alex-phone", alex_all, 0)
        self.must_save("alex-phone", alex_project, 0, project=REPOSITORY)
        self.must_save("team-phone", team_all, 0)
        self.must_save("alex-phone", {**alex_all, "task:T2": {"x": 1, "y": 2}}, 1)                  # (a second save: version 2)
        port = self.restart()
        # the same account, from another device and after the restart: its own layout, at its own version
        for device in ("alex-phone", "alex-laptop"):
            status, body = self.read_at(port, device)
            self.assertEqual((200, {**alex_all, "task:T2": {"x": 1, "y": 2}}, 2, None), (status, body["positions"], body["version"], body["project"]), device)
        status, body = self.read_at(port, "alex-phone", f"?page=agent-map&project={REPOSITORY}")
        self.assertEqual((200, alex_project, 1, REPOSITORY), (status, body["positions"], body["version"], body["project"]))      # (and the layout of the project is its own)
        # another account sees its own, never Alex's
        status, body = self.read_at(port, "team-phone")
        self.assertEqual((200, team_all, 1), (status, body["positions"], body["version"]))
        self.assertNotIn("machine:machine-1", json.dumps(body))
        # a person with no account, and a project nothing was saved for: nothing
        status, body = self.read_at(port, "stray-phone")
        self.assertEqual((200, {}, 0), (status, body["positions"], body["version"]))
        status, body = self.read_at(port, "alex-phone", f"?page=agent-map&project={SECOND}")
        self.assertEqual((200, {}, 0), (status, body["positions"], body["version"]))
        # saving goes on from the version that was read, in the new service
        envelope = self.service.new_envelope("ui.layout.save", "agent-map", {"positions": alex_all, "expected_version": 2}, idempotency_key="ui-after-restart")
        status, _headers, body = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "POST", "/api/v1/intents", headers=self.bearer(self.people["alex-phone"]), body=envelope)
        self.assertEqual((200, "SUCCEEDED", 3), (status, body["outcome"], body["result"]["version"]), body)
        self.assertEqual(3, self.read("alex-phone")[1]["version"])

    def test_the_page_puts_the_nodes_where_the_restarted_service_says_they_were_saved(self) -> None:
        saved = {"task:T1": {"x": 120, "y": 80}, "task:T2": {"x": -200, "y": 40}}
        self.must_save("alex-phone", saved, 0)
        port = self.restart()
        status, layout = self.read_at(port, "alex-phone")
        self.assertEqual(200, status)
        status, _headers, answer = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", "/api/v1/agent-map", headers=self.bearer(self.people["alex-phone"]))
        self.assertEqual(200, status)
        labels = {node["id"]: node["label"] for node in answer["nodes"] if node["id"] in saved}
        self.assertEqual(set(saved), set(labels))
        seen = page(self, answer, "boot(ROUTES({'/api/v1/ui-layouts':%s}));await sleep(60);out.at={%s};out.automatic=at(nodeWith('Task: '+%s));"
                    % (json.dumps(layout), ",".join(f"{json.dumps(task)}:at(nodeWith('Task: '+{json.dumps(label)}))" for task, label in labels.items()),
                       json.dumps(next(node["label"] for node in answer["nodes"] if node.get("task_id") == "T5"))))
        self.assertEqual({task: position for task, position in saved.items()}, {task: {"x": spot["x"], "y": spot["y"]} for task, spot in seen["at"].items()})      # (saved positions override the automatic layout)
        self.assertNotEqual({"x": 120, "y": 80}, seen["automatic"])                              # (a node nobody moved is where the automatic layout puts it)


# ============================================================================================ A12: the same audit rows from every door
class A12SameAuditRows(AcceptanceWorld):
    """One action, three doors: the map (its envelope carries the ``attempt_id`` of the node), the Work page (the same intent without it) and the command line (the real ``forgecommand`` command).

    * Cancel, retry with directions, direction: map, Work page, command line.
    * Hold, release and the stop of a set (``task.hold``, ``task.release_hold``, ``changeset.stop``) have no Work page control (the map and the command line are where they are offered), so the
      comparison is the map's envelope, the same intent sent without the map's attempt, and the command line.
    """

    DIRECTIONS = "Keep the change small."

    def sequence(self, intent_id: str) -> list[str]:
        return self.event_types(intent_id)

    def accepted(self, outcome: tuple[int, dict]) -> str:
        status, body = outcome
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        return body["intent_id"]

    def command_line(self, intent: str, target: str, params: dict) -> str:
        """What ``forgecommand task cancel`` and ``task retry-with-directions`` do: the controller's own intent service as the operator at the workstation, through the command line's write door."""
        before = {row["intent_id"] for row in self.intent_rows()}
        service, state_dir = _controller_intents(self.controller)
        with redirect_stderr(io.StringIO()):
            _submit_local(service, state_dir, intent, target, params)
        found = [row["intent_id"] for row in self.intent_rows() if row["intent_id"] not in before and row["intent_type"] == intent]
        self.assertEqual(1, len(found))
        return found[0]

    def cli(self, *argv: str, intent: str | None = None, expect: int = 0) -> tuple[str, str]:
        return cli_intent(self, argv, intent, expect)

    def interrupted(self, text: str, cause: str = "worker") -> tuple[str, str]:
        request_id, task_id = self.running_request(text, real=True)
        self.controller.interrupt_task(task_id)
        self.event(task_id, "RETRY_DECISION_RECORDED", failure_class="FAILED_DETERMINISTIC_CHECK", action="FAIL", retry_count=0)
        return request_id, task_id

    def test_which_commands_exist(self) -> None:
        parser = build_parser()
        self.assertEqual("cancel", parser.parse_args(["task", "cancel", "T1"]).task_command)
        self.assertEqual("retry-with-directions", parser.parse_args(["task", "retry-with-directions", "T1", "--directions", "x"]).task_command)
        held = parser.parse_args(["task", "hold", "T1", "--interrupt", "--attempt", "att-1"])
        self.assertEqual(("hold", True, "att-1"), (held.task_command, held.interrupt, held.attempt))
        self.assertEqual("release-hold", parser.parse_args(["task", "release-hold", "T1"]).task_command)
        steered = parser.parse_args(["requests", "direction", "rq-0123456789abcdef", "--text", "Keep it small", "--attempt", "att-1"])
        self.assertEqual(("direction", "Keep it small", "att-1"), (steered.requests_command, steered.text, steered.attempt))
        stopped = parser.parse_args(["changeset", "stop", "set-0123456789abcdef", "--plan"])
        self.assertEqual(("stop", True), (stopped.changeset_command, stopped.plan))
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parser.parse_args(["changeset", "stop", "set-0123456789abcdef", "--plan", "--confirm", "a" * 64])      # (a plan and a confirmation are different things)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parser.parse_args(["changeset", "stop", "set-0123456789abcdef", "--yes"])                                   # (there is no --yes)

    def test_cancel_from_the_map_the_work_page_and_the_command_line(self) -> None:
        sequences = {}
        for door in ("work page", "map", "command line"):
            _request, task_id = self.running_request(f"Tidy the docs {door}", real=True)
            self.runtime_exits()
            if door == "work page":
                intent_id = self.accepted(self.send("task.cancel", task_id, {"reason": "Canceled in the test"}))
            elif door == "map":
                intent_id = self.accepted(self.send("task.cancel", task_id, {"attempt_id": self.current(task_id), "reason": "Canceled in the test"}))
            else:
                intent_id = self.command_line("task.cancel", task_id, {"reason": "Canceled in the test"})
            sequences[door] = self.sequence(intent_id)
            self.assertEqual("CANCELED", self.state_of(task_id), door)
        self.assertEqual(sequences["work page"], sequences["map"])
        self.assertEqual(sequences["work page"], sequences["command line"])
        self.assertEqual(["INTENT_ACCEPTED"], sequences["map"][:1])
        self.assertEqual(["INTENT_COMPLETED"], sequences["map"][-1:])
        self.assertIn("CANCELLATION_COMPLETED", sequences["map"])

    def test_retry_with_directions_from_the_map_the_work_page_and_the_command_line(self) -> None:
        sequences = {}
        for door in ("work page", "map", "command line"):
            _request, task_id = self.interrupted(f"Tidy the docs {door}")
            if door == "work page":
                intent_id = self.accepted(self.send("task.retry_with_directions", task_id, {"directions": self.DIRECTIONS}))
            elif door == "map":
                intent_id = self.accepted(self.send("task.retry_with_directions", task_id, {"directions": self.DIRECTIONS, "attempt_id": self.current(task_id)}))
            else:
                intent_id = self.command_line("task.retry_with_directions", task_id, {"directions": self.DIRECTIONS})
            sequences[door] = self.sequence(intent_id)
            self.assertEqual("QUEUED", self.state_of(task_id), door)
            self.controller.cancel_task(task_id)
        self.assertEqual(sequences["work page"], sequences["map"])
        self.assertEqual(sequences["work page"], sequences["command line"])
        self.assertIn("TASK_DIRECTIONS_RECORDED", sequences["map"])

    def test_a_direction_from_the_map_the_work_page_and_the_command_line(self) -> None:
        """The command line has no ``--interrupt`` (a direction to a running step that does not stop it): the three doors are compared for the direction without an interruption, and the map and the
        Work page again with it."""
        sequences = {}
        for door in ("work page", "map", "command line"):
            request_id, task_id = self.running_request(f"Tidy the docs {door}", real=True)
            if door == "command line":
                with patch("forgecommand.request_flow.RequestFlow._spawn", staticmethod(lambda work: work())):      # (the decision runs at once, as in this world's own service)
                    intent_id, _out = self.cli("requests", "direction", request_id, "--text", DIRECTION, intent="request.direction")
            else:
                params = {"direction": DIRECTION}
                if door == "map":
                    params["attempt_id"] = self.current(task_id)
                intent_id = self.accepted(self.send("request.direction", request_id, params))
            sequences[door] = self.sequence(intent_id)
            self.controller.cancel_task(task_id)
        self.assertEqual(sequences["work page"], sequences["map"])
        self.assertEqual(sequences["work page"], sequences["command line"])

    def test_a_direction_with_an_interruption_from_the_map_and_the_work_page(self) -> None:
        sequences = {}
        for door in ("work page", "map"):
            request_id, task_id = self.running_request(f"Tidy the docs {door}", real=True)
            params = {"direction": DIRECTION, "interrupt": True}
            if door == "map":
                params["attempt_id"] = self.current(task_id)
            sequences[door] = self.sequence(self.accepted(self.send("request.direction", request_id, params)))
            self.controller.cancel_task(task_id)
        self.assertEqual(sequences["work page"], sequences["map"])
        self.assertIn("ATTEMPT_INTERRUPTED", sequences["map"])

    def test_hold_and_release_from_the_map_without_the_maps_attempt_and_from_the_command_line(self) -> None:
        held, released = {}, {}
        for door in ("without the attempt", "map", "command line"):
            _request, task_id = self.running_request(f"Tidy the docs {door}", real=True)
            if door == "command line":
                held_id, _out = self.cli("task", "hold", task_id, "--attempt", self.current(task_id), intent="task.hold")
                released_id, _out = self.cli("task", "release-hold", task_id, intent="task.release_hold")
            else:
                params = {"mode": "FINISH_STEP", "reason": "look first"}
                if door == "map":
                    params["attempt_id"] = self.current(task_id)
                held_id = self.accepted(self.send("task.hold", task_id, params))
                released_id = self.accepted(self.send("task.release_hold", task_id, {"reason": "looked"}))
            held[door], released[door] = self.sequence(held_id), self.sequence(released_id)
            self.controller.cancel_task(task_id)
        self.assertEqual(held["without the attempt"], held["map"])
        self.assertEqual(held["map"], held["command line"])
        self.assertEqual(released["without the attempt"], released["map"])
        self.assertEqual(released["map"], released["command line"])
        self.assertEqual(["INTENT_ACCEPTED", "TASK_HELD", "INTENT_COMPLETED"], held["map"])
        self.assertEqual("TASK_HOLD_RELEASED", released["map"][1])


class A12SameAuditRowsForASet(GroupWorld):
    """Stopping a set of work has no Work page control: the map sends ``changeset.stop`` with the reason, any other client sends the same, and ``forgecommand changeset stop`` (a plan, then a
    confirmation with its digest) sends it too.  The three stops write the same rows."""

    def sequence(self, intent_id: str) -> list[str]:
        return [row["event_type"] for row in self.db.query("SELECT event_type FROM audit_events WHERE intent_id=? ORDER BY audit_id", (intent_id,))]

    def test_stops_of_a_set_from_the_map_any_client_and_the_command_line_write_the_same_sequence_of_event_types(self) -> None:
        sequences = []
        for door in ("map", "any other client", "command line"):
            with patch("forgecommand.controller.endpoint_healthy", return_value=False):
                asked = self.ask_group("bob-phone", f"Rename the shared field in both services {door}")
                result = self.confirm_group("dana-phone", asked)
            if door == "command line":
                _none, planned = cli_intent(self, ("changeset", "stop", result["set_id"], "--plan"), "changeset.stop", expect=4)
                plan = json.loads(planned)
                self.assertTrue(plan["steps"] and plan["precondition_digest"], plan)
                intent_id, _out = cli_intent(self, ("changeset", "stop", result["set_id"], "--confirm", plan["precondition_digest"], "--reason", "the plan was wrong"), "changeset.stop")
            else:
                status, _headers, body = self.act("changeset.stop", result["set_id"], {"reason": "the plan was wrong"}, self.people["bob-phone"])
                self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
                intent_id = body["intent_id"]
            sequences.append(self.sequence(intent_id))
        self.assertEqual(sequences[0], sequences[1])
        self.assertEqual(sequences[0], sequences[2])
        self.assertEqual(("INTENT_ACCEPTED", "INTENT_COMPLETED"), (sequences[0][0], sequences[0][-1]))
        self.assertIn("CHANGESET_STOPPED", sequences[0])
        self.assertEqual(3, len(self.audit("CHANGESET_STOPPED")))


# ============================================================================================ FC-22.5 repair cycle 1: disclosure, Steer, and the anchor of a re-plan in a plain request
class AMachineThatIsNotApprovedIsNotDisclosed(AcceptanceWorld):
    def test_a_live_attempt_of_work_the_reader_may_not_read_on_a_revoked_machine_leaves_the_machine_out_of_the_json_entirely(self) -> None:
        _request, task_id = self.running_request("Tidy the docs", real=True)
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO machine_identities(machine_id,kind,state,qualification,enrolled_at,state_changed_at,approval_json) VALUES('machine-hidden-one','SSH','APPROVED','PASSED',?,?,'{}')",
                               ("2026-10-01T00:00:00+00:00", "2026-10-01T00:00:00+00:00"))
            connection.execute("INSERT INTO machine_identities(machine_id,kind,state,qualification,enrolled_at,state_changed_at,approval_json) VALUES('machine-approved-one','SSH','APPROVED','PASSED',?,?,'{}')",
                               ("2026-10-01T00:00:00+00:00", "2026-10-01T00:00:00+00:00"))
            connection.execute("UPDATE leases SET machine_id='machine-hidden-one' WHERE attempt_id IN (SELECT attempt_id FROM attempts WHERE task_id=?)", (task_id,))
            connection.execute("UPDATE machine_identities SET state='REVOKED' WHERE machine_id='machine-hidden-one'")
        full = self.read_map()                                                                    # (a reader of the work sees the machine and its edge; read before accounts exist)
        reader = A8AnUnavailableDependencyIsNamed.hidden_reader(self)
        text = json.dumps(self.read_map(token=reader))
        self.assertNotIn("machine-hidden-one", text)                                              # (not as a node, not in an edge, not anywhere)
        self.assertNotIn(task_id, text)
        self.assertEqual("REVOKED", self.nodes(full)["machine:machine-hidden-one"]["state"])
        self.assertIn(("runs_on", "machine:machine-hidden-one"), [(edge["kind"], edge["to"]) for edge in full["edges"]])
        # an approved machine used by hidden live work stays on the map for everyone, with its edge from the shape, as before
        with self.db.transaction() as connection:
            connection.execute("UPDATE leases SET machine_id='machine-approved-one' WHERE attempt_id IN (SELECT attempt_id FROM attempts WHERE task_id=?)", (task_id,))
        hidden = self.read_map(token=reader)
        self.assertIn("machine:machine-approved-one", self.nodes(hidden))
        self.assertTrue([edge for edge in hidden["edges"] if edge["kind"] == "runs_on" and edge["to"] == "machine:machine-approved-one" and edge["from"].startswith("hidden:")])


class SteerIsOfferedOnlyOnARunningStep(AcceptanceWorld):
    """Steer is for a step that is running: on the task or on its current attempt.  A stopped, blocked or queued task keeps its last attempt on the map, and gets no Steer there."""

    def menus(self, answer: dict, task_id: str) -> dict[str, list[str]]:
        task = self.task_node(answer, task_id)
        attempt = next(item for item in answer["nodes"] if item["kind"] == "attempt" and item.get("task_id") == task_id)
        seen = page(self, answer, "boot(ROUTES());await sleep(60);out.task=actionsOnly(menuLabels('Task: '+%s));out.attempt=actionsOnly(menuLabels('Attempt: '+%s+'.'));"
                    % (json.dumps(task["label"]), json.dumps(attempt["label"])), ACTION_PRELUDE)
        return seen

    def test_steer_on_a_running_task_and_attempt_and_on_no_other_state(self) -> None:
        _request, task_id = self.running_request("Tidy the docs", real=True)
        running = self.menus(self.read_map(), task_id)
        self.assertIn("Steer…", running["task"])
        self.assertIn("Steer…", running["attempt"])
        self.controller.interrupt_task(task_id)
        self.event(task_id, "RETRY_DECISION_RECORDED", failure_class="FAILED_DETERMINISTIC_CHECK", action="FAIL", retry_count=0)
        for state in ("STALLED", "BLOCKED", "QUEUED", "READY"):
            with self.subTest(state=state):
                with self.db.transaction() as connection:
                    connection.execute("UPDATE tasks SET state=? WHERE task_id=?", (state, task_id))
                answer = self.read_map()
                self.assertTrue([node for node in answer["nodes"] if node["kind"] == "attempt" and node.get("task_id") == task_id], "the last attempt is on the map")
                menus = self.menus(answer, task_id)
                self.assertNotIn("Steer…", menus["task"])
                self.assertNotIn("Steer…", menus["attempt"])

    def test_the_controller_accepts_a_direction_aimed_at_the_last_attempt_of_a_stopped_task_and_acts_on_the_stopped_step_as_the_work_page_does(self) -> None:
        """Server side: the attempt IS the task's current one, so the command is not refused as stale.  Nothing is running, so the planner is not asked and nothing is interrupted or re-planned; as
        for a direction from the Work page (D-039) the direction acts on the stopped step: it is recorded and the step is queued again with it.  No new attempt exists yet and nothing turns
        orange.  The page does not offer Steer there (use Respond); the controller treats the command exactly like the Work page's, so it need not refuse it."""
        request_id, task_id = self.running_request("Tidy the docs", real=True)
        self.controller.interrupt_task(task_id)
        self.event(task_id, "RETRY_DECISION_RECORDED", failure_class="FAILED_DETERMINISTIC_CHECK", action="FAIL", retry_count=0)
        before = self.attempt_ids(task_id)
        self.steer_content = json.dumps({"apply": "replan", "reason": "Decided for the test."})
        status, body = self.send("request.direction", request_id, {"direction": DIRECTION, "attempt_id": self.current(task_id)})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(before, self.attempt_ids(task_id))
        self.assertEqual("QUEUED", self.state_of(task_id))
        self.assertEqual([], [node for node in self.read_map()["nodes"] if node["kind"] == "task" and orange(node)])
        self.assertEqual(1, len(self.directions(request_id)))


class TwoStepsOfAPlainRequest(AcceptanceWorld):
    """A plain (single repository) request whose plan has two independent steps, both running.  Steering the second and deciding a re-plan turns only the second orange."""

    def plan_for(self, request):
        plan = super().plan_for(request)
        value = plan.plan_spec.to_object()
        first = dict(value["nodes"][0], read_scope=["docs/a/**"], write_scope=["docs/a/**"])
        second = dict(value["nodes"][0], node_id="second", title="Update the notes", read_scope=["docs/b/**"], write_scope=["docs/b/**"], outputs=[dict(value["nodes"][0]["outputs"][0], artifact_id="second-candidate")])
        value["nodes"] = [first, second]
        from forgecommand.orchestration import PlanSpec
        from forgecommand.structured_agents import StructuredPlan
        return StructuredPlan(plan.brief, PlanSpec.from_object(value))

    def test_only_the_second_step_turns_orange(self) -> None:
        self.script = [[RUNNABLE]] * 3
        request_id, view = self.confirmed_request("Tidy the docs and the notes")
        tasks = [task["task_id"] for task in view["tasks"]]
        self.assertEqual(2, len(tasks))
        first, second = tasks
        with self.db.transaction() as connection:
            for index, task_id in enumerate(tasks):
                connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status,started_at) "
                                   "VALUES(?,?,1,?,?,'/x','{}','v','p','1','RUNNING','2026-10-21T00:00:00+00:00')", (f"attempt-two-{index}", task_id, f"dispatch-two-{index}", "0" * 40))
                connection.execute("UPDATE tasks SET state='RUNNING',current_attempt=1 WHERE task_id=?", (task_id,))
        self.steer_content = json.dumps({"apply": "replan", "reason": "Decided for the test."})
        status, body = self.send("request.direction", request_id, {"direction": DIRECTION, "attempt_id": "attempt-two-1"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual("replan", self.decision_of(request_id))
        oranges = sorted(node["task_id"] for node in self.read_map()["nodes"] if node["kind"] == "task" and orange(node))
        self.assertEqual([second], oranges)
        self.assertNotIn(first, oranges)


if __name__ == "__main__":
    unittest.main()
