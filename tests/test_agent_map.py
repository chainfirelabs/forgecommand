"""FC-22.1 (D-062): the Agent Map read model, builder and loader.

``build`` is pure, so most of these tests give it written-out records: one fixture with all eight node kinds and all nine edge kinds, the redaction matrix, the filters, the evidence-only rules and
the bounds.  ``load`` is run over a scratch database: it reads in one transaction, so a row that changes between two table reads is not seen.  Every answer is validated against the schema.
"""
from __future__ import annotations

import copy
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import jsonschema

from forgecommand import agent_map, stopped_work, visibility
from forgecommand.database import Database
from forgecommand.request_flow import TASK_WORDS
from tests import fast_fixtures

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schemas" / "agent-map-v1.schema.json").read_text(encoding="utf-8"))
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA)
VALIDATORS = {"1.0": VALIDATOR, **{version: jsonschema.Draft202012Validator(json.loads((ROOT / "schemas" / f"agent-map-v{version}.schema.json").read_text(encoding="utf-8"))) for version in ("1.1", "1.2")}}
NOW = datetime(2026, 10, 20, 12, 0, 0, tzinfo=UTC)
PROJECT = "example/example-project"
SECRET = "secret/hidden-project"
REQUEST = "rq-0123456789abcdef"
SECRET_REQUEST = "rq-fedcba9876543210"
SET = "set-0123456789abcdef"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def hours(count: float) -> str:
    return (NOW - timedelta(hours=count)).isoformat(timespec="seconds")


def task(task_id: str, state: str = "RUNNING", repository: str = PROJECT, age: float = 1, **more: object) -> dict:
    return {"task_id": task_id, "repository_id": repository, "state": state, "objective": f"Objective of {task_id}", "current_attempt": 1, "attempt_limit": 3,
            "created_at": hours(age + 1), "updated_at": hours(age), **more}


def attempt(attempt_id: str, task_id: str, number: int = 1, status: str = "RUNNING", **more: object) -> dict:
    return {"attempt_id": attempt_id, "task_id": task_id, "attempt_number": number, "dispatch_id": f"dispatch-{attempt_id}", "status": status, "started_at": hours(0.5), "completed_at": None,
            "lease_id": f"lease-{attempt_id}", "lease_state": "ACTIVE", "lease_machine_id": "machine-1", "worker_id": f"worker-{attempt_id}", "model_identity": "example-model-b",
            "runtime_kind": "example-adapter", "worker_machine_id": "machine-1", "claim_capability_id": "cap-1", "configured_capability_id": None,
            "activity_last": hours(0.01), "activity_source": "worker", **more}      # (a run that showed life a moment ago; a quiet one passes activity_last=None)


def records() -> dict:
    """Every kind of node and edge: four roles (a planner and a reviewer assigned), a capability, a machine, a request, a plan, a set of work, three tasks and an attempt."""
    return {
        "roles_readable": True,
        "connections": [{"id": "conn-plan", "kind": "example-tool", "label": "Example planner", "model": "example-model-a"}, {"id": "conn-review", "kind": "local-model", "endpoint_id": "ep-1"}],
        "assignments": {"planner": ["conn-plan"], "reviewer": ["conn-review"]},
        "capabilities": [{"capability_id": "cap-1", "runtime_adapter": "example-adapter", "model_identity": "example-model-b", "availability": "AVAILABLE", "dispatchable": 1,
                          "observed_at": hours(1), "stale_after": (NOW + timedelta(hours=1)).isoformat(timespec="seconds"), "machine_id": "machine-1", "endpoint_id": "ep-1"}],
        "machines": [{"machine_id": "machine-1", "kind": "SSH", "state": "APPROVED", "last_contact_at": hours(0.1)}],
        "tasks": [task("T-a", "RUNNING"), task("T-b", "QUEUED", age=2), task("T-c", "BLOCKED", age=3), task("T-done", "ACCEPTED", age=30)],
        "plans": [{"plan_id": "plan-1", "repository_id": PROJECT, "planner_identity": "conn-plan", "status": "ACTIVE", "created_at": hours(40)}],
        "plan_nodes": [{"plan_id": "plan-1", "node_id": "n1", "task_id": "T-a"}, {"plan_id": "plan-1", "node_id": "n2", "task_id": "T-b"}, {"plan_id": "plan-1", "node_id": "n3", "task_id": "T-c"}],
        "plan_requests": [{"plan_id": "plan-1", "request_id": REQUEST}],
        "sets": [{"plan_id": "plan-1", "set_id": SET, "request_id": REQUEST, "group_id": "example-group"}],
        "dependencies": [{"task_id": "T-b", "depends_on_task_id": "T-a"}],
        "attempts": [attempt("att-1", "T-a")],
        "reviews": [{"task_id": "T-b", "decision": "PASS"}],
        "causes": {"T-c": stopped_work.WORKER_OUTCOME},
        "needs_human": ["T-c"],
        "limited": [],
    }


def everyone(task_id=None, repository_id=None) -> bool:    # noqa: ARG001
    return True


def reader(*projects: str, requests: tuple[str, ...] = (REQUEST,)) -> visibility.Reading:
    """A reader who may read tasks of the given projects, and open the given requests."""
    return visibility.Reading(False, False, lambda task_id, repository_id: repository_id in projects, lambda repository_id: repository_id in projects, lambda request_id: request_id in requests)


def made(records_: dict | None = None, reading: visibility.Reading | None = visibility.FULL, **kwargs: object) -> dict:
    answer = agent_map.build(records_ if records_ is not None else records(), reading, now=NOW, **kwargs)
    VALIDATORS[str(kwargs.get("schema", "1.0"))].validate(answer)      # (each answer against its own schema)
    return answer


def by_id(answer: dict) -> dict:
    return {node["id"]: node for node in answer["nodes"]}


def edges_of(answer: dict, kind: str) -> list[dict]:
    return [edge for edge in answer["edges"] if edge["kind"] == kind]


class EveryKindTests(unittest.TestCase):
    def test_one_fixture_has_every_node_kind_and_edge_kind_with_the_expected_endpoints(self) -> None:
        answer = made()
        nodes = by_id(answer)
        self.assertEqual(set(agent_map.NODE_KINDS), {node["kind"] for node in answer["nodes"]})
        self.assertEqual(set(agent_map.EDGE_KINDS), {edge["kind"] for edge in answer["edges"]})
        self.assertEqual({"connection:planner", "connection:reviewer", "connection:approval_recommender", "connection:answerer", "capability:cap-1", "machine:machine-1", f"request:{REQUEST}",
                          "plan:plan-1", "task:T-a", "task:T-b", "task:T-c", f"work_set:{SET}", "attempt:att-1"}, set(nodes))
        self.assertNotIn("task:T-done", nodes)                                  # (the current view: a finished task is not shown)
        link = f"/review/{REQUEST}"
        expected = {
            "request_plan": [(f"request:{REQUEST}", "plan:plan-1", None, None)],
            "plan_task": [("plan:plan-1", f"task:{name}", name, link) for name in ("T-a", "T-b")] + [("plan:plan-1", "task:T-c", "T-c", link)],
            "depends_on": [("task:T-b", "task:T-a", "T-b", link)],
            "planned_by": [("connection:planner", "plan:plan-1", None, None)],
            "task_attempt": [("task:T-a", "attempt:att-1", "T-a", link)],
            "runs_on": [("attempt:att-1", "machine:machine-1", "T-a", link)],
            "uses": [("attempt:att-1", "capability:cap-1", "T-a", link)],
            "reviewed_by": [("connection:reviewer", "task:T-b", "T-b", link)],
            "set_task": [(f"work_set:{SET}", f"task:{name}", name, link) for name in ("T-a", "T-b", "T-c")],
        }
        for kind, wanted in expected.items():
            found = sorted((edge["from"], edge["to"], edge.get("task_id"), edge.get("link")) for edge in edges_of(answer, kind))
            self.assertEqual(sorted(wanted), found, kind)
        self.assertEqual((False, 13, len(answer["edges"])), (answer["truncated"], answer["counts"]["nodes"], answer["counts"]["edges"]))
        self.assertEqual(("1.0", "current", None, None), (answer["schema_version"], answer["filter"], answer["since"], answer["project"]))

    def test_the_fields_of_each_node_come_from_the_records_and_appear_only_when_the_record_has_them(self) -> None:
        nodes = by_id(made())
        self.assertEqual({"id": "connection:planner", "kind": "connection", "label": "Planner", "state": "configured", "words": "Connections are assigned", "role": "planner",
                          "connection_id": "conn-plan", "connection_ids": ["conn-plan"], "adapter_kind": "example-tool", "model_identity": "example-model-a",
                          "condition": "IDLE", "condition_words": "Connections are assigned"}, nodes["connection:planner"])
        self.assertEqual("unassigned", nodes["connection:answerer"]["state"])
        self.assertNotIn("connection_id", nodes["connection:answerer"])
        self.assertEqual("ep-1", nodes["connection:reviewer"]["endpoint_id"])
        self.assertEqual({"id": "capability:cap-1", "kind": "capability", "label": "ep-1", "state": "AVAILABLE", "words": "Ready for work", "capability_id": "cap-1", "dispatchable": True,
                          "endpoint_id": "ep-1", "model_identity": "example-model-b", "adapter_kind": "example-adapter", "machine_id": "machine-1",
                          "condition": "ACTIVE_AGENT", "condition_words": "Ready for work, in use now"}, nodes["capability:cap-1"])
        self.assertEqual({"machine_id": "machine-1", "adapter_kind": "SSH", "state": "APPROVED"}, {key: nodes["machine:machine-1"][key] for key in ("machine_id", "adapter_kind", "state")})
        running = nodes["attempt:att-1"]
        self.assertEqual(("Objective of T-a attempt 1", "RUNNING", "Being worked on"), (running["label"], running["state"], running["words"]))
        for key, value in {"task_id": "T-a", "attempt_id": "att-1", "attempt_number": 1, "dispatch_id": "dispatch-att-1", "lease_id": "lease-att-1", "worker_id": "worker-att-1",
                           "model_identity": "example-model-b", "adapter_kind": "example-adapter", "machine_id": "machine-1", "capability_id": "cap-1"}.items():
            self.assertEqual(value, running[key], key)
        running_task = nodes["task:T-a"]
        self.assertEqual((TASK_WORDS["RUNNING"], PROJECT, "Objective of T-a", 1), (running_task["words"], running_task["repository_id"], running_task["label"], running_task["attempt_number"]))
        self.assertNotIn("cause", running_task)
        self.assertNotIn("needs_human", running_task)

    def test_a_field_without_a_record_is_left_out_not_invented(self) -> None:
        bare = records()
        bare["attempts"] = [attempt("att-1", "T-a", lease_id=None, lease_state=None, lease_machine_id=None, worker_id=None, model_identity=None, runtime_kind=None, worker_machine_id=None,
                                    claim_capability_id=None, status="CREATED")]
        answer = made(bare)
        shown = by_id(answer)["attempt:att-1"]
        for key in ("lease_id", "worker_id", "model_identity", "adapter_kind", "machine_id", "capability_id"):
            self.assertNotIn(key, shown, key)
        self.assertEqual([], edges_of(answer, "runs_on") + edges_of(answer, "uses"))

    def test_edges_are_returned_separately_with_a_bundle_key_and_count(self) -> None:
        two = records()
        two["reviews"] = [{"task_id": "T-b", "decision": "REWORK"}, {"task_id": "T-b", "decision": "PASS"}]
        answer = made(two)
        reviewed = edges_of(answer, "reviewed_by")
        self.assertEqual(2, len(reviewed))
        for item in reviewed:
            self.assertEqual(("connection:reviewer|task:T-b", 2), (item["bundle"], item["bundle_count"]))
        for item in edges_of(made(), "plan_task"):
            self.assertEqual((f"{item['from']}|{item['to']}", 1), (item["bundle"], item["bundle_count"]))

    def test_a_task_waiting_for_a_person_says_so_and_a_link_leads_to_the_work_page_when_the_request_cannot_be_opened(self) -> None:
        answer = made(reading=reader(PROJECT, requests=()))
        self.assertTrue(by_id(answer)["task:T-c"]["needs_human"])
        self.assertNotIn(f"request:{REQUEST}", by_id(answer))                                # (a request the reader cannot open is not shown)
        links = {edge["task_id"]: edge.get("link") for edge in edges_of(answer, "plan_task")}
        self.assertEqual({"T-a": None, "T-b": None, "T-c": visibility.NEEDS_YOU_LINK}, links)


class EvidenceOnlyTests(unittest.TestCase):
    def test_a_stopped_tasks_cause_comes_from_the_classifier_and_an_unknown_cause_says_so(self) -> None:
        for given, cause, label in ((stopped_work.WORKER_OUTCOME, stopped_work.WORKER_OUTCOME, stopped_work.CAUSE_LABELS[stopped_work.WORKER_OUTCOME]),
                                    (stopped_work.PLAN_DEFECT, stopped_work.PLAN_DEFECT, stopped_work.CAUSE_LABELS[stopped_work.PLAN_DEFECT]),
                                    (stopped_work.SENT_BACK, stopped_work.WORKER_OUTCOME, stopped_work.CAUSE_LABELS[stopped_work.SENT_BACK]),
                                    (stopped_work.UNKNOWN, stopped_work.UNKNOWN, "reason unknown"), ("SOMETHING_NEW", stopped_work.UNKNOWN, "reason unknown"), (None, stopped_work.UNKNOWN, "reason unknown")):
            with self.subTest(given=given):
                data = records()
                data["causes"] = {} if given is None else {"T-c": given}
                for schema in agent_map.SCHEMAS:      # (every published schema is a closed set: a newer cause is given as the published one that fits it, with its own label)
                    shown = by_id(made(data, schema=schema))["task:T-c"]
                    self.assertEqual((cause, label), (shown["cause"], shown["cause_label"]), schema)
        self.assertNotIn("cause", by_id(made())["task:T-b"])                                # (only blocked, stopped and failed tasks carry one)

    def test_planned_by_is_omitted_when_the_planner_identity_cannot_be_mapped_to_a_connection(self) -> None:
        for identity in ("an-unknown-planner", "conn-review", "", "conn-plan "):             # (a name that is not a connection assigned to the planner job is never guessed at)
            with self.subTest(identity=identity):
                data = records()
                data["plans"][0]["planner_identity"] = identity
                self.assertEqual([], edges_of(made(data), "planned_by"))
        data = records()
        data["assignments"] = {}
        self.assertEqual([], edges_of(made(data), "planned_by"))

    def test_runs_on_appears_only_when_a_lease_or_worker_names_an_approved_machine(self) -> None:
        for lease, worker, shown in (("machine-1", None, True), (None, "machine-1", True), ("local", "local", False), (None, None, False), ("machine-unknown", None, False), ("", "", False)):
            with self.subTest(lease=lease, worker=worker):
                data = records()
                data["attempts"] = [attempt("att-1", "T-a", lease_machine_id=lease, worker_machine_id=worker)]
                self.assertEqual(shown, bool(edges_of(made(data), "runs_on")))

    def test_uses_needs_a_known_capability(self) -> None:
        data = records()
        data["attempts"] = [attempt("att-1", "T-a", claim_capability_id=None, configured_capability_id="cap-1")]
        self.assertEqual(1, len(edges_of(made(data), "uses")))                                # (the worker's own record of the capability counts)
        data["attempts"] = [attempt("att-1", "T-a", claim_capability_id="cap-gone", configured_capability_id=None)]
        self.assertEqual([], edges_of(made(data), "uses"))

    def test_a_review_without_a_model_reviewer_is_not_an_edge_and_a_machine_that_is_not_approved_is_not_a_node(self) -> None:
        data = records()
        data["reviews"], data["machines"] = [], []
        answer = made(data)
        self.assertEqual([], edges_of(answer, "reviewed_by") + edges_of(answer, "runs_on"))
        self.assertNotIn("machine:machine-1", by_id(answer))

    def test_a_capability_that_was_not_seen_recently_is_stale_and_a_broken_record_is_unknown(self) -> None:
        for observed, stale_after, state in ((hours(5), hours(2), "STALE"), ("garbage", hours(2), "UNKNOWN"), (hours(1), hours(3), "UNKNOWN"), (hours(1), "", "UNKNOWN")):
            with self.subTest(state=state, observed=observed):
                data = records()
                data["capabilities"][0].update(observed_at=observed, stale_after=stale_after)
                self.assertEqual(state, by_id(made(data))["capability:cap-1"]["state"])
        data = records()
        data["capabilities"][0]["availability"] = "UNAVAILABLE"
        self.assertEqual("UNAVAILABLE", by_id(made(data))["capability:cap-1"]["state"])

    def test_unreadable_settings_are_shown_as_unknown_not_as_unassigned(self) -> None:
        data = records()
        data["roles_readable"], data["assignments"], data["connections"] = False, {}, []
        self.assertEqual({"unknown"}, {node["state"] for node in made(data)["nodes"] if node["kind"] == "connection"})

    def test_a_role_in_the_assignments_that_is_not_one_of_the_four_jobs_is_shown_too(self) -> None:
        data = records()
        data["assignments"]["example_role"] = ["conn-plan"]
        self.assertIn("connection:example_role", by_id(made(data)))

    def test_text_from_the_records_is_cleaned_and_bounded(self) -> None:
        data = records()
        data["tasks"][0]["objective"] = "Do it\x00 now see https://tools.example.test/x " + "o" * 500
        shown = by_id(made(data))["task:T-a"]["label"]
        self.assertLessEqual(len(shown), agent_map.MAX_LABEL)
        self.assertNotIn("://", shown)
        self.assertNotRegex(shown, r"[\x00-\x1f]")


class RedactionTests(unittest.TestCase):
    def hidden_records(self) -> dict:
        """A task of a project the reader may not read, with its own request, plan, attempt, worker and review, and another hidden task in a plan shared with a readable one."""
        data = records()
        data["tasks"] += [task("T-h", "RUNNING", SECRET, age=0.5), task("T-h2", "QUEUED", SECRET, age=4)]
        data["plans"] += [{"plan_id": "plan-h", "repository_id": SECRET, "planner_identity": "conn-plan", "status": "ACTIVE", "created_at": hours(5)}]
        data["plan_nodes"] += [{"plan_id": "plan-h", "node_id": "h1", "task_id": "T-h"}, {"plan_id": "plan-1", "node_id": "n4", "task_id": "T-h2"}]
        data["plan_requests"] += [{"plan_id": "plan-h", "request_id": SECRET_REQUEST}]
        data["sets"] += [{"plan_id": "plan-h", "set_id": "set-fedcba9876543210", "request_id": SECRET_REQUEST, "group_id": "secret-group"}]
        data["attempts"] += [attempt("att-h", "T-h", lease_id="lease-h", worker_id="worker-h", model_identity="secret-model")]
        data["reviews"] += [{"task_id": "T-h", "decision": "PASS"}]
        data["dependencies"] += [{"task_id": "T-a", "depends_on_task_id": "T-h"}]
        data["causes"]["T-h"] = stopped_work.PLAN_DEFECT
        return data

    REAL = ("T-h", "att-h", "plan-h", SECRET, SECRET_REQUEST, "worker-h", "lease-h", "secret-model", "secret-group", "set-fedcba9876543210", "dispatch-att-h", "Objective of T-h")

    def test_a_task_the_reader_may_not_read_is_only_a_shape(self) -> None:
        answer = made(self.hidden_records(), reader(PROJECT))
        shape = [node for node in answer["nodes"] if node.get("anonymous")]
        self.assertEqual(2, len(shape))
        for node in shape:
            self.assertEqual({"id", "kind", "label", "anonymous", "state", "words", "condition"}, set(node))      # (FC-22.4 adds the one field, the shape of the state)
            self.assertEqual(("task", visibility.ANONYMOUS_LABEL, True), (node["kind"], node["label"], node["anonymous"]))
            self.assertRegex(node["id"], r"^hidden:[0-9]+$")
        text = json.dumps(answer)
        for real in self.REAL:
            self.assertNotIn(real, text, real)
        self.assertEqual([], [node for node in answer["nodes"] if node["kind"] == "attempt" and node["task_id"] != "T-a"])
        self.assertNotIn(f"request:{SECRET_REQUEST}", by_id(answer))                         # (its request, plan and set are absent)
        self.assertNotIn("plan:plan-h", by_id(answer))
        self.assertNotIn("work_set:set-fedcba9876543210", by_id(answer))

    def test_edges_to_a_hidden_task_keep_their_kind_but_carry_no_task_id_and_no_link(self) -> None:
        answer = made(self.hidden_records(), reader(PROJECT))
        opaque = {node["id"] for node in answer["nodes"] if node.get("anonymous")}
        touching = [edge for edge in answer["edges"] if edge["from"] in opaque or edge["to"] in opaque]
        self.assertTrue(touching)
        for edge in touching:
            if edge["kind"] != "depends_on" or edge["from"] in opaque:
                self.assertNotIn("task_id", edge, edge)
                self.assertNotIn("link", edge, edge)
        kinds = {edge["kind"] for edge in touching}
        self.assertEqual({"plan_task", "set_task", "depends_on", "reviewed_by", "runs_on", "uses"}, kinds)
        # the shared plan names the hidden task by its opaque id only
        shared = [edge for edge in edges_of(answer, "plan_task") if edge["to"] in opaque]
        self.assertEqual(1, len(shared))
        # the machine and the capability a hidden task uses are everyone's, but name nothing of the task
        for kind, target in (("runs_on", "machine:machine-1"), ("uses", "capability:cap-1")):
            (hidden_edge,) = [edge for edge in edges_of(answer, kind) if edge["from"] in opaque]
            self.assertEqual((target, {"kind", "from", "to", "bundle", "bundle_count"}), (hidden_edge["to"], set(hidden_edge)))

    def test_hidden_ids_are_opaque_and_new_in_every_answer_not_derived_from_the_real_id(self) -> None:
        first = made(self.hidden_records(), reader(PROJECT))
        shuffled = self.hidden_records()
        shuffled["tasks"] = list(reversed(shuffled["tasks"]))
        again = made(shuffled, reader(PROJECT))
        for answer in (first, again):
            self.assertEqual({"hidden:1", "hidden:2"}, {node["id"] for node in answer["nodes"] if node.get("anonymous")})
        # (the numbers follow the order of the answer, never the id of a task)
        renamed = self.hidden_records()
        for row in renamed["tasks"]:
            if row["task_id"] == "T-h":
                row["task_id"] = "T-zzz"
        renamed["plan_nodes"][-2]["task_id"] = "T-zzz"
        renamed["attempts"][-1]["task_id"] = "T-zzz"
        renamed["reviews"][-1]["task_id"] = "T-zzz"
        renamed["dependencies"][-1]["depends_on_task_id"] = "T-zzz"
        self.assertEqual({"hidden:1", "hidden:2"}, {node["id"] for node in made(renamed, reader(PROJECT))["nodes"] if node.get("anonymous")})

    def test_a_reader_with_access_sees_it_in_full_and_so_does_an_administrator(self) -> None:
        for reading in (reader(PROJECT, SECRET, requests=(REQUEST, SECRET_REQUEST)), visibility.FULL):
            answer = made(self.hidden_records(), reading)
            nodes = by_id(answer)
            self.assertEqual([], [node for node in answer["nodes"] if node.get("anonymous")])
            for identifier in ("task:T-h", "attempt:att-h", "plan:plan-h", f"request:{SECRET_REQUEST}", "work_set:set-fedcba9876543210"):
                self.assertIn(identifier, nodes)
            self.assertEqual(("secret-model", "worker-h", SECRET), tuple(nodes[key][field] for key, field in (("attempt:att-h", "model_identity"), ("attempt:att-h", "worker_id"), ("task:T-h", "repository_id"))))

    def test_unknown_visibility_anonymises(self) -> None:
        def boom(task_id, repository_id):      # noqa: ANN001, ARG001
            raise RuntimeError("cannot decide")
        broken = visibility.Reading(False, False, boom, boom, boom)
        for reading in (None, broken):
            answer = made(reading=reading)
            self.assertEqual(["connection"] * 4 + ["capability", "machine"], [node["kind"] for node in answer["nodes"] if node["kind"] != "task"])
            self.assertEqual({True}, {node.get("anonymous") for node in answer["nodes"] if node["kind"] == "task"})
            text = json.dumps(answer)
            for real in ("T-a", "T-b", "T-c", "att-1", "plan-1", REQUEST, PROJECT, "worker-att-1", "lease-att-1"):
                self.assertNotIn(real, text, real)

    def test_configured_agents_and_machines_are_visible_to_every_reader(self) -> None:
        answer = made(reading=reader())
        kinds = {node["kind"] for node in answer["nodes"]}
        self.assertTrue({"connection", "capability", "machine"} <= kinds)
        self.assertNotIn("plan", kinds)
        self.assertNotIn("attempt", kinds)

    def test_how_often_a_hidden_task_was_reviewed_is_not_shown_but_a_readable_tasks_reviews_are(self) -> None:
        data = self.hidden_records()
        data["reviews"] = [{"task_id": "T-h", "decision": "REWORK"}, {"task_id": "T-h", "decision": "PASS"}, {"task_id": "T-b", "decision": "REWORK"}, {"task_id": "T-b", "decision": "PASS"}]
        answer = made(data, reader(PROJECT))
        opaque = {node["id"] for node in answer["nodes"] if node.get("anonymous")}
        (hidden_review,) = [edge for edge in edges_of(answer, "reviewed_by") if edge["to"] in opaque]
        self.assertEqual(1, hidden_review["bundle_count"])
        visible_reviews = [edge for edge in edges_of(answer, "reviewed_by") if edge["to"] == "task:T-b"]
        self.assertEqual([2, 2], [edge["bundle_count"] for edge in visible_reviews])
        for edge in answer["edges"]:
            if edge["from"] in opaque or edge["to"] in opaque:
                self.assertEqual(1, edge["bundle_count"], edge)

    def test_several_live_attempts_of_a_hidden_task_give_one_edge_of_each_kind_and_non_live_ones_give_none(self) -> None:
        data = self.hidden_records()
        data["attempts"] += [attempt("att-h2", "T-h", 2, lease_id="lease-h2", worker_id="worker-h2"), attempt("att-h3", "T-h", 3, lease_id="lease-h3")]
        answer = made(data, reader(PROJECT))
        opaque = {node["id"] for node in answer["nodes"] if node.get("anonymous")}
        for kind in ("runs_on", "uses"):
            hidden_edges = [edge for edge in edges_of(answer, kind) if edge["from"] in opaque]
            self.assertEqual([1], [edge["bundle_count"] for edge in hidden_edges], kind)
            self.assertEqual(1, len(hidden_edges), kind)
        ended = self.hidden_records()
        ended["attempts"] = [row for row in ended["attempts"] if row["task_id"] != "T-h"] + [
            attempt("att-h", "T-h", 1, status="CANCELED", lease_state="RELEASED"), attempt("att-h2", "T-h", 2, status="DISPATCH_FAILED", lease_state=None)]
        shown = made(ended, reader(PROJECT))
        hidden_ids = {node["id"] for node in shown["nodes"] if node.get("anonymous")}
        self.assertEqual([], [edge for edge in shown["edges"] if edge["kind"] in {"runs_on", "uses"} and edge["from"] in hidden_ids])
        self.assertEqual([], [edge for edge in shown["edges"] if edge["kind"] == "task_attempt" and edge["to"].startswith("attempt:att-h")])

    def test_a_cut_map_names_no_hidden_identifier(self) -> None:
        data = self.hidden_records()
        for index in range(600):
            data["tasks"].append(task(f"T-fill-{index:04d}", "QUEUED", SECRET, age=5 + index / 100))
            data["plan_nodes"].append({"plan_id": "plan-h", "node_id": f"f{index}", "task_id": f"T-fill-{index:04d}"})
        answer = made(data, reader(PROJECT))
        self.assertTrue(answer["truncated"])
        self.assertEqual(agent_map.MAX_NODES, len(answer["nodes"]))
        text = json.dumps(answer)
        for real in (*self.REAL, "T-fill-"):
            self.assertNotIn(real, text, real)

    def test_a_dependency_between_two_hidden_tasks_names_neither(self) -> None:
        data = self.hidden_records()
        data["dependencies"] = [{"task_id": "T-h", "depends_on_task_id": "T-h2"}]
        answer = made(data, reader(PROJECT))
        (edge,) = edges_of(answer, "depends_on")
        self.assertEqual({"kind", "from", "to", "bundle", "bundle_count"}, set(edge))
        self.assertRegex(edge["from"] + edge["to"], r"^hidden:[0-9]+hidden:[0-9]+$")


class FilterTests(unittest.TestCase):
    def data(self) -> dict:
        data = records()
        data["tasks"] = [task("T-live", "RUNNING", age=1), task("T-new-done", "ACCEPTED", age=24), task("T-old-done", "ACCEPTED", age=24 * 10), task("T-failed", "FAILED", age=48),
                         task("T-ancient", "CANCELED", age=24 * 80), task("T-other", "QUEUED", "example/other-project", age=2), task("T-garbled", "ACCEPTED", updated_at="garbage")]
        for key in ("plan_nodes", "plans", "plan_requests", "sets", "dependencies", "attempts", "reviews"):
            data[key] = []
        return data

    def tasks_of(self, **kwargs: object) -> set[str]:
        return {node["task_id"] for node in made(self.data(), **kwargs)["nodes"] if node["kind"] == "task"}

    def test_current_is_the_default_and_shows_work_that_has_not_ended(self) -> None:
        self.assertEqual({"T-live", "T-other"}, self.tasks_of())
        self.assertEqual({"T-live", "T-other"}, self.tasks_of(filter="current"))

    def test_completed_shows_what_ended_at_or_after_since_and_defaults_to_the_last_seven_days_in_the_route(self) -> None:
        self.assertEqual({"T-new-done", "T-failed"}, self.tasks_of(filter="completed", since=NOW - timedelta(days=7)))
        self.assertEqual({"T-new-done", "T-failed", "T-old-done"}, self.tasks_of(filter="completed", since=NOW - timedelta(days=30)))
        self.assertEqual({"T-new-done"}, self.tasks_of(filter="completed", since=NOW - timedelta(hours=25)))
        self.assertEqual("completed", made(self.data(), filter="completed", since=NOW - timedelta(days=7))["filter"])

    def test_history_shows_everything_touched_since(self) -> None:
        self.assertEqual({"T-live", "T-other", "T-new-done", "T-failed"}, self.tasks_of(filter="history", since=NOW - timedelta(days=7)))
        self.assertEqual({"T-live", "T-other", "T-new-done", "T-failed", "T-old-done", "T-ancient"}, self.tasks_of(filter="history", since=NOW - timedelta(days=89)))

    def test_a_project_limits_the_work_but_not_the_configured_agents(self) -> None:
        answer = made(self.data(), project="example/other-project")
        self.assertEqual({"T-other"}, {node["task_id"] for node in answer["nodes"] if node["kind"] == "task"})
        self.assertEqual("example/other-project", answer["project"])
        self.assertIn("capability:cap-1", by_id(answer))

    def test_an_unknown_filter_is_refused(self) -> None:
        with self.assertRaises(agent_map.AgentMapInvalid):
            agent_map.build(records(), visibility.FULL, filter="everything", now=NOW)

    def test_the_question_is_checked_in_plain_words(self) -> None:
        ok = {"filter": "history", "since": "2026-10-15T00:00:00Z"}
        self.assertEqual(("history", datetime(2026, 10, 15, tzinfo=UTC), None), agent_map.parse_query(ok, NOW))
        self.assertEqual(("current", None, None), agent_map.parse_query({}, NOW))
        self.assertEqual(("current", None, PROJECT), agent_map.parse_query({"project": PROJECT, "since": "garbage"}, NOW))            # (current ignores since)
        self.assertEqual(("completed", NOW - timedelta(days=7), None), agent_map.parse_query({"filter": "completed"}, NOW))
        self.assertEqual(datetime(2026, 10, 15, 1, 0, tzinfo=UTC), agent_map.parse_query({"filter": "completed", "since": "2026-10-15T03:00:00+02:00"}, NOW)[1])
        self.assertEqual(datetime(2026, 10, 15, 1, 0, tzinfo=UTC), agent_map.parse_query({"filter": "completed", "since": "2026-10-15T03:00:00 02:00"}, NOW)[1])   # ("+" arrives as a space)
        bad = [{"filter": "all"}, {"filter": ""}, {"filter": "history"}, {"filter": "history", "since": "yesterday"}, {"filter": "history", "since": "2026-10-15T00:00:00"},
               {"filter": "history", "since": "2026-10-21T00:00:00Z"}, {"filter": "history", "since": "2026-07-01T00:00:00Z"}, {"filter": "completed", "since": ""}, {"project": "bad id!"},
               {"project": ""}, {"surprise": "1"}]
        for query in bad:
            with self.subTest(query=query), self.assertRaises(agent_map.AgentMapInvalid) as caught:
                agent_map.parse_query(query, NOW)
            self.assertTrue(str(caught.exception).endswith((".", "=current")) or "." in str(caught.exception), str(caught.exception))
        exactly = NOW - timedelta(days=90)
        self.assertEqual(exactly, agent_map.parse_query({"filter": "history", "since": exactly.isoformat()}, NOW)[1])               # (90 days is allowed)


class PathologicalIdTests(unittest.TestCase):
    def test_a_very_long_or_odd_record_id_still_gives_a_valid_node_and_edges_that_resolve(self) -> None:
        long_id = "T-" + "x" * 400 + " see https://tools.example.test/path"
        data = records()
        data["tasks"] = [task(long_id, "RUNNING"), task("T-b", "QUEUED")]
        data["plan_nodes"] = [{"plan_id": "plan-1", "node_id": "n1", "task_id": long_id}, {"plan_id": "plan-1", "node_id": "n2", "task_id": "T-b"}]
        data["dependencies"] = [{"task_id": "T-b", "depends_on_task_id": long_id}]
        data["attempts"] = [attempt("att-" + "y" * 400, long_id, claim_capability_id="cap-1")]
        data["plans"][0]["plan_id"] = data["plan_nodes"][0]["plan_id"] = data["plan_nodes"][1]["plan_id"] = "plan-" + "p" * 400
        data["plan_requests"][0]["plan_id"] = data["sets"][0]["plan_id"] = "plan-" + "p" * 400
        data["causes"], data["needs_human"], data["reviews"] = {}, [], []
        answer = made(data)                                                                # (validated against the schema)
        ids = {node["id"] for node in answer["nodes"]}
        self.assertTrue(all(len(identifier) <= 260 for identifier in ids))
        self.assertIn("task:T-b", ids)
        kinds = {edge["kind"] for edge in answer["edges"]}
        self.assertTrue({"plan_task", "depends_on", "task_attempt", "runs_on", "uses", "request_plan", "set_task"} <= kinds)
        for edge in answer["edges"]:
            self.assertTrue(edge["from"] in ids and edge["to"] in ids, edge)


class BoundTests(unittest.TestCase):
    def many(self, tasks_: int) -> dict:
        data = records()
        data["tasks"] = [task(f"T-{index:04d}", "QUEUED", age=index / 100 + 0.01) for index in range(tasks_)]
        data["plans"], data["plan_requests"], data["sets"], data["attempts"], data["reviews"], data["dependencies"], data["causes"], data["needs_human"] = [], [], [], [], [], [], {}, []
        data["plan_nodes"] = []
        return data

    def test_over_five_hundred_nodes_is_cut_with_truncated_and_the_configured_agents_are_kept_first(self) -> None:
        answer = made(self.many(700))
        self.assertTrue(answer["truncated"])
        self.assertEqual(agent_map.MAX_NODES, len(answer["nodes"]))
        configured = 4 + 1 + 1
        self.assertEqual(["connection"] * 4 + ["capability", "machine"], [node["kind"] for node in answer["nodes"][:configured]])
        self.assertEqual(configured + 700 - agent_map.MAX_NODES, answer["counts"]["nodes_left_out"])
        shown = [node["task_id"] for node in answer["nodes"] if node["kind"] == "task"]
        self.assertEqual("T-0000", shown[0])                                                    # (newest activity first)
        self.assertNotIn("T-0699", shown)

    def test_over_two_thousand_edges_is_cut_with_truncated_and_never_leaves_an_edge_without_its_nodes(self) -> None:
        data = self.many(300)
        data["dependencies"] = [{"task_id": f"T-{a:04d}", "depends_on_task_id": f"T-{b:04d}"} for a in range(300) for b in range(300) if a > b][:2600]
        answer = made(data)
        self.assertTrue(answer["truncated"])
        self.assertEqual(agent_map.MAX_EDGES, len(answer["edges"]))
        self.assertEqual(600, answer["counts"]["edges_left_out"])
        ids = {node["id"] for node in answer["nodes"]}
        for edge in answer["edges"]:
            self.assertTrue(edge["from"] in ids and edge["to"] in ids)

    def test_an_edge_to_a_node_that_was_cut_is_dropped_and_counted(self) -> None:
        data = self.many(700)
        data["dependencies"] = [{"task_id": "T-0000", "depends_on_task_id": "T-0699"}]
        answer = made(data)
        self.assertEqual([], answer["edges"])
        self.assertEqual(1, answer["counts"]["edges_left_out"])

    def test_a_table_that_reached_its_limit_makes_the_answer_truncated(self) -> None:
        data = records()
        data["limited"] = ["attempts"]
        answer = made(data)
        self.assertEqual((True, ["attempts"]), (answer["truncated"], answer["counts"]["tables_limited"]))

    def test_the_answer_stays_under_the_response_bound(self) -> None:
        data = self.many(600)
        for row in data["tasks"]:
            row["objective"] = "x" * 400
        answer = made(data)
        self.assertLess(len(json.dumps(answer, separators=(",", ":")).encode()), agent_map.MAX_BYTES + 1000)

    def test_a_small_map_is_not_truncated(self) -> None:
        self.assertFalse(made()["truncated"])


# ======================================================================================================= the loader
SCHEMA_SEED = """
INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,required_checks_json,attempt_limit,current_attempt,created_at,updated_at)
VALUES(?,?,?,?,'LOW','none','[]','[]',3,1,?,?);
"""


class LoaderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "controller.sqlite3"
        self.db = Database(self.path)
        self.db.migrate()

    def write(self, statements: list[tuple[str, tuple]]) -> None:
        with closing(sqlite3.connect(self.path)) as connection:        # (a plain connection: foreign keys are off, so a fixture need not build the whole chain of records)
            for sql, parameters in statements:
                connection.execute(sql, parameters)
            connection.commit()

    def seed(self) -> None:
        self.write([
            ("INSERT OR IGNORE INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,"
             "credential_profile,policy_profile,created_at,updated_at) VALUES(?,'1.0','github','example','https://example.test/x.git','origin','/nowhere','main','private','none','default',?,?)",
             (PROJECT, hours(9), hours(9))),
            *[(SCHEMA_SEED, (name, PROJECT, state, f"Objective of {name}", hours(age + 1), hours(age))) for name, state, age in
              (("T-1", "RUNNING", 1), ("T-2", "QUEUED", 2), ("T-3", "ACCEPTED", 5), ("T-4", "BLOCKED", 3))],
            ("INSERT INTO objective_plans(plan_id,schema_version,brief_id,brief_digest,repository_id,context_id,context_digest,planner_identity,status,created_at) VALUES('plan-1','1.0','b','d',?,'c','d','conn-plan','ACTIVE',?)",
             (PROJECT, hours(8))),
            *[("INSERT INTO plan_nodes(plan_id,node_id,task_id,position,dependencies_json,capability_requirement_json,status) VALUES('plan-1',?,?,?,'[]','{}','READY')", (f"n{index}", name, index))
              for index, name in enumerate(("T-1", "T-2", "T-3", "T-4"))],
            ("INSERT INTO request_plan_links(objective_plan_id,request_id,linked_at) VALUES('plan-1',?,?)", (REQUEST, hours(8))),
            ("INSERT INTO dependencies(task_id,depends_on_task_id) VALUES('T-2','T-1')", ()),
            ("INSERT INTO workers(worker_id,runtime_kind,model_identity,configuration_json,state,created_at,machine_id) VALUES('worker-1','example-adapter','example-model-b',?, 'RUNNING',?,'machine-1')",
             (json.dumps({"capability_id": "cap-1"}), hours(1))),
            ("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status,started_at) "
             "VALUES('att-1','T-1',1,'dispatch-1',?, '/x','{\"SECRET-PACKET\":1}','v','p','1','RUNNING',?)", ("0" * 40, hours(0.5))),
            ("INSERT INTO leases(lease_id,worker_id,task_id,attempt_id,worktree_id,lease_started,lease_expires,last_heartbeat,state,machine_id) VALUES('lease-1','worker-1','T-1','att-1','wt-1',?,?,?,'ACTIVE','machine-1')",
             (hours(1), hours(-1), hours(0.1))),
            ("INSERT INTO worker_capabilities(capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,availability,dispatchable,slot_count,tool_permissions_json,repository_access_json,"
             "max_risk,current_load,cost_rank,observed_at,stale_after,evidence_json,machine_id) VALUES('cap-1','1.0','example-adapter','example-model-b','[]','AVAILABLE',1,1,'[]','[]','LOW',0,1,?,?,'{}','machine-1')",
             (hours(1), hours(-1))),
            ("INSERT INTO capability_claims(claim_id,capability_id,task_id,attempt_id,slots,state,acquired_at) VALUES('claim-1','cap-1','T-1','att-1',1,'ACTIVE',?)", (hours(1),)),
            ("INSERT INTO machine_identities(machine_id,kind,state,qualification,enrolled_at,state_changed_at,approval_json) VALUES('machine-1','SSH','APPROVED','PASSED',?,?,'{}')", (hours(9), hours(9))),
            ("INSERT INTO machine_identities(machine_id,kind,state,qualification,enrolled_at,state_changed_at) VALUES('machine-2','SSH','QUARANTINED','NONE',?,?)", (hours(9), hours(9))),
        ])

    def loaded(self, **kwargs: object) -> dict:
        return agent_map.load(self.db, None, now=NOW, **kwargs)

    def quiet_world(self, *, beat_hours: float = 0.1, lease_state: str = "ACTIVE", progress_hours: float | None = None, schema: str = "1.2") -> dict:
        """P10-01: the seeded run with its worker's last check-in ``beat_hours`` ago (the attempt began 0.5 h ago); the agent's progress mark ``progress_hours`` ago when given."""
        self.seed()
        self.write([("UPDATE leases SET last_heartbeat=?,state=? WHERE lease_id='lease-1'", (hours(beat_hours), lease_state))])
        if progress_hours is not None:
            self.write([("INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,token_digest,started_at,last_heartbeat) "
                         "VALUES('run-1','T-1','att-1','dispatch-1','omp-acp',1,?,'RUNNING',?,?,?)", ("c" * 64, "t" * 64, hours(0.5), hours(progress_hours)))])
        return by_id(made(self.loaded(), visibility.FULL, schema=schema))

    def test_a_quiet_live_attempt_and_its_task_say_no_activity_with_the_next_step(self) -> None:
        nodes = self.quiet_world(beat_hours=0.4)      # 24 minutes of silence
        for key in ("attempt:att-1", "task:T-1"):
            self.assertEqual("NO_ACTIVITY", nodes[key]["condition"], key)
            self.assertTrue(nodes[key]["condition_words"].startswith("No activity for 24 minutes - it may be stuck. Open the task"), nodes[key]["condition_words"])
        self.assertEqual(("worker", 600, 1440), (nodes["attempt:att-1"]["activity_source"], nodes["attempt:att-1"]["stale_after_seconds"], nodes["attempt:att-1"]["last_activity_seconds"]))
        self.assertEqual(hours(0.4), nodes["attempt:att-1"]["last_activity_at"])
        self.assertEqual(hours(0.4), nodes["task:T-1"]["last_activity_at"])

    def test_a_recent_heartbeat_stays_running(self) -> None:
        nodes = self.quiet_world(beat_hours=0.05)
        self.assertEqual(("RUNNING", "RUNNING"), (nodes["attempt:att-1"]["condition"], nodes["task:T-1"]["condition"]))

    def test_a_suspended_lease_is_not_no_activity(self) -> None:
        nodes = self.quiet_world(beat_hours=0.4, lease_state="SUSPENDED")
        self.assertEqual(("RUNNING", "RUNNING"), (nodes["attempt:att-1"]["condition"], nodes["task:T-1"]["condition"]))

    def test_the_agents_progress_mark_is_preferred_over_the_workers_heartbeat(self) -> None:
        nodes = self.quiet_world(beat_hours=0.4, progress_hours=0.05)      # the worker is silent, the agent reported 3 minutes ago
        self.assertEqual(("RUNNING", "agent", 180), (nodes["attempt:att-1"]["condition"], nodes["attempt:att-1"]["activity_source"], nodes["attempt:att-1"]["last_activity_seconds"]))
        nodes = self.quiet_world_again(beat_hours=0.01, progress_hours=0.4)      # the worker checks in, the agent has been silent
        self.assertEqual(("NO_ACTIVITY", "agent"), (nodes["attempt:att-1"]["condition"], nodes["attempt:att-1"]["activity_source"]))

    def quiet_world_again(self, **kwargs: object) -> dict:
        self.write([("DELETE FROM runtime_runs", ())])
        self.write([("UPDATE leases SET last_heartbeat=?,state='ACTIVE' WHERE lease_id='lease-1'", (hours(kwargs["beat_hours"]),)),  # type: ignore[arg-type]
                    ("INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,configuration_digest,state,token_digest,started_at,last_heartbeat) "
                     "VALUES('run-2','T-1','att-1','dispatch-1','omp-acp',1,?,'RUNNING',?,?,?)", ("c" * 64, "t" * 64, hours(0.5), hours(kwargs["progress_hours"])))])  # type: ignore[arg-type]
        return by_id(made(self.loaded(), visibility.FULL, schema="1.2"))

    def test_schemas_1_0_and_1_1_never_say_no_activity_for_a_silent_run(self) -> None:
        self.quiet_world(beat_hours=0.4)      # (one seeded silent run, read in each schema)
        for schema in ("1.0", "1.1"):
            nodes = by_id(made(self.loaded(), visibility.FULL, schema=schema))
            self.assertEqual(("RUNNING", "RUNNING"), (nodes["attempt:att-1"]["condition"], nodes["task:T-1"]["condition"]), schema)
            self.assertNotIn("NO_ACTIVITY", json.dumps(nodes), schema)
            self.assertNotIn("No activity", json.dumps(nodes), schema)
            self.assertNotIn("last_activity_at", json.dumps(nodes), schema)
        self.assertNotIn("NO_ACTIVITY", agent_map.CONDITIONS_1_1)
        self.assertEqual(agent_map.CONDITIONS_1_1[:1] + ("NO_ACTIVITY",) + agent_map.CONDITIONS_1_1[1:], agent_map.CONDITIONS_1_2)
        self.assertIn("Declare the run ended", agent_map.NO_ACTIVITY_NEXT_STEP)

    def test_a_hidden_task_never_shows_no_activity(self) -> None:
        self.quiet_world(beat_hours=0.4)
        hidden = by_id(made(self.loaded(), reader(), schema="1.2")).get("task:T-1")
        self.assertTrue(hidden is None or hidden.get("condition") != "NO_ACTIVITY")

    def test_an_empty_database_gives_the_configured_agents_only(self) -> None:
        answer = made(self.loaded(), visibility.FULL)
        self.assertEqual(["connection"] * 4, [node["kind"] for node in answer["nodes"]])

    def test_the_records_become_a_map_with_every_edge_the_records_prove(self) -> None:
        self.seed()
        answer = made(self.loaded(), visibility.FULL)
        nodes = by_id(answer)
        self.assertIn("attempt:att-1", nodes)
        self.assertEqual({"T-1", "T-2", "T-4"}, {node["task_id"] for node in answer["nodes"] if node["kind"] == "task"})   # (the accepted task is not current)
        self.assertEqual("machine:machine-1", edges_of(answer, "runs_on")[0]["to"])
        self.assertEqual("capability:cap-1", edges_of(answer, "uses")[0]["to"])
        self.assertIn("machine:machine-1", nodes)
        self.assertNotIn("machine:machine-2", nodes)                                          # (only an approved machine)
        self.assertEqual("capability:cap-1", edges_of(answer, "uses")[0]["to"])
        self.assertEqual([("task:T-2", "task:T-1")], [(edge["from"], edge["to"]) for edge in edges_of(answer, "depends_on")])
        self.assertEqual(f"request:{REQUEST}", edges_of(answer, "request_plan")[0]["from"])
        self.assertEqual([], edges_of(answer, "planned_by"))                                  # (no connection is assigned in these settings, so none is guessed)
        self.assertNotIn("SECRET-PACKET", json.dumps(answer))
        self.assertEqual((stopped_work.UNKNOWN, "reason unknown", True), (nodes["task:T-4"]["cause"], nodes["task:T-4"]["cause_label"], nodes["task:T-4"]["needs_human"]))   # (no events: the classifier does not know)

    def test_completed_and_history_read_ended_work_and_all_attempts(self) -> None:
        self.seed()
        done = made(self.loaded(filter="completed", since=NOW - timedelta(days=7)), visibility.FULL, filter="completed", since=NOW - timedelta(days=7))
        self.assertEqual({"T-3"}, {node["task_id"] for node in done["nodes"] if node["kind"] == "task"})
        history = made(self.loaded(filter="history", since=NOW - timedelta(days=7)), visibility.FULL, filter="history", since=NOW - timedelta(days=7))
        self.assertEqual({"T-1", "T-2", "T-3", "T-4"}, {node["task_id"] for node in history["nodes"] if node["kind"] == "task"})

    def test_a_project_limits_what_is_read(self) -> None:
        self.seed()
        self.assertEqual([], [row for row in self.loaded(project="example/elsewhere")["tasks"]])
        self.assertEqual(3, len(self.loaded(project=PROJECT)["tasks"]))

    def test_a_table_limit_is_reported_not_hidden(self) -> None:
        self.seed()
        original = dict(agent_map.LIMITS)
        self.addCleanup(lambda: (agent_map.LIMITS.clear(), agent_map.LIMITS.update(original)))
        agent_map.LIMITS["tasks"] = 2
        loaded = self.loaded()
        self.assertEqual((2, ["tasks"]), (len(loaded["tasks"]), loaded["limited"]))
        self.assertTrue(made(loaded, visibility.FULL)["truncated"])

    def test_the_settings_give_the_roles_and_the_planner_is_mapped_by_connection_id(self) -> None:
        from forgecommand.settings_store import JOBS_ASSIGNMENTS, MODELS_CONNECTIONS, SettingsStore
        self.seed()
        store = SettingsStore(self.db)
        store.change({MODELS_CONNECTIONS: [{"id": "conn-plan", "kind": "local-model", "label": "Example planner", "endpoint_id": "ep-1"}], JOBS_ASSIGNMENTS: {"planner": ["conn-plan"]}},
                     based_on=store.current().version, actor="test", reason="fixture", may_remove_lock=False)
        answer = made(self.loaded(), visibility.FULL)
        self.assertEqual("configured", by_id(answer)["connection:planner"]["state"])
        self.assertEqual([("connection:planner", "plan:plan-1")], [(edge["from"], edge["to"]) for edge in edges_of(answer, "planned_by")])

    def test_it_changes_nothing(self) -> None:
        self.seed()
        def snapshot() -> str:
            with closing(sqlite3.connect(self.path)) as connection:
                return "\n".join(connection.iterdump())
        before = snapshot()
        self.loaded()
        self.assertEqual(before, snapshot())

    def test_the_whole_map_is_read_in_one_transaction(self) -> None:
        self.seed()
        changes = []

        def interleave(table: str) -> None:
            if table == "tasks" and not changes:        # (another connection writes after the tasks were read and before the attempts are)
                changes.append(table)
                self.write([("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status) "
                             "VALUES('att-late','T-1',2,'dispatch-late',?, '/x','{}','v','p','1','RUNNING')", ("0" * 40,)),
                            ("DELETE FROM dependencies WHERE task_id='T-2'", ()),
                            ("UPDATE tasks SET state='ACCEPTED' WHERE task_id='T-1'", ()),
                            (SCHEMA_SEED, ("T-late", PROJECT, "RUNNING", "late", hours(0.1), hours(0.1)))])
        loaded = agent_map.load(self.db, None, now=NOW, _after_table=interleave)
        self.assertEqual(["tasks"], changes)
        answer = made(loaded, visibility.FULL)
        ids = by_id(answer)
        self.assertNotIn("attempt:att-late", ids)                                            # (the attempt that arrived mid-read is not in the picture)
        self.assertNotIn("task:T-late", ids)
        self.assertEqual("RUNNING", ids["task:T-1"]["state"])                                # (and the task kept its state: the whole answer is one moment)
        self.assertEqual(1, len(edges_of(answer, "depends_on")))
        for edge in answer["edges"]:
            self.assertIn(edge["from"], ids)
            self.assertIn(edge["to"], ids)
        later = NOW - timedelta(days=1)
        again = made(self.loaded(filter="history", since=later), visibility.FULL, filter="history", since=later)             # (a later read sees all of it)
        self.assertIn("attempt:att-late", by_id(again))


class NeutralityTests(unittest.TestCase):
    def test_the_module_names_no_model_provider_or_product(self) -> None:
        source = (ROOT / "src" / "forgecommand" / "agent_map.py").read_text(encoding="utf-8").lower()
        for word in ("claude", "opus", "sonnet", "haiku", "codex", "gpt", "openai", "anthropic", "gemini", "ollama", "llama"):
            self.assertNotIn(word, source, word)

    def test_the_two_copies_of_the_schema_are_byte_identical(self) -> None:
        self.assertEqual((ROOT / "schemas" / "agent-map-v1.schema.json").read_bytes(), (ROOT / "src" / "forgecommand" / "schemas" / "agent-map-v1.schema.json").read_bytes())

    def test_the_schema_refuses_an_anonymous_node_that_carries_an_identifier(self) -> None:
        shape = {"id": "hidden:1", "kind": "task", "label": visibility.ANONYMOUS_LABEL, "anonymous": True, "state": "RUNNING"}
        base = copy.deepcopy(made())
        VALIDATOR.validate({**base, "nodes": [shape]})
        for extra in ({"task_id": "T-a"}, {"repository_id": PROJECT}, {"attempt_id": "x"}, {"worker_id": "w"}, {"model_identity": "m"}, {"cause": "UNKNOWN"}):
            with self.subTest(extra=extra), self.assertRaises(jsonschema.ValidationError):
                VALIDATOR.validate({**base, "nodes": [{**shape, **extra}]})
        with self.assertRaises(jsonschema.ValidationError):
            VALIDATOR.validate({**base, "nodes": [{**shape, "id": "task:T-a"}]})


if __name__ == "__main__":
    unittest.main()
