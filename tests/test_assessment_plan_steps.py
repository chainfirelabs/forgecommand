"""FC-27.2 (D-077, ECO-D-013): assessment steps in plans.

* A plan node may carry up to three steps, each exactly ``{connection, profile, target}``, as an OPTIONAL field.  A node without steps has exactly the canonical bytes and digest it always had (pinned
  below), and the schema files accept the field as optional.
* The plan-time gate refuses, with feedback that goes back to the planner (the replan loop), a step whose connection is missing or not enabled, is not available to the project, or does not have the profile
  or the target; a plan that keeps naming one ends in a plain explanation and nothing is started.
* The planner is told which assessments it may name (ids only: never an address or a key), and that it should propose one only when the work changes something a target runs.
* The person reads the steps in the plan preview ("Assessments after verification"), the plan digest binds them, and confirming freezes them (``task_assessment_steps``).

Fakes only: a deterministic planner, a real throwaway controller root and database, a stand-in assessment service that is never called here.  Nothing here touches a live root.
"""
from __future__ import annotations

import hashlib
import json
import unittest
from typing import Any
from unittest.mock import patch

from forgecommand import assessment_steps
from forgecommand.assessment_connections import canonical_connection
from forgecommand.contracts import TaskBrief
from forgecommand.errors import ConfigurationError
from forgecommand.orchestration import PlanNodeSpec, PlanSpec
from forgecommand.settings_store import ASSESSMENTS, SettingsStore
from forgecommand.structured_agents import PlannerRequest, StructuredPlan, planning_contract
from tests import fast_fixtures
from tests.fixtures.fake_testsecurity import KEY, TARGET_ONE, TARGET_THREE, TARGET_TWO
from tests.intent_world import REPOSITORY
from tests.group_world import THIRD, GroupWorld
from tests.account_world import SECOND
from tests.test_plan_checks import RUNNABLE, PlanningWorld

STEP = {"connection": "assess-one", "profile": "quick-scan", "target": TARGET_ONE}
CONFIG = {"tool_configs": [{"tool_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "config": {}}]}
ADDRESS = "https://scanner.example.test/api"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def node(**over: Any) -> dict[str, Any]:
    body: dict[str, Any] = {"node_id": "change", "task_type": "implementation", "title": "Update the docs", "objective": "do it", "dependencies": [], "read_scope": ["docs/**"],
                            "write_scope": ["docs/**"], "required_tools": ["read", "edit", "write", "bash"], "model_role": "implementation", "minimum_context": 32768, "slots": 1,
                            "checks": [RUNNABLE], "required_inputs": ["brief"], "outputs": [{"artifact_id": "candidate", "media_type": "application/json", "description": "candidate"}]}
    body.update(over)
    return body


def spec(*nodes: dict[str, Any]) -> dict[str, Any]:
    return {"schema_version": "1.0", "planner_identity": "test-planner/1", "brief_digest": "c" * 64, "repository_id": REPOSITORY, "nodes": list(nodes or [node()])}


def entry(**over: Any) -> dict[str, Any]:
    return canonical_connection({"id": "assess-one", "name": "Assessment one", "owner": "local:uid:0", "scope": "deployment", "url": ADDRESS, "auth_key": "ts-key",
                                 "targets": [TARGET_ONE, TARGET_TWO], "profiles": [{"name": "quick-scan", "config": CONFIG}], "status": "enabled", **over})


# ================================================================================================ the field
class FieldTests(unittest.TestCase):
    def test_a_plan_without_steps_has_exactly_the_bytes_and_the_digest_it_always_had(self) -> None:
        body = spec()
        expected = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")      # (the canonical form is the node as written: nothing is added)
        parsed = PlanSpec.from_object(json.loads(json.dumps(body)))
        self.assertEqual(expected, parsed.canonical_bytes())
        self.assertEqual(hashlib.sha256(expected).hexdigest(), parsed.digest)
        self.assertNotIn(b"assessments", parsed.canonical_bytes())
        self.assertNotIn("assessments", parsed.nodes[0].to_object())
        again = PlanSpec.from_object(json.loads(json.dumps({**body, "nodes": [{**node(), "assessments": []}]})))
        self.assertEqual(parsed.digest, again.digest, "an explicitly empty list is the same plan as none")

    def test_the_digest_of_a_known_plan_is_pinned(self) -> None:
        """The value was computed by the code of the release before this field existed (FC-27.1, ``0a8e25b``): a plan with no steps must keep it, byte for byte, forever."""
        self.assertEqual("9c6f82cb6cd4d1c167c800a863a9428d1daf7477c6a9e0bbd4c23eac5d4b4fa0", PlanSpec.from_object(spec()).digest)

    def test_a_node_with_steps_round_trips_and_the_digest_binds_them(self) -> None:
        with_step = PlanSpec.from_object(spec(node(assessments=[STEP])))
        self.assertEqual([STEP], with_step.nodes[0].to_object()["assessments"])
        self.assertEqual(with_step.digest, PlanSpec.from_object(json.loads(with_step.canonical_bytes())).digest)
        other = PlanSpec.from_object(spec(node(assessments=[{**STEP, "target": TARGET_TWO}])))
        plain = PlanSpec.from_object(spec())
        self.assertEqual(3, len({with_step.digest, other.digest, plain.digest}), "adding, or changing, a step is a different plan")
        self.assertEqual(with_step.nodes[0].assessments, PlanNodeSpec.from_object(with_step.nodes[0].to_object(), 0).assessments)

    def test_each_invalid_step_is_refused(self) -> None:
        bad = [("a text", "must be an array"), ([STEP] * 2, "duplicates"), ([{**STEP, "profile": f"p{index}"} for index in range(4)], "at most 3"),
               ([{"connection": "assess-one", "profile": "quick-scan"}], "mismatch"), ([{**STEP, "extra": "x"}], "mismatch"), (["assess-one"], "must be an object"),
               ([{**STEP, "connection": "Assess One"}], "invalid format"), ([{**STEP, "profile": "has space"}], "invalid format"), ([{**STEP, "target": ""}], "invalid format"),
               ([{**STEP, "target": "x" * 65}], "invalid format"), ([{**STEP, "connection": 5}], "invalid format")]
        for value, words in bad:
            with self.subTest(str(value)[:50]), self.assertRaisesRegex(ConfigurationError, words):
                PlanSpec.from_object(spec(node(assessments=value)))

    def test_the_other_fields_stay_required_and_unknown_fields_stay_refused(self) -> None:
        body = node()
        del body["checks"]
        with self.assertRaisesRegex(ConfigurationError, "missing"):
            PlanSpec.from_object(spec(body))
        with self.assertRaisesRegex(ConfigurationError, "extra"):
            PlanSpec.from_object(spec(node(assessment="x")))

    def test_both_copies_of_the_schema_accept_the_field_as_optional(self) -> None:
        from pathlib import Path
        root = Path(__file__).resolve().parents[1]
        for path in (root / "schemas" / "plan-spec.schema.json", root / "src" / "forgecommand" / "schemas" / "plan-spec.schema.json"):
            with self.subTest(path.name):
                items = json.loads(path.read_text(encoding="utf-8"))["properties"]["nodes"]["items"]
                self.assertNotIn("assessments", items["required"])
                self.assertEqual({"type": "array", "maxItems": 3, "uniqueItems": True}, {key: items["properties"]["assessments"][key] for key in ("type", "maxItems", "uniqueItems")})
                self.assertEqual({"connection", "profile", "target"}, set(items["properties"]["assessments"]["items"]["required"]))
                self.assertFalse(items["properties"]["assessments"]["items"]["additionalProperties"])


# ================================================================================================ the gate (pure)
class GateTests(unittest.TestCase):
    def refusals(self, steps: list[dict[str, str]], connections: list[dict[str, Any]], project: str = REPOSITORY) -> list[str]:
        return assessment_steps.refusals(PlanSpec.from_object(spec(node(assessments=steps))).nodes, connections, project)

    def test_an_enabled_connection_with_the_profile_and_the_target_is_allowed(self) -> None:
        self.assertEqual([], self.refusals([STEP], [entry()]))
        self.assertEqual([], self.refusals([STEP], [entry(scope=[f"project:{REPOSITORY}"])]))
        self.assertEqual([], assessment_steps.refusals(PlanSpec.from_object(spec()).nodes, [], REPOSITORY), "a plan with no steps needs no connection")

    def test_each_reason_a_step_is_refused_is_said_in_plain_words(self) -> None:
        cases = {
            "there is no assessment connection `assess-one`": ([STEP], []),
            "is not enabled": ([STEP], [entry(status="registered")]),
            "not available to this project": ([STEP], [entry(scope=["project:another/repo"])]),
            "has no profile `deep-scan`": ([{**STEP, "profile": "deep-scan"}], [entry()]),
            f"may not name the target `{TARGET_THREE}`": ([{**STEP, "target": TARGET_THREE}], [entry()]),
        }
        for words, (steps, connections) in cases.items():
            with self.subTest(words):
                found = self.refusals(steps, connections)
                self.assertEqual(1, len(found), found)
                self.assertIn(words, found[0])
                self.assertNotIn(ADDRESS, found[0])
                self.assertNotIn("ts-key", found[0])

    def test_a_disabled_connection_is_not_enabled_whatever_its_scope(self) -> None:
        self.assertEqual(1, len(self.refusals([STEP], [entry(status="disabled", scope="deployment")])))

    def test_the_catalog_holds_ids_only_and_only_what_the_project_may_use(self) -> None:
        connections = [entry(), entry(id="assess-two", scope=["project:another/repo"]), entry(id="assess-three", status="disabled"), entry(id="assess-four", status="registered")]
        catalog = assessment_steps.catalog(connections, REPOSITORY)
        self.assertEqual([{"connection": "assess-one", "profiles": ["quick-scan"], "targets": sorted([TARGET_ONE, TARGET_TWO])}], catalog)
        text = json.dumps(catalog)
        for secret in (ADDRESS, "ts-key", "owner", "tool_configs", "scanner.example.test"):
            self.assertNotIn(secret, text)

    def test_the_planner_feedback_names_what_it_may_choose_or_says_to_omit_the_field(self) -> None:
        problems = self.refusals([STEP], [])
        none = assessment_steps.feedback_for(problems, [])
        self.assertIn("omit `assessments` from every step", none)
        some = assessment_steps.feedback_for(problems, assessment_steps.catalog([entry()], REPOSITORY))
        self.assertIn("connection `assess-one` with profiles quick-scan", some)
        self.assertNotIn(ADDRESS, some)


# ================================================================================================ what the planner is told
class ContractTests(unittest.TestCase):
    def contract(self, **context: Any) -> dict[str, Any]:
        request = PlannerRequest(repository_id=REPOSITORY, base_sha="a" * 40, prompt="make a change", context={"requested_write_scope": [], "requested_checks": [], "risk_class": "LOW", **context},
                                 created_at="2026-10-22T00:00:00+00:00")
        return planning_contract(request)

    def test_without_a_usable_connection_the_catalog_is_empty_and_the_rule_says_to_omit_the_field(self) -> None:
        contract = self.contract()
        self.assertEqual([], contract["assessment_catalog"])
        rule = contract["plan_rules"][-1]
        self.assertIn("propose an assessment only when the work changes something a configured target runs; omit otherwise", rule)
        self.assertIn("assessment_catalog is empty here, so omit the field from every node", rule)
        self.assertIn("assessments", contract["node"]["optional_fields"])
        self.assertNotIn("assessments", contract["node"]["exact_fields"])
        self.assertNotIn("assessments", json.dumps(contract["example"]))

    def test_with_a_usable_connection_the_catalog_lists_ids_only(self) -> None:
        catalog = assessment_steps.catalog([entry()], REPOSITORY)
        contract = self.contract(assessment_catalog=catalog)
        self.assertEqual(catalog, contract["assessment_catalog"])
        self.assertNotIn("is empty here", contract["plan_rules"][-1])
        text = json.dumps(contract)
        for secret in (ADDRESS, "ts-key", KEY, "tool_configs"):
            self.assertNotIn(secret, text)
        self.assertIn("never a required_checks entry", contract["node"]["optional_fields"]["assessments"]["run"])

    def test_the_older_rules_keep_their_places(self) -> None:
        contract = self.contract()
        self.assertIn("ancestor dependency", contract["plan_rules"][1])
        self.assertIn("overlapping write_scope", contract["plan_rules"][2])


class GroupContractTests(unittest.TestCase):
    def test_group_planning_inherits_the_field_and_each_member_has_its_own_catalog(self) -> None:
        from forgecommand import group_planning
        catalog = assessment_steps.catalog([entry()], "acme/app")
        base = {"requested_write_scope": [], "requested_checks": [], "risk_class": "LOW"}
        members = [{"repository_id": "acme/app", "base_sha": "a" * 40, "context": {**base, "assessment_catalog": catalog}}, {"repository_id": "acme/site", "base_sha": "b" * 40, "context": dict(base)}]
        request = group_planning.build_group_request(group_id="group-one", created_event=1, members=members, prompt="make a change", shared_context={"risk_class": "LOW"}, created_at="2026-10-22T00:00:00+00:00")
        contract = group_planning.group_planning_contract(request)
        self.assertNotIn("assessment_catalog", contract, "the catalog belongs to a member, not to the group")
        by_repository = {item["repository_id"]: item for item in contract["members"]}
        self.assertEqual(catalog, by_repository["acme/app"]["assessment_catalog"])
        self.assertNotIn("assessment_catalog", by_repository["acme/site"])
        self.assertIn("assessments", contract["node"]["optional_fields"])
        self.assertTrue(any(rule.startswith("propose an assessment only when") and "for a member whose entry has no assessment_catalog" in rule for rule in contract["plan_rules"]))
        text = json.dumps(contract)
        for secret in (ADDRESS, "ts-key", KEY):
            self.assertNotIn(secret, text)


# ================================================================================================ planning end to end
class StepPlanningWorld(PlanningWorld):
    """The planning world with an assessment connection stored and a planner whose steps the test chooses, one list per planner call (the last list repeats)."""

    def setUp(self) -> None:
        self.step_script: list[list[dict[str, str]] | None] = [[STEP]]
        super().setUp()
        self.keys = self.controller.job_routes().keys()
        self.keys.add("ts-key", source="encrypted", hosts=["scanner.example.test"], value=KEY, actor="alex", entered_via="command-line", presence="workstation")
        self.connection(entry(url=ADDRESS))

    def connection(self, *items: dict[str, Any]) -> None:
        store = SettingsStore(self.db)
        store.change({ASSESSMENTS: [dict(item) for item in items]}, based_on=store.current().version, actor="Alex", reason="a test", may_remove_lock=False)

    def plan_for(self, request: PlannerRequest) -> StructuredPlan:
        plan = super().plan_for(request)
        steps = self.step_script[min(len(self.seen) - 1, len(self.step_script) - 1)]
        if steps is None:
            return plan
        body = plan.plan_spec.to_object()
        body["nodes"][0]["assessments"] = steps
        return StructuredPlan(plan.brief, PlanSpec.from_object(body))


class PlanningTests(StepPlanningWorld):
    def test_a_plan_with_an_allowed_step_is_shown_with_it_and_the_catalog_reached_the_planner(self) -> None:
        view = self.planned()
        self.assertEqual("PLAN_READY", view["state"], view)
        shown = view["plan"]["view"]
        self.assertEqual(["Update the docs: assess-one/quick-scan on " + TARGET_ONE], shown["assessments"])
        self.assertEqual([STEP], shown["tasks"][0]["assessments"])
        self.assertEqual(1, len(self.seen))
        catalog = self.seen[0].context["assessment_catalog"]
        self.assertEqual([{"connection": "assess-one", "profiles": ["quick-scan"], "targets": sorted([TARGET_ONE, TARGET_TWO])}], catalog)
        self.assertNotIn(ADDRESS, json.dumps(self.seen[0].canonical_bytes().decode()))
        self.assertNotIn("ts-key", self.seen[0].canonical_bytes().decode())
        self.assertEqual((4, 0, 0), self.counts(), "nothing exists until a person confirms")

    def test_confirming_freezes_the_steps_with_the_tasks_and_the_digest_bound_them(self) -> None:
        view = self.planned()
        status, body = self.intent("work.confirm", view["plan_id"], {"plan_digest": view["plan"]["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        rows = [dict(row) for row in self.db.query("SELECT * FROM task_assessment_steps")]
        self.assertEqual(1, len(rows))
        self.assertEqual((0, "assess-one", "quick-scan", TARGET_ONE), (rows[0]["position"], rows[0]["connection_id"], rows[0]["profile"], rows[0]["target_id"]))
        stored = self.db.query("SELECT canonical_json FROM plan_specs")[-1]["canonical_json"]
        self.assertIn('"assessments":[{"connection":"assess-one"', stored)
        with self.assertRaisesRegex(Exception, "immutable"):
            with self.db.transaction() as connection:
                connection.execute("UPDATE task_assessment_steps SET target_id='x'")

    def test_the_plan_digest_differs_when_the_steps_differ(self) -> None:
        with_steps = self.planned("first change")
        self.step_script = [None]
        without = self.planned("second change")
        self.assertNotEqual(with_steps["plan"]["plan_digest"], without["plan"]["plan_digest"])
        self.assertNotIn("assessments", without["plan"]["view"])

    def test_a_plan_with_no_step_reads_and_is_stored_exactly_as_before(self) -> None:
        self.step_script = [None]
        self.connection()           # no connection at all
        view = self.planned()
        self.assertEqual("PLAN_READY", view["state"], view)
        self.assertNotIn("assessments", view["plan"]["view"])
        self.assertNotIn("assessments", view["plan"]["view"]["tasks"][0])
        self.assertNotIn("assessment_catalog", self.seen[0].context, "a project with no usable connection is planned exactly as before")
        status, body = self.intent("work.confirm", view["plan_id"], {"plan_digest": view["plan"]["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM task_assessment_steps")[0][0])

    def test_a_refused_step_goes_back_to_the_planner_and_the_replan_works(self) -> None:
        for bad in ({**STEP, "connection": "missing-one"}, {**STEP, "profile": "deep-scan"}, {**STEP, "target": TARGET_THREE}):
            with self.subTest(str(bad)):
                self.seen.clear()
                self.step_script = [[bad], [STEP]]
                view = self.planned()
                self.assertEqual("PLAN_READY", view["state"], view)
                self.assertEqual(2, len(self.seen))
                feedback = " ".join(self.seen[1].context["plan_feedback"])
                self.assertIn("Plan again with the same goal", feedback)
                self.assertIn("connection `assess-one` with profiles quick-scan", feedback)
                self.assertNotIn(ADDRESS, feedback)
                self.assertEqual([STEP], view["plan"]["view"]["tasks"][0]["assessments"])

    def test_a_connection_that_is_not_enabled_or_not_for_the_project_is_refused_then_the_planner_is_told_to_omit_the_field(self) -> None:
        for connection in (entry(status="disabled"), entry(scope=["project:another/repo"])):
            with self.subTest(connection["status"] + str(connection["scope"])):
                self.seen.clear()
                self.connection(connection)
                self.step_script = [[STEP], None]
                view = self.planned()
                self.assertEqual("PLAN_READY", view["state"], view)
                self.assertEqual(2, len(self.seen))
                self.assertNotIn("assessment_catalog", self.seen[0].context)
                self.assertIn("omit `assessments` from every step", " ".join(self.seen[1].context["plan_feedback"]))
                self.assertNotIn("assessments", view["plan"]["view"])

    def test_a_plan_that_keeps_naming_a_refused_step_ends_in_a_plain_explanation_and_nothing_starts(self) -> None:
        self.step_script = [[{**STEP, "connection": "missing-one"}]]
        view = self.planned()
        self.assertEqual(3, len(self.seen))
        self.assertEqual("FAILED", view["state"])
        for phrase in ("there is no assessment connection `missing-one`", "The planner was asked again and still named it", "Nothing was started", "forgecommand assessments list"):
            self.assertIn(phrase, view["reason"])
        self.assertEqual((4, 0, 0), self.counts())
        self.assertEqual(2, len(self.audit("PLAN_REPLANNED")))

    def test_the_command_line_path_without_the_gate_refuses_a_bad_step_plainly(self) -> None:
        self.step_script = [[{**STEP, "profile": "deep-scan"}]]
        outcome = self.run_service.prepare("fix it", cwd=self.root, repository=REPOSITORY, scopes=["docs/**"])
        self.assertEqual("BLOCKED", outcome.status)
        self.assertIn("has no profile `deep-scan`", outcome.body["reason"])

    def test_a_plan_that_reaches_the_controller_by_another_door_is_refused_again_before_anything_is_stored(self) -> None:
        brief = TaskBrief.legacy(task_id="door", repository_id=REPOSITORY, objective="do it", write_scope=["docs/**"], checks=[RUNNABLE], created_at="2026-10-22T00:00:00+00:00",
                                 submitter_identity="planner")
        plan = PlanSpec.from_object({**spec(node(assessments=[{**STEP, "connection": "missing-one"}])), "brief_digest": brief.digest})
        with self.assertRaisesRegex(ConfigurationError, "no assessment connection `missing-one`.*Nothing was started"):
            self.controller.submit_objective(brief, risk_class="LOW", plan_spec=plan)
        self.assertEqual(0, self.db.query("SELECT COUNT(*) FROM task_assessment_steps")[0][0])
        self.assertEqual((4, 0, 0), self.counts())

    def test_the_plan_lines_in_the_command_line_view_list_the_steps(self) -> None:
        from forgecommand import render
        view = self.planned()
        lines = render.work_plan_lines(view["plan"])
        text = "\n".join(lines)
        self.assertIn("Assessments after verification", text)
        self.assertIn(f"Update the docs: assess-one/quick-scan on {TARGET_ONE}", text)
        self.assertIn("scans that target, not this change", text)
        self.step_script = [None]
        plain = "\n".join(render.work_plan_lines(self.planned("another change")["plan"]))
        self.assertNotIn("Assessments after verification", plain)


# ================================================================================================ work across a group
class GroupPlanningTests(GroupWorld):
    """A member's steps are judged against that member's own project: the connection below is limited to the first repository."""

    def setUp(self) -> None:
        super().setUp()
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.controller.settings.database)) as connection:
            connection.execute("INSERT INTO api_keys(name,source,source_ref_json,hosts_json,current_version,created_at,created_by,updated_at,updated_by,purpose) "
                               "VALUES('ts-key','encrypted','{}','[\"scanner.example.test\"]','e1','t','admin','t','admin','api')")
            connection.commit()
        store = SettingsStore(self.db)
        store.change({ASSESSMENTS: [entry(scope=[f"project:{REPOSITORY}"])]}, based_on=store.current().version, actor="test", reason="fixture", may_remove_lock=False)

    def test_each_member_is_told_only_what_its_own_project_may_name_and_a_step_is_judged_against_its_own_member(self) -> None:
        self.planned[REPOSITORY][0]["assessments"] = [STEP]
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            asked = self.ask_group("bob-phone")
        self.assertEqual("READY", asked["plan"]["status"], asked["plan"])
        members = {item["repository_id"]: item["context"] for item in self.group_requests[0].context["group"]["members"]}
        self.assertEqual([STEP["connection"]], [item["connection"] for item in members[REPOSITORY]["assessment_catalog"]])
        self.assertNotIn("assessment_catalog", members[SECOND])
        self.assertNotIn("assessment_catalog", members[THIRD])
        shown = asked["plan"]["view"]
        self.assertEqual([f"Update the first service: assess-one/quick-scan on {TARGET_ONE}"], shown["assessments"])
        self.assertEqual({REPOSITORY: [STEP], SECOND: None}, {task["repository_id"]: task.get("assessments") for task in shown["tasks"]})
        result = self.confirm_group("dana-phone", asked)
        rows = [dict(row) for row in self.db.query("SELECT s.* FROM task_assessment_steps s JOIN tasks t ON t.task_id=s.task_id")]
        self.assertEqual(1, len(rows))
        self.assertEqual(REPOSITORY, self.db.query("SELECT repository_id FROM tasks WHERE task_id=?", (rows[0]["task_id"],))[0]["repository_id"])
        self.assertEqual(2, len(self.tasks_of(result["set_id"])))

    def test_a_member_that_names_a_step_its_project_may_not_use_is_sent_back_and_then_refused_in_plain_words(self) -> None:
        self.planned[SECOND][0]["assessments"] = [STEP]            # (the connection is limited to the first repository)
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            asked = self.ask_group("bob-phone")
        self.assertEqual(3, len(self.group_requests), "the first plan and two re-plans")
        feedback = " ".join(self.group_requests[1].context["plan_feedback"])
        self.assertIn(f"For {SECOND}:", feedback)
        self.assertIn("not available to this project", feedback)
        self.assertEqual((4, 0, 0), self.counts())
        status = asked["plan"]["status"]
        self.assertEqual("BLOCKED", status)


if __name__ == "__main__":
    unittest.main()
