"""A plan whose risk no model here takes is said so before it is confirmed, and is never confirmed silently.

A model declared with `setup endpoint add` (or the wizard) takes work up to LOW risk, while a request may ask for more.  Before this, such a plan was planned and confirmed
and its tasks never started.  Now:

* the plan says, before it is confirmed, that no model here takes work at its risk, and names both cures (lower the request's risk; raise the model's max risk with the
  guided command);
* confirming it is refused in the same words, and nothing is started;
* `setup setting max_risk --endpoint ID --set RISK` raises (or lowers) a model server's max risk without editing a file;
* `blockers` lists a ready task no capability can take, with what to do;
* the Work page offers, by default, the highest risk the models on offer take (no higher than Medium), or Low when it cannot tell.

Temporary roots and scratch databases only; no live controller and no network.
"""
from __future__ import annotations

import contextlib
import io
import json
import shlex
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from forgecommand import cli
from forgecommand.config import Settings
from tests.test_dashboard_actions import ActionWorld
from tests.test_dispatch_head_of_line import HeadOfLineWorld
from tests.test_fc_nofile_nf3a_setting import BASE_CONFIG, World
from tests.test_fc_nofile_nf3b_setting import endpoint
from tests import fast_fixtures

TEMPLATES = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates"
SETTER = "forgecommand setup setting max_risk --endpoint low-model --set MEDIUM"


class PlanAndConfirmAtARiskNoModelTakes(ActionWorld):
    def add_model(self, max_risk: str) -> None:
        with self.db.transaction() as connection:
            connection.execute(
                "INSERT INTO worker_capabilities(capability_id,schema_version,runtime_adapter,model_identity,model_roles_json,availability,dispatchable,slot_count,context_capacity,"
                "tool_permissions_json,repository_access_json,max_risk,current_load,cost_rank,observed_at,stale_after,evidence_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("omp-acp:low-model", "1.0", "omp-acp", "local/model", json.dumps(["implementation"]), "AVAILABLE", 1, 1, 65536,
                 json.dumps(["read", "edit", "write", "bash"]), json.dumps(["*"]), max_risk, 0, 1, "2026-10-08T10:00:00+00:00", "2099-01-01T00:00:00+00:00", "{}"))

    def test_a_medium_plan_against_a_low_only_model_warns_and_confirming_is_refused(self) -> None:
        self.add_model("LOW")
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            plan = self.wait_for(self.submit_work("Tidy the docs", risk="MEDIUM")["plan_id"], "READY")
            self.assertEqual("READY", plan["status"])
            warning = plan["view"].get("risk_warning") or ""
            for needed in ("MEDIUM", "up to LOW", "low-model", "lower the request's risk to LOW", SETTER):
                self.assertIn(needed, warning)
            self.assertTrue(plan["view"]["dispatch"].startswith(warning))      # the line about what confirming does says it first
            status, _h, body = self.act("work.confirm", plan["plan_id"], {"plan_digest": plan["plan_digest"]})
            self.assertEqual((422, "FAILED"), (status, body["outcome"]), body)
            message = body["error"]["message"]
            self.assertIn("nothing was started", message)
            self.assertIn("lower the request's risk to LOW", message)
            self.assertIn(SETTER, message)
            self.assertNotIn("controller.json", message)
            self.assertEqual((4, 0, 0), self.counts())
            self.assertEqual([], self.dispatched)
            self.assertEqual("READY", self.plan(plan["plan_id"])["status"])      # the plan stays, so it can be confirmed once the model takes MEDIUM work

    def test_a_model_that_takes_the_risk_gets_no_warning_and_the_plan_starts(self) -> None:
        self.add_model("MEDIUM")
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            plan = self.wait_for(self.submit_work("Tidy the docs", risk="MEDIUM")["plan_id"], "READY")
            self.assertNotIn("risk_warning", plan["view"])
            status, _h, body = self.act("work.confirm", plan["plan_id"], {"plan_digest": plan["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual(1, len(self.dispatched))

    def test_raising_the_model_lets_the_same_plan_be_confirmed(self) -> None:
        self.add_model("LOW")
        with patch("forgecommand.controller.endpoint_healthy", return_value=False):
            plan = self.wait_for(self.submit_work("Tidy the docs", risk="MEDIUM")["plan_id"], "READY")
            with self.db.transaction() as connection:
                connection.execute("UPDATE worker_capabilities SET max_risk='MEDIUM' WHERE capability_id='omp-acp:low-model'")
            status, _h, body = self.act("work.confirm", plan["plan_id"], {"plan_digest": plan["plan_digest"]})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)


class GuidedMaxRiskSetting(World):
    def setUp(self) -> None:
        super().setUp()
        self.write({**BASE_CONFIG, "inference_primary_endpoint_id": "model-a", "inference_endpoints": {"schema_version": "1.0", "endpoints": [endpoint("model-a", "basic"), endpoint("model-b", "basic")]}})

    def test_set_max_risk_round_trip(self) -> None:
        plan = self.plan("max_risk", "--endpoint", "model-b", "--set", "MEDIUM")
        self.assertEqual({"model-a": "LOW", "model-b": "LOW"}, plan["changes"]["max_risk"]["before"])
        self.assertEqual({"model-a": "LOW", "model-b": "MEDIUM"}, plan["changes"]["max_risk"]["after"])
        self.assertIn("--endpoint model-b", plan["next"][0])
        status, done = self.run_cli("setup", "setting", "max_risk", "--endpoint", "model-b", "--set", "MEDIUM", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual({"model-a": "LOW", "model-b": "MEDIUM"}, {item["endpoint_id"]: item["max_risk"] for item in self.body()["inference_endpoints"]["endpoints"]})
        self.assertEqual("MEDIUM", Settings.from_root(self.root).endpoint("model-b").max_risk)
        self.assertIn("no restart is needed", done["takes_effect"])

    def test_lower_case_is_accepted_and_the_same_value_is_no_change(self) -> None:
        plan = self.plan("max_risk", "--endpoint", "model-a", "--set", "high")
        self.assertEqual("HIGH", plan["changes"]["max_risk"]["after"]["model-a"])
        status, result = self.run_cli("setup", "setting", "max_risk", "--endpoint", "model-a", "--set", "LOW")
        self.assertEqual((0, "NO_CHANGE"), (status, result["status"]))

    def test_refusals(self) -> None:
        self.refused("ENDPOINT", "max_risk", "--endpoint", "nope", "--set", "MEDIUM")
        self.refused("ENDPOINT", "max_risk", "--set", "MEDIUM")
        self.refused("VALUE", "max_risk", "--endpoint", "model-a", "--set", "extreme")


class BlockersListsAReadyTaskNoModelTakes(HeadOfLineWorld):
    def setUp(self) -> None:
        super().setUp()
        endpoints = tuple(replace(item, max_risk="LOW") for item in self.controller.settings.inference_endpoints)
        self.controller.settings = replace(self.controller.settings, inference_endpoints=endpoints)
        summary = self.plan(REPO, ("alpha",), objective="risky")
        self.task = self.task_of(summary, "alpha")
        with self.controller.db.transaction() as connection:
            row = connection.execute("SELECT capability_requirement_json FROM plan_nodes WHERE task_id=?", (self.task,)).fetchone()
            body = json.loads(row["capability_requirement_json"])
            body["risk_class"] = "MEDIUM"
            connection.execute("UPDATE plan_nodes SET capability_requirement_json=? WHERE task_id=?", (json.dumps(body), self.task))
            connection.execute("UPDATE tasks SET risk_class='MEDIUM' WHERE task_id=?", (self.task,))
        self.controller.refresh_ready()
        self.tick(self.controller.dispatch_ready)
        self.assertEqual("READY", self.state(self.task))

    def blockers(self, *flags: str) -> tuple[int, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = cli.main(["--root", str(self.root), *flags, "blockers"])
        return status, out.getvalue() + err.getvalue()

    def test_the_ready_task_is_listed_with_what_to_do(self) -> None:
        status, text = self.blockers("--json")
        self.assertEqual(0, status, text)
        rows = json.loads(text)
        found = [row for row in rows if row["task_id"] == self.task]
        self.assertEqual(1, len(found), rows)
        at = f"forgecommand --root {shlex.quote(str(self.controller.settings.root))} "
        self.assertIn(f"{at}setup setting max_risk --endpoint", found[0]["waiting_words"])
        status, text = self.blockers()
        self.assertEqual(0, status, text)
        self.assertIn(self.task, text)
        self.assertIn(f"{at}setup setting max_risk --endpoint", text)
        self.assertNotIn("No task is blocked", text)


class WorkPageDefaultRisk(unittest.TestCase):
    def test_the_page_starts_at_low_and_the_script_derives_the_default_from_the_models_on_offer(self) -> None:
        page = (TEMPLATES / "dashboard.html").read_text()
        self.assertIn('<option value="LOW" selected>Low</option>', page)
        self.assertNotIn('<option value="MEDIUM" selected>', page)
        script = (TEMPLATES / "dashboard.js").read_text()
        self.assertIn("function defaultRisk(", script)
        self.assertIn("/api/v1/capabilities", script)
        self.assertNotIn("$('work-risk').value='MEDIUM'", script)


REPO = "example/forgecommand"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


if __name__ == "__main__":
    unittest.main()
