"""FC-ENDPOINT-ROLES: ``setup endpoint roles`` replaces model_roles of one entry (plan, then confirm); a temporary root, no network, no live controller."""
from __future__ import annotations

import json
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand.config import Settings
from forgecommand.database import Database

from tests.test_setup_endpoint import World


class Roles(World):
    def two(self) -> None:
        for endpoint_id, port, extra in (("model-server-1", 8000, ()), ("model-server-2", 8001, ("--role", "planner"))):
            status, result = self.plan_then_confirm(endpoint_id, f"http://127.0.0.1:{port}/v1", *extra)
            self.assertEqual(0, status, result)

    def roles(self, *words: str) -> tuple[int, dict]:
        return self.run_cli("setup", "endpoint", "roles", *words)

    def edit(self, endpoint_id: str, **changes: object) -> None:
        body = self.body()
        for item in body["inference_endpoints"]["endpoints"]:
            if item["endpoint_id"] == endpoint_id:
                item.update(changes)
        self.write(body)

    def refusal(self, code: str, *words: str) -> dict:
        before = self.config.read_bytes()
        status, result = self.roles(*words, "--plan")
        self.assertEqual(1, status, result)
        self.assertEqual(f"SETUP_ENDPOINT_{code}", result["error"]["code"], result)
        for word in ("Nothing was changed.", "Next:"):
            self.assertIn(word, result["error"]["message"])
        self.assertEqual(before, self.config.read_bytes())
        return result

    def database(self) -> Path:
        path = Path(Settings.from_root(self.root).database)
        path.parent.mkdir(parents=True, exist_ok=True)
        return path

    def test_plan_then_confirm_changes_only_the_roles_and_writes_a_record(self) -> None:
        self.two()
        before = self.config.read_bytes()
        before_body = self.body()
        status, plan = self.roles("model-server-2", "--role", "reviewer", "--role", "implementation", "--role", "reviewer", "--plan", "--reason", "swap")
        self.assertEqual(4, status, plan)
        self.assertEqual("PLAN", plan["status"])
        self.assertEqual(["implementation", "planner"], plan["roles_before"])
        self.assertEqual(["implementation", "reviewer"], plan["roles_after"])        # de-duplicated, suite order
        self.assertEqual(["reviewer"], plan["roles_added"])
        self.assertEqual(["planner"], plan["roles_removed"])
        self.assertNotIn("changes", plan)                   # R22-ADD-ROLES: the roles are shown once (roles_before, roles_after)
        self.assertTrue(any("never initialized" in line for line in plan["checked"]), plan["checked"])
        self.assertTrue(any("active Fleet is not changed" in line for line in plan["next"]), plan["next"])
        self.assertTrue(any("No Fleet is active yet" in line and "setup wizard" in line for line in plan["next"]), plan["next"])
        self.assertFalse(any("requalify-fleet" in line for line in plan["next"]), plan["next"])
        self.assertEqual(before, self.config.read_bytes())
        status, done = self.roles("model-server-2", "--role", "implementation", "--role", "reviewer", "--confirm", plan["digest"], "--reason", "swap")
        self.assertEqual(0, status, done)
        self.assertEqual("ROLES_CHANGED", done["status"])
        after_body = self.body()
        for item in after_body["inference_endpoints"]["endpoints"]:
            if item["endpoint_id"] == "model-server-2":
                self.assertEqual(["implementation", "reviewer"], item["model_roles"])
                item["model_roles"] = ["implementation", "planner"]
        self.assertEqual(before_body, after_body)           # nothing else changed
        self.assertEqual(plan["before_sha256"], json.loads(Path(done["record"]).read_text())["before_sha256"])
        self.assertIn("endpoint-roles", done["record"])
        self.assertEqual(["implementation", "reviewer"], list(Settings.from_root(self.root).endpoint("model-server-2").model_roles))

    def test_stale_digest_is_refused_as_changed(self) -> None:
        self.two()
        status, plan = self.roles("model-server-2", "--role", "implementation", "--role", "answer", "--plan")
        self.assertEqual(4, status, plan)
        status, result = self.roles("model-server-2", "--role", "implementation", "--role", "reviewer", "--confirm", plan["digest"])
        self.assertEqual("SETUP_ENDPOINT_CHANGED", result["error"]["code"], result)
        self.edit("model-server-1", cost_rank=7)
        status, result = self.roles("model-server-2", "--role", "implementation", "--role", "answer", "--confirm", plan["digest"])
        self.assertEqual("SETUP_ENDPOINT_CHANGED", result["error"]["code"], result)

    def test_unknown_or_missing_role_and_bad_id(self) -> None:
        self.two()
        message = self.refusal("ROLE", "model-server-2", "--role", "wizard")["error"]["message"]
        self.assertIn("implementation", message)
        self.assertIn("vision", message)
        self.refusal("ROLE", "model-server-2")
        self.refusal("ID", "Bad Id!", "--role", "answer")

    def test_the_repair_sentence_is_said_only_while_no_server_tier_is_high_enough(self) -> None:
        self.two()
        _status, plan = self.roles("model-server-1", "--role", "implementation", "--role", "test", "--plan")
        self.assertIn("Repair tasks wait, READY", plan["repair_tasks"])
        self.assertIn(f"forgecommand --root {self.root} setup setting capability_tier --endpoint model-server-1 --set advanced", plan["repair_tasks"])
        self.edit("model-server-2", capability_tier="advanced")
        _status, plan = self.roles("model-server-1", "--role", "implementation", "--role", "test", "--plan")
        self.assertNotIn("repair_tasks", plan)

    def test_every_role_the_suite_can_test_is_accepted_including_worker_case_roles(self) -> None:
        self.two()
        words = [w for role in ("verification", "planner", "test", "reviewer", "documentation", "refactor", "bounded_repair", "implementation") for w in ("--role", role)]
        status, plan = self.roles("model-server-1", *words, "--plan")
        self.assertEqual(4, status, plan)
        self.assertEqual(["implementation", "test", "documentation", "refactor", "bounded_repair", "verification", "planner", "reviewer"], plan["roles_after"])
        status, done = self.roles("model-server-1", *words, "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        entry = next(item for item in self.body()["inference_endpoints"]["endpoints"] if item["endpoint_id"] == "model-server-1")
        self.assertEqual(plan["roles_after"], entry["model_roles"])

    def test_not_found_declared_twice_and_retired(self) -> None:
        self.two()
        self.refusal("NOT_FOUND", "nothing-here", "--role", "answer")
        # A duplicate id cannot load at all (the configuration is refused before this command runs), so the 'declared twice' branch is defensive only.
        self.edit("model-server-2", retired=True)
        self.refusal("RETIRED", "model-server-2", "--role", "answer")

    def test_unchanged_set_is_nothing_to_do(self) -> None:
        self.two()
        message = self.refusal("UNCHANGED", "model-server-2", "--role", "planner", "--role", "implementation")["error"]["message"]
        self.assertIn("nothing to do", message)

    def test_a_role_no_other_server_holds_is_refused_unless_optional(self) -> None:
        self.two()
        self.edit("model-server-2", optional=False)
        message = self.refusal("ROLE", "model-server-2", "--role", "implementation")["error"]["message"]
        self.assertIn("only model server for the role planner", message)
        self.edit("model-server-2", optional=True)
        status, plan = self.roles("model-server-2", "--role", "implementation", "--plan")
        self.assertEqual(4, status, plan)

    def test_pictures_need_vision_and_it_is_said_in_words(self) -> None:
        self.two()
        self.edit("model-server-2", accepts_images=True, model_roles=["implementation", "vision"])
        message = self.refusal("VISION", "model-server-2", "--role", "implementation", "--role", "planner")["error"]["message"]
        self.assertIn("accepts_images", message)
        self.assertIn("vision", message)
        status, plan = self.roles("model-server-2", "--role", "implementation", "--role", "vision", "--role", "planner", "--plan")
        self.assertEqual(4, status, plan)

    def test_an_unfinished_requalification_that_names_the_endpoint_refuses_and_a_finished_one_does_not(self) -> None:
        self.two()
        path = self.database()
        Database(path).migrate()
        now = "2026-01-01T00:00:00Z"
        row = {"job_id": "rj-" + "0" * 16, "state": "FAILED", "fleet_id": "f", "manifest_digest": "0" * 64, "cause": "FIRST_ACTIVATION", "actor": "a", "dispatch_before_json": "{}",
               "endpoints_json": '[{"endpoint_id":"model-server-2"}]', "created_at": now, "updated_at": now, "finished_at": now}

        def put(**changes: object) -> None:
            data = {**row, **changes}
            with closing(sqlite3.connect(path)) as connection:
                connection.execute(f"INSERT INTO fleet_requalify_jobs({','.join(data)}) VALUES({','.join('?' * len(data))})", tuple(data.values()))
                connection.commit()
        put()
        status, plan = self.roles("model-server-2", "--role", "implementation", "--role", "answer", "--plan")
        self.assertEqual(4, status, plan)
        self.assertTrue(any("no unfinished Fleet requalification" in line for line in plan["checked"]), plan["checked"])
        put(job_id="rj-" + "1" * 16, state="REQUALIFYING", finished_at=None)
        self.assertIn("has not finished", self.refusal("DB_REF", "model-server-2", "--role", "implementation", "--role", "answer")["error"]["message"])

    def test_a_database_that_cannot_be_read_is_unknown(self) -> None:
        self.two()
        self.database().write_bytes(b"this is not a database" * 50)
        self.refusal("UNKNOWN", "model-server-2", "--role", "implementation", "--role", "answer")

    def test_cli_plan_exit_code_and_json(self) -> None:
        self.two()
        status, plan = self.roles("model-server-2", "--role", "implementation", "--role", "answer", "--plan")
        self.assertEqual(4, status)
        self.assertEqual({"PLAN"}, {plan["status"]})
        self.assertRegex(plan["digest"], r"^[0-9a-f]{64}$")
        self.assertIn("setup endpoint roles model-server-2 --role implementation --role answer", plan["next"][0])
        self.assertIn(plan["digest"], plan["next"][0])


if __name__ == "__main__":
    unittest.main()
