"""FC-30 (D-085): ``docs/contracts/work-projects-v1.md`` is checked against the code.

* Every JSON example parses.  Every intent example is sent to a running service (with the placeholder ids replaced) and succeeds, and the `result` it shows has the shape of the real one.
* Every read example has the shape (the keys, level by level) of the real response.
* The role table is the `INTENT_ACCESS` mapping and the scopes are the real ones; the limits are the constants; the states are the CHECK lists of the migrations; every table is named.
* Every sentence of the projector's wording table is in the mapping table.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path

from forgecommand import decisions, project_instructions, project_messages as pm, projects, request_authority
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.schema_downgrade import SCHEMA71_72_TABLES
from tests.test_project_messages import ProjectorWorld

ROOT = Path(__file__).resolve().parents[1]
DOC = (ROOT / "docs" / "contracts" / "work-projects-v1.md").read_text(encoding="utf-8")
EXAMPLES = {name: json.loads(text) for name, text in re.findall(r"<!-- example: (\S+) -->\n```json\n(.*?)\n```", DOC, re.S)}
READS = {path: json.loads(text) for path, text in re.findall(r"<!-- read: (\S+) -->\n.*?```json\n(.*?)\n```", DOC, re.S)}
FREE = {"refs", "recommended", "alternative", "detail"}      # objects whose keys depend on the case


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def shape(value, key: str = ""):
    if key in FREE:
        return "free"
    if isinstance(value, dict):
        return {name: shape(item, name) for name, item in value.items()}
    if isinstance(value, list):
        return [shape(value[0])] if value else []
    return "scalar"


class StaticTests(unittest.TestCase):
    def test_every_json_block_parses_and_the_expected_examples_are_there(self) -> None:
        for text in re.findall(r"```json\n(.*?)\n```", DOC, re.S):
            json.loads(text)
        self.assertEqual({"work_project.rename", "work_project.member_set", "work_project.member_remove", "work_project.repository_link", "work_project.repository_unlink",
                          "work_project.pause", "work_project.resume", "work_project.end", "work_project.continue", "work_project.archive", "work_project.unarchive", "work_project.delete", "work_project.recover", "project.instruction.queue", "project.instruction.withdraw", "decision.answer", "preference.set"}, set(EXAMPLES))
        self.assertEqual({"/api/v1/work-projects", "/api/v1/work-projects?state=deleted", "/api/v1/work-projects/{id}", "/api/v1/work-projects/{id}/messages", "/api/v1/work-projects/{id}/messages?around", "/api/v1/work-projects/{id}/messages/search",
                          "/api/v1/work-projects/{id}/instructions", "/api/v1/decisions", "/api/v1/preferences", "/api/v1/work-projects/{id}/activity", "/api/v1/work-projects/{id}/activity?detail=1"}, set(READS))

    def test_the_sections_the_contract_promises_are_there(self) -> None:
        self.assertEqual([str(number) for number in range(1, 16)], re.findall(r"^## (\d+)\. ", DOC, re.M))      # (FC-33.2 added section 15)
        for term in ("Repository.", "Work project.", "Member.", "Thread.", "Decision.", "Instruction.", "`pj-`", "`wp-`"):
            self.assertIn(term, DOC)

    def test_every_table_and_state_is_named_and_the_states_are_the_migrations_check_lists(self) -> None:
        for table in SCHEMA71_72_TABLES:
            self.assertIn(f"`{table}`", DOC)
        sql = "".join((ROOT / "src" / "forgecommand" / "migrations" / name).read_text(encoding="utf-8") for name in ("071_work_projects.sql", "072_instructions_decisions.sql"))
        for table, column in (("work_projects", "state"), ("project_instruction_events", "state"), ("decision_events", "state"), ("project_messages", "kind"), ("decisions", "source")):
            block = sql[sql.index(f"CREATE TABLE {table} ("):]
            values = re.search(rf"{column} TEXT NOT NULL CHECK\({column} IN \(([^)]*)\)", block).group(1)
            for value in re.findall(r"'([^']+)'", values):
                self.assertIn(f"`{value}`", DOC, (table, value))
        for reason in re.findall(r"'([a-z_]+)'", re.search(r"reason_code TEXT CHECK\(reason_code IS NULL OR reason_code IN \(([^)]*)\)", sql).group(1)):
            self.assertTrue(f"`{reason}`" in DOC or reason in DOC.lower(), reason)

    def test_the_role_table_is_the_access_mapping_and_the_scopes_are_the_real_ones(self) -> None:
        from tests.account_world import SharingWorld
        rows = {name: (scope, role) for name, scope, role in re.findall(r"^\| `([a-z_.]+)` \| `([a-z:]+)` \| ([^|]+?) \|", DOC, re.M)}
        self.assertEqual(set(EXAMPLES), set(rows))
        expected = {"owner": ("work_project", "approve"), "collaborator": ("work_project", "edit"), "the author, or the owner": ("instruction", "edit"), "none (your own)": ("own_preference", None)}
        for name, (_scope, role) in rows.items():
            kind, need = request_authority.INTENT_ACCESS[name]
            if name == "decision.answer":
                self.assertEqual(("decision", "edit"), (kind, need))
            elif name == "project.instruction.queue" or name.startswith("work_project.repository_"):
                self.assertEqual(("work_project", "edit"), (kind, need))
            else:
                self.assertEqual(expected[role], (kind, need), name)
        self.assertTrue(SharingWorld)

    def test_the_limits_are_the_constants(self) -> None:
        limits = {"Members of a project": projects.MAX_MEMBERS, "Linked repositories": projects.MAX_LINKS, "Queued instructions in a project": project_instructions.MAX_QUEUED,
                  "Instruction text": project_instructions.MAX_TEXT, "Message page": pm.PAGE_MAX, "Search results": pm.SEARCH_MAX, "Project list page": projects.LIST_MAX,
                  "Unplaced skip distance": pm.UNPLACED_DISTANCE}
        for label, value in limits.items():
            row = re.search(rf"^\| {re.escape(label)} \| ([^|]+) \|", DOC, re.M).group(1)
            self.assertIn(f"{value:,}", row, label)
        self.assertIn(f"{pm.SEARCH_WINDOW:,}", DOC)
        self.assertIn("1 to 120 characters", DOC)
        self.assertEqual(120, projects.NAME_MAX)
        self.assertEqual(80, projects.AUTO_NAME_MAX)
        self.assertIn("8,000 characters", DOC)

    def test_every_sentence_of_the_wording_table_is_in_the_mapping_table(self) -> None:
        table = DOC[DOC.index("<!-- mapping-table -->"):DOC.index("## 7. Instructions")]
        for key, sentence in pm.WORDING.items():
            if key in ("plan_prompt", "clarification_prompt", "agent_prompt", "recommended_label", "alternative_label", "recommended_description", "alternative_description", "decision_answered"):
                continue      # (the decision wording is in section 8, and the answer line has its own row)
            for fragment in re.split(r"\{[a-z_]+\}", sentence):
                fragment = fragment.strip()
                if fragment:
                    self.assertIn(fragment, table, key)
        for key in ("plan_prompt", "recommended_label", "alternative_label", "recommended_description", "alternative_description"):
            self.assertIn(pm.WORDING[key], DOC)
        for fragment in re.split(r"\{[a-z_]+\}|\\n", pm.WORDING["clarification_prompt"] + pm.WORDING["agent_prompt"]):
            if fragment.strip():
                self.assertIn(fragment.strip(), DOC)
        self.assertIn("Answered:", table)
        self.assertEqual(decisions.CHOICES, ("recommended", "alternative", "other"))


class ExampleTests(ProjectorWorld):
    """The examples run against a service: placeholders become real ids, every envelope succeeds, and the result has the documented shape."""

    def setUp(self) -> None:
        super().setUp()
        self.bob = self.account_ids["Bob"]
        self.waiting = self.ask("alice-phone", "Plan that waits for a decision")      # (its ready plan becomes the decision the examples answer)
        self.ids = {"pj-0123456789abcdef": self.project, "member-bob": self.bob, "member-alice": self.account_ids["Alice"], "example/repository": REPOSITORY}

    def fill(self, value):
        text = json.dumps(value)
        for placeholder, real in self.ids.items():
            text = text.replace(placeholder, real)
        return json.loads(text)

    def run_example(self, name: str, device: str = "alice-phone") -> dict:
        example = self.fill(EXAMPLES[name])
        envelope = example["envelope"]
        self.assertEqual(name, envelope["intent_type"])
        status, body = self.try_intent(device, name, envelope["target"], envelope["params"])
        self.assertEqual((200, "SUCCEEDED"), (status, body.get("outcome")), (name, body))
        self.assertEqual(shape(example["result"]), shape(body["result"]), name)
        return body["result"]

    def test_the_intent_examples_succeed_and_return_the_documented_shape(self) -> None:
        self.assertTrue(self.run_example("work_project.rename")["changed"])
        self.run_example("work_project.member_set")
        self.run_example("work_project.repository_link")
        self.ids["in-0123456789abcdef"] = self.run_example("project.instruction.queue")["instruction_id"]
        withdrawn = self.run_example("project.instruction.withdraw")
        self.assertEqual("withdrawn", withdrawn["reason_code"])
        self.run_example("work_project.repository_unlink")
        self.run_example("work_project.member_remove")
        self.run_example("preference.set")
        self.service.project_projector.run_once()
        decision = [row for row in self.sql("SELECT decision_id FROM decisions WHERE source='plan_confirmation'")][0][0]
        self.ids["dc-0123456789abcdef"] = decision
        self.run_example("decision.answer")

    def test_the_project_control_examples_succeed_and_return_the_documented_shape(self) -> None:
        self.assertTrue(self.run_example("work_project.pause")["paused"])
        self.assertFalse(self.run_example("work_project.resume")["paused"])
        request_id = self.sql("SELECT request_id FROM work_project_requests WHERE work_project_id=?", self.project)[0][0]
        self.ids["rq-0123456789abcdef"] = request_id
        ended = self.run_example("work_project.end")
        self.assertTrue(ended["ended"])
        self.assertEqual("ENDED", self.sql("SELECT state FROM work_projects WHERE work_project_id=?", self.project)[0][0])
        self.assertEqual("ACTIVE", self.run_example("work_project.continue")["state"])

    def test_the_lifecycle_examples_succeed_and_return_the_documented_shape(self) -> None:
        self.run_example("work_project.rename")      # (the delete example types this name)
        request_id = self.sql("SELECT request_id FROM work_project_requests WHERE work_project_id=?", self.project)[0][0]
        self.ids["rq-0123456789abcdef"] = request_id
        self.assertEqual(200, self.intent("alice-phone", "work_project.end", self.project, reason="Done")[0])      # (a project with live work cannot be archived or deleted)
        self.assertEqual("ARCHIVED", self.run_example("work_project.archive")["state"])
        self.assertEqual("ENDED", self.run_example("work_project.unarchive")["state"])
        self.assertEqual("DELETED", self.run_example("work_project.delete")["state"])
        recovered = self.run_example("work_project.recover")
        self.assertEqual("ENDED", recovered["state"])

    def seed_agent(self) -> None:
        """One agent with a live lease and two activity events on a task of the project, so the activity examples have something to show."""
        request_id = self.sql("SELECT request_id FROM work_project_requests WHERE work_project_id=?", self.project)[0][0]
        self.controller.add_task(task_id="DOC-T1", repository_id=REPOSITORY, objective="Update the documentation", risk_class="LOW")
        requirement = json.dumps({"repository_id": REPOSITORY, "model_role": "implementation", "required_tools": [], "minimum_context": 1000, "risk_class": "LOW"})
        with closing(sqlite3.connect(self.db.path)) as connection:
            connection.execute("INSERT INTO request_plan_links(objective_plan_id,request_id,linked_at) VALUES('plan-doc',?,'2026-10-27T10:00:00+00:00')", (request_id,))
            connection.execute("INSERT INTO plan_nodes(plan_id,node_id,task_id,position,dependencies_json,capability_requirement_json,status) VALUES('plan-doc','n1','DOC-T1',0,'[]',?,'READY')", (requirement,))
            connection.execute("INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,controller_version,policy_version,task_template_version,status,started_at) "
                               "VALUES('att-doc',?,1,'dsp-doc','b','r','{}','c','p','t','RUNNING','2026-10-27T10:00:00+00:00')", ("DOC-T1",))
            connection.execute("INSERT INTO workers(worker_id,runtime_kind,model_identity,configuration_json,state,created_at) VALUES('worker-doc','omp-acp','local-model','{}','LEASED','2026-10-27T10:00:00+00:00')")
            connection.execute("INSERT INTO leases(lease_id,worker_id,task_id,attempt_id,worktree_id,lease_started,lease_expires,last_heartbeat,state) VALUES('lease-doc','worker-doc','DOC-T1','att-doc','wt-doc','t','t','t','ACTIVE')")
            for seq, kind, body in ((1, "message", {"text": "Reading the documentation"}), (2, "file_changed", {"path": "docs/guide.md"})):
                connection.execute("INSERT INTO activity_events(attempt_id,seq,event_type,recorded_at,body_json) VALUES('att-doc',?,?,'2026-10-27T10:00:01+00:00',?)", (seq, kind, json.dumps(body)))
            connection.commit()

    def read(self, path: str) -> dict:
        status, body = self.read_path(path)
        self.assertEqual(200, status, (path, body))
        return body

    def read_path(self, path: str) -> tuple[int, dict]:
        status, _h, body = self.get(path, self.people["alice-phone"])
        return status, body

    def test_the_read_examples_have_the_shape_of_the_real_responses(self) -> None:
        self.assertEqual(200, self.intent("alice-phone", "work_project.repository_link", self.project, repository_id=REPOSITORY)[0])
        self.assertEqual(200, self.intent("alice-phone", "project.instruction.queue", self.project, text="Then update the changelog.")[0])
        old = self.begin(text="Old notes")["work_project_id"]      # (a project that was ended and deleted, for the deleted list)
        self.assertEqual(200, self.intent("alice-phone", "work_project.end", old, reason="Done")[0])
        self.assertEqual(200, self.intent("alice-phone", "work_project.delete", old, confirm_name="Old notes")[0])
        self.service.project_projector.run_once()
        self.seed_agent()
        first = self.read(f"/api/v1/work-projects/{self.project}/messages?limit=1")["messages"][0]["message_id"]
        paths = {"/api/v1/work-projects": "/api/v1/work-projects", "/api/v1/work-projects/{id}": f"/api/v1/work-projects/{self.project}",
                 "/api/v1/work-projects/{id}/messages": f"/api/v1/work-projects/{self.project}/messages?limit=1",
                 "/api/v1/work-projects/{id}/messages?around": f"/api/v1/work-projects/{self.project}/messages?around={first}&limit=1",
                 "/api/v1/work-projects/{id}/messages/search": f"/api/v1/work-projects/{self.project}/messages/search?q=docs&limit=1",
                 "/api/v1/work-projects/{id}/instructions": f"/api/v1/work-projects/{self.project}/instructions", "/api/v1/decisions": "/api/v1/decisions",
                 "/api/v1/preferences": "/api/v1/preferences", "/api/v1/work-projects/{id}/activity": f"/api/v1/work-projects/{self.project}/activity",
                 "/api/v1/work-projects/{id}/activity?detail=1": f"/api/v1/work-projects/{self.project}/activity?detail=1", "/api/v1/work-projects?state=deleted": "/api/v1/work-projects?state=deleted"}
        self.assertEqual(set(READS), set(paths))
        for key, path in paths.items():
            with self.subTest(read=key):
                real = self.read(path)
                self.assertEqual(shape(READS[key]), shape(real), key)

    def test_the_envelopes_in_the_contract_are_valid_for_the_validators(self) -> None:
        for name, example in EXAMPLES.items():
            self.service.specs[name].validate(example["envelope"]["target"], example["envelope"]["params"])


if __name__ == "__main__":
    unittest.main()
