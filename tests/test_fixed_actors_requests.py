"""R27-FIXED-ACTORS: a person's directory request, a direction's restart and a hold's interruption record the person, an agent's request records the agent.

Each test goes through the intent a person really sends (``work_project.directory_request``, ``request.direction``, ``task.hold``) or, for the agent, its
question inside the ACP session.
"""
from __future__ import annotations

import unittest

from forgecommand import accounts as acc
from forgecommand.intents import ledger_actor
from tests import fast_fixtures
from tests import test_directory_grant_sandbox as sandbox
from tests.test_directory_grants import GrantWorld
from tests.test_steering import SteeringWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def actors(db, event: str) -> list[str]:
    return [str(row["actor"]) for row in db.query("SELECT actor FROM audit_events WHERE event_type=? ORDER BY audit_id", (event,))]


class PersonDirectoryRequestTests(GrantWorld):
    def test_a_persons_directory_request_records_that_person(self) -> None:
        self.asked(device="bob-phone")
        self.assertEqual([ledger_actor(self.principal("bob-phone").principal_id)], actors(self.db, "DIRECTORY_REQUESTED"))


class AgentDirectoryRequestTests(sandbox.AgentRequestTests):
    def test_an_agents_directory_request_records_the_agent(self) -> None:
        self.ask(directory=self.data, why="the examples are there")
        recorded = actors(self.controller.db, "DIRECTORY_REQUESTED")
        self.assertEqual(["agent"], recorded)
        self.assertIn(recorded[0], acc.SYSTEM_ACTORS)


class RestartedByAPersonTests(SteeringWorld):
    def acting(self, intent_type: str) -> str:
        rows = self.db.query("SELECT principal_id FROM controller_intents WHERE intent_type=? AND outcome='SUCCEEDED' ORDER BY rowid", (intent_type,))
        self.assertEqual(1, len(rows))
        return ledger_actor(str(rows[0]["principal_id"]))

    def requeued_by(self, task_id: str, reason: str) -> list[str]:
        return [str(row["actor"]) for row in self.db.query(
            "SELECT actor FROM audit_events WHERE task_id=? AND event_type='TASK_STATE_CHANGED' AND json_extract(details_json,'$.to')='QUEUED' AND reason=? ORDER BY audit_id",
            (task_id, reason))]

    def test_a_directions_restart_records_the_person_who_gave_it(self) -> None:
        request_id, task_id = self.running_request(real=True)
        status, body = self.direct(request_id, interrupt=True)
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertEqual([task_id], body["result"]["restarted"])
        self.assertEqual([self.acting("request.direction")], self.requeued_by(task_id, "Started again after a direction from a person"))

    def test_a_holds_interruption_records_the_person_who_held_and_the_task_stays_held(self) -> None:
        _request_id, task_id = self.running_request(real=True)
        status, _headers, body = self.act("task.hold", task_id, {"mode": "INTERRUPT"})
        self.assertEqual((200, "SUCCEEDED"), (status, body["outcome"]), body)
        self.assertTrue(body["result"]["interrupted"])
        self.assertEqual([self.acting("task.hold")], self.requeued_by(task_id, "Interrupted by a person's hold; it waits, held, for a new attempt"))
        self.assertEqual("QUEUED", self.state_of(task_id))
        with self.db.transaction(immediate=False) as connection:
            from forgecommand import task_holds
            self.assertTrue(task_holds.is_held(connection, task_id))


if __name__ == "__main__":
    unittest.main()
