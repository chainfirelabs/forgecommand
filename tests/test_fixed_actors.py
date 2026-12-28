"""R27-FIXED-ACTORS: the actor the server records is the controller, the machine or the person who acted, never a fixed tool word.

Each test goes through the entry that really reaches the write: dispatch, cancel and the reconcile loop through the controller (fake machine adapter), the
worker's heartbeat over its mTLS API, and the sign-in page over HTTP (setup code and identity provider).
"""
from __future__ import annotations

import json
import unittest

from forgecommand import accounts as acc
from forgecommand.runtime_questions import RuntimeQuestions
from tests import fast_fixtures
from tests.oidc_world import OidcWorld, certificates
from tests.password_world import PasswordWorld
from tests.test_machine_dispatch import MachineFixture
from tests.test_worker_remote_step import NEEDS
from tests.worker_e2e import E2EWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()
    certificates()


def actors(db, event: str) -> list[str]:
    return [str(row["actor"]) for row in db.query("SELECT actor FROM audit_events WHERE event_type=? ORDER BY audit_id", (event,))]


class SystemActorWordsTests(unittest.TestCase):
    def test_the_system_words_are_a_small_fixed_set_and_controller_is_one(self) -> None:
        self.assertIn("controller", acc.SYSTEM_ACTORS)
        self.assertEqual(len(set(acc.SYSTEM_ACTORS)), len(acc.SYSTEM_ACTORS))
        self.assertTrue(all(word == word.strip() and word for word in acc.SYSTEM_ACTORS))


class DispatchActorTests(MachineFixture):
    def test_a_local_worker_start_is_recorded_as_the_controller(self) -> None:
        task_id = self.plan_task("local-start")
        self.controller.dispatch_task(task_id)
        self.assertEqual("local", self.one("SELECT machine_id FROM leases WHERE task_id=?", (task_id,))["machine_id"])
        self.assertEqual(["controller"], actors(self.controller.db, "WORKER_STARTED"))

    def test_a_remote_worker_start_is_recorded_as_the_controller_with_the_machine_in_details(self) -> None:
        task_id, _receipt = self.dispatch_remote("remote-start")
        self.assertEqual(["controller"], actors(self.controller.db, "WORKER_STARTED"))
        row = self.one("SELECT details_json FROM audit_events WHERE event_type='WORKER_STARTED'")
        self.assertEqual("remote-one", json.loads(row["details_json"])["machine_id"])

    def test_a_remote_reconcile_is_recorded_as_the_controller(self) -> None:
        _task_id, _receipt = self.dispatch_remote("remote-reconcile")
        self.expire()
        self.adapter.disconnect("remote-one")
        self.controller.reconcile_runtime()
        self.adapter.reconnect("remote-one")
        runner = self.one("SELECT runner_id FROM runtime_runs")["runner_id"]
        self.adapter.runners[("remote-one", runner)].state = "EXITED"
        self.controller.reconcile_runtime()
        recorded = actors(self.controller.db, "REMOTE_RECONCILED")
        self.assertTrue(recorded)
        self.assertEqual({"controller"}, set(recorded))

    def test_a_remote_cancel_completion_is_recorded_as_the_controller(self) -> None:
        task_id, _receipt = self.dispatch_remote("remote-cancel")
        self.adapter.disconnect("remote-one")
        self.controller.cancel_task(task_id)
        self.adapter.reconnect("remote-one")
        self.controller.cancel_task(task_id)
        recorded = actors(self.controller.db, "CANCELLATION_COMPLETED")
        self.assertTrue(recorded)
        self.assertEqual({"controller"}, set(recorded))


class SetupCodeActorTests(PasswordWorld):
    def test_a_setup_code_sign_in_is_recorded_as_the_new_session(self) -> None:
        answer = self.sign_up("Alex")
        principal = self.principal_of(answer)
        self.assertEqual([principal], actors(self.db, "SETUP_CODE_USED"))
        self.assertEqual([principal], actors(self.db, "SIGN_IN")[-1:])
        account_id = self.db.query("SELECT account_id FROM accounts WHERE name='Alex'")[0][0]
        self.assertEqual(principal, self.db.query("SELECT set_by FROM password_credentials WHERE account_id=?", (account_id,))[0][0])

    def test_sessions_ended_by_a_setup_code_name_the_new_session(self) -> None:
        self.sign_up("Alex")
        second = self.sign_up("Alex")
        ended = [row for row in self.db.query("SELECT actor,details_json FROM audit_events WHERE event_type='PASSWORD_SESSIONS_ENDED'")
                 if json.loads(row["details_json"]).get("sessions_ended")]
        self.assertEqual([self.principal_of(second)], [str(row["actor"]) for row in ended])


class ProviderSignInActorTests(OidcWorld):
    def setUp(self) -> None:
        super().setUp()
        self.turn_on()

    def test_an_account_made_at_a_first_provider_sign_in_is_recorded_as_the_new_session(self) -> None:
        status, _headers, body = self.sign_in_with_provider("team-sam")
        self.assertEqual(200, status, body)
        self.assertEqual(["session:" + self.session_id(body)], actors(self.db, "ACCOUNT_CREATED")[-1:])
        account = self.db.query("SELECT created_by,changed_by FROM accounts WHERE name='team-sam'")[0]
        self.assertEqual(("identity provider", "identity provider"), (account["created_by"], account["changed_by"]))


@unittest.skipUnless(NEEDS, "OpenSSL, git and bubblewrap are needed")
class RelayActorTests(E2EWorld):
    def test_a_relayed_delivery_is_recorded_as_the_machine(self) -> None:
        self.make_ready_machine()
        task_id = self.plan_step("relay-actor", "QUESTION then create the file")
        questions = RuntimeQuestions(self.controller.db)
        self.pump(lambda: bool(questions.pending([task_id])), message="the workstation question to reach the controller")
        question = questions.pending([task_id])[0]
        questions.reply(question["question_id"], "Blue", actor="operator", task_id=task_id)
        self.pump(lambda: bool(actors(self.controller.db, "AGENT_QUESTION_DELIVERED")), message="the worker to say the reply was delivered")
        machine_id = str(self.job(task_id)["machine_id"])
        self.assertEqual([f"machine:{machine_id}"], actors(self.controller.db, "AGENT_QUESTION_DELIVERED"))


if __name__ == "__main__":
    unittest.main()
