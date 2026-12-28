"""The words the queue request gives for each reason the ledger refuses a confirmed environment that mentions the check catalog.

A real change since confirmation keeps the words that say so.  A damaged stored record or a damaged controller check entry did not change since the
confirmation, so those words say nothing was queued and send the person to an administrator.  Each class runs through ``environment_requests.execute``.
"""
from __future__ import annotations

import hashlib
import json
import unittest
from unittest import mock

from forgecommand import environment_requests
from forgecommand.environment_contracts import canonical_json_bytes
from tests import fast_fixtures
from tests.test_px9_environment_confirm import ConfirmWorld
from tests.test_px9_environment_draft import SECOND


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ExecuteWordsTests(ConfirmWorld):
    def _refused(self, saga_id: str) -> str:
        with self.assertRaises(environment_requests.EnvironmentRequestRefused) as caught:
            environment_requests.execute(self.controller, {"saga_id": saga_id, "reason": "queue this environment"}, actor="tester")
        return str(caught.exception)

    def _damage_snapshot(self, execution_id: str) -> None:
        """Rewrite the stored execution so its check snapshot disagrees with the spec while its own digests still match (the append-only triggers are lifted for the rewrite)."""
        row = self.controller.db.query("SELECT payload_json FROM environment_executions WHERE execution_id=?", (execution_id,))[0]
        body = json.loads(row["payload_json"])
        body["check_catalog"] = []
        encoded = canonical_json_bytes(body).decode("utf-8")
        with self.controller.db.transaction() as connection:
            triggers = [item[0] for item in connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND tbl_name='environment_executions' AND name LIKE '%immutable_update'")]
            connection.execute("DROP TRIGGER environment_executions_immutable_update")
            connection.execute("UPDATE environment_executions SET payload_json=?,payload_sha256=? WHERE execution_id=?", (encoded, hashlib.sha256(encoded.encode("utf-8")).hexdigest(), execution_id))
            for sql in triggers:
                connection.execute(sql)

    def test_a_check_changed_since_the_confirmation_keeps_the_changed_words(self) -> None:
        saga_id = self.confirmed()
        body = json.loads(json.dumps(self.controller.policy_body))
        body["check_catalog"]["checks"]["example/forgecommand/controller"]["argv"] = ["/bin/true", "changed"]
        with mock.patch.object(type(self.controller), "policy_body", new_callable=mock.PropertyMock, return_value=body):
            text = self._refused(saga_id)
        self.assertIn("changed since this environment was confirmed, so nothing was queued", text)
        self.assertIn("Draft and confirm the environment again", text)
        self.assertEqual(0, self.state_rows()[2])

    def test_a_damaged_stored_execution_says_so_and_does_not_say_changed(self) -> None:
        execution_id = self.queued()
        self._damage_snapshot(execution_id)
        saga_id = self.controller.db.query("SELECT saga_id FROM environment_executions WHERE execution_id=?", (execution_id,))[0]["saga_id"]
        text = self._refused(saga_id)
        self.assertIn("This environment was queued before", text)
        self.assertIn("nothing was queued again", text)
        self.assertIn("will not help", text)
        self.assertIn("administrator", text)
        self.assertNotIn("Draft and confirm", text)
        self.assertNotIn("changed since", text)

    def test_a_damaged_record_of_another_environment_does_not_claim_this_one_was_queued(self) -> None:
        self._damage_snapshot(self.queued())
        other = self.confirmed([SECOND])
        text = self._refused(other)
        self.assertIn("of a queued environment does not agree with itself, so nothing was queued", text)
        self.assertNotIn("was queued before", text)
        self.assertNotIn("Draft and confirm", text)
        self.assertEqual(1, self.state_rows()[2])

    def test_a_damaged_controller_check_entry_says_so_and_does_not_say_changed(self) -> None:
        saga_id = self.confirmed()
        body = json.loads(json.dumps(self.controller.policy_body))
        body["check_catalog"]["checks"]["example/forgecommand/controller"]["argv"] = "not a list"
        with mock.patch.object(type(self.controller), "policy_body", new_callable=mock.PropertyMock, return_value=body):
            text = self._refused(saga_id)
        self.assertIn("stored damaged, so nothing was queued", text)
        self.assertIn("administrator", text)
        self.assertIn("forgecommand policy show", text)
        self.assertNotIn("Draft and confirm", text)
        self.assertNotIn("changed since", text)
        self.assertEqual(0, self.state_rows()[2])

    def test_a_check_removed_since_the_confirmation_gets_the_removed_check_words(self) -> None:
        saga_id = self.confirmed()
        body = json.loads(json.dumps(self.controller.policy_body))
        body["check_catalog"]["checks"]["example/other/unrelated"] = {"argv": ["/bin/true"]}
        del body["check_catalog"]["checks"]["example/forgecommand/controller"]
        with mock.patch.object(type(self.controller), "policy_body", new_callable=mock.PropertyMock, return_value=body):
            text = self._refused(saga_id)
        self.assertEqual(environment_requests.REMOVED_CHECK_WORDS, text)


if __name__ == "__main__":
    unittest.main()
