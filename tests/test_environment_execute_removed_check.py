"""The words the queue request gives when a check the confirmed environment uses is no longer in the controller's check catalog.

The fix is to add the check back, so the words say that before they say to draft and confirm again.  A real change to the catalog keeps its own words.
The catalog is changed the way the other execute tests change it: the controller's policy body is patched for the call.
"""
from __future__ import annotations

import json
import unittest
from unittest import mock

from forgecommand import environment_requests
from forgecommand.contract_ledger import ADD_CHECK_WORDS
from tests import fast_fixtures
from tests.test_px9_environment_confirm import ConfirmWorld

CHECK = "example/forgecommand/controller"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class RemovedCheckWordsTests(ConfirmWorld):
    def _refused(self, saga_id: str, body: dict) -> str:
        with mock.patch.object(type(self.controller), "policy_body", new_callable=mock.PropertyMock, return_value=body):
            with self.assertRaises(environment_requests.EnvironmentRequestRefused) as caught:
                environment_requests.execute(self.controller, {"saga_id": saga_id, "reason": "queue this environment"}, actor="tester")
        return str(caught.exception)

    def _body(self) -> dict:
        return json.loads(json.dumps(self.controller.policy_body))

    def test_a_removed_check_says_to_add_it_back_before_drafting_again(self) -> None:
        saga_id = self.confirmed()
        body = self._body()
        body["check_catalog"]["checks"]["example/other/unrelated"] = {"argv": ["/bin/true"]}
        del body["check_catalog"]["checks"][CHECK]
        text = self._refused(saga_id, body)
        self.assertIn(ADD_CHECK_WORDS, text)
        self.assertIn("no longer in the controller's check catalog, so nothing was queued", text)
        self.assertEqual(environment_requests.REMOVED_CHECK_WORDS, text)
        self.assertTrue(text.endswith("Then draft and confirm the environment again."))
        self.assertLess(text.index(ADD_CHECK_WORDS), text.index("draft and confirm"))
        self.assertNotIn("changed since", text)
        self.assertEqual(0, self.state_rows()[2])

    def test_a_changed_argv_keeps_the_changed_words_word_for_word(self) -> None:
        saga_id = self.confirmed()
        body = self._body()
        body["check_catalog"]["checks"][CHECK]["argv"] = ["/bin/true", "changed"]
        self.assertEqual(environment_requests.CATALOG_CHANGED_WORDS, self._refused(saga_id, body))

    def test_an_added_check_keeps_the_changed_words_word_for_word(self) -> None:
        saga_id = self.confirmed()
        body = self._body()
        body["check_catalog"]["checks"]["example/other/unrelated"] = {"argv": ["/bin/true"]}
        self.assertEqual(environment_requests.CATALOG_CHANGED_WORDS, self._refused(saga_id, body))


if __name__ == "__main__":
    unittest.main()
