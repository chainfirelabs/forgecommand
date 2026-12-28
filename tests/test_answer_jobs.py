"""Stage 17b.1 (D-023, D-026, D-027, D-038): the answerer is the first usable entry of the answerer list.

The operator's order decides (not a cost rank and not the file order); an entry that is not qualified for the ``answer`` role is skipped; a cloud entry is allowed only under the cloud
boundary and gets redacted text; an empty or used-up list ends with a plain message and the stable codes the request flow already knows; an entry that cannot be reached falls through.
"""
from __future__ import annotations

import unittest
from unittest.mock import Mock

from forgecommand.answer_model import AnswerModel, CallHandle, ModelUnavailable
from forgecommand.qualification_gate import QualificationVerdict
from forgecommand.structured_agents import StructuredAgentUnavailable
from tests import fast_fixtures, job_world
from tests.job_world import ControllerWorld, assign, declare_roles, tool_connection, tool_routes

SECRET = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def reply(text: str) -> tuple[int, bytes]:
    import json
    return 200, json.dumps({"choices": [{"message": {"role": "assistant", "content": text}, "finish_reason": "stop"}]}).encode()


class AnswerListTests(ControllerWorld, unittest.TestCase):
    def setUp(self) -> None:
        fast_fixtures.real_job_status(self)
        self.build_world()
        declare_roles(self.controller, "local-large", "answer")
        declare_roles(self.controller, "local-small", "answer")
        self.qualified = {"local-large", "local-small"}
        self.asked: list[str] = []
        self.sent: list[dict] = []

        def qualifier(connection, settings, *, endpoint_id, capability_id, role, now, min_kind, controller_build):
            self.asked.append(endpoint_id)
            self.assertEqual("answer", role)
            return QualificationVerdict(True, "QUALIFIED", "q-" + endpoint_id) if endpoint_id in self.qualified else QualificationVerdict(False, "NO_FRESH_EXACT_QUALIFICATION")
        self.qualifier = qualifier
        self.http_reply = lambda method, url, body, timeout, handle: (self.sent.append({"url": url, "body": body}), reply("An answer."))[1]
        self.sol = job_world.local_connection("sol", "local-large")
        self.luna = job_world.local_connection("luna", "local-small")

    def model(self, **kwargs) -> AnswerModel:
        return AnswerModel(lambda: self.controller, http=self.http_reply, qualifier=self.qualifier, **kwargs)

    def test_a_fresh_install_answers_nothing_and_says_how_to_fix_it(self) -> None:
        with self.assertRaises(ModelUnavailable) as caught:
            self.model().answer("Why?", CallHandle())
        self.assertEqual("ANSWER_ROLE_NOT_CONFIGURED", caught.exception.code)
        self.assertIn("no answerer is assigned", str(caught.exception))
        self.assertIn("forgecommand jobs assign answerer", str(caught.exception))
        self.assertEqual([], self.sent)

    def test_the_operators_order_decides_not_the_cost_or_the_file_order(self) -> None:
        assign(self.db, [self.sol, self.luna], {"answerer": ["sol", "luna"]})
        self.assertEqual("sol", self.model().select().connection_id)
        assign(self.db, [self.sol, self.luna], {"answerer": ["luna", "sol"]})
        self.assertEqual("luna", self.model().select().connection_id)

    def test_an_unqualified_entry_is_skipped_and_the_next_one_answers(self) -> None:
        assign(self.db, [self.sol, self.luna], {"answerer": ["luna", "sol"]})
        self.qualified = {"local-large"}
        completion = self.model().answer("Why?", CallHandle())
        self.assertEqual(("An answer.", "local-large"), (completion.content, completion.endpoint_id))      # a local model reports its endpoint
        self.assertEqual(["local-small", "local-large"], self.asked)

    def test_when_none_is_qualified_the_error_names_each_entry_in_list_order(self) -> None:
        assign(self.db, [self.sol, self.luna], {"answerer": ["luna", "sol"]})
        self.qualified = set()
        with self.assertRaises(ModelUnavailable) as caught:
            self.model().answer("Why?", CallHandle())
        message = str(caught.exception)
        self.assertEqual("ANSWER_ROLE_NOT_QUALIFIED", caught.exception.code)
        self.assertLess(message.index("luna:"), message.index("sol:"))
        self.assertEqual([], self.sent)

    def test_an_entry_that_cannot_be_reached_falls_through_and_the_last_failure_keeps_its_code(self) -> None:
        assign(self.db, [self.sol, self.luna], {"answerer": ["luna", "sol"]})
        calls = []

        def http(method, url, body, timeout, handle):
            calls.append(body["model"])
            if len(calls) == 1:
                raise ConnectionRefusedError("down")
            return reply("Second entry answered.")
        completion = AnswerModel(lambda: self.controller, http=http, qualifier=self.qualifier).answer("Why?", CallHandle())
        self.assertEqual(("Second entry answered.", "local-large"), (completion.content, completion.endpoint_id))
        broken = Mock(side_effect=ConnectionRefusedError("down"))
        with self.assertRaises(ModelUnavailable) as caught:
            AnswerModel(lambda: self.controller, http=broken, qualifier=self.qualifier).answer("Why?", CallHandle())
        self.assertEqual("ANSWER_ENDPOINT_UNREACHABLE", caught.exception.code)

    def test_a_cloud_entry_is_allowed_only_under_the_cloud_boundary_and_gets_redacted_text(self) -> None:
        tool = tool_connection("tool", self.tool_path, kind="claude-code-cli", effort=None)
        assign(self.db, [tool, self.luna], {"answerer": ["tool", "luna"]})
        routes = tool_routes(self.controller, self.tool_path, qualifier=self.qualifier)
        job_world.qualify(routes, tool, "answerer")
        converse = Mock(return_value="Cloud answer.")
        original = routes._adapter

        def adapter(job, connection, image_source):
            if connection["id"] == "tool":
                return Mock(converse=converse, accepts_images=False), "other-model", {}
            return original(job, connection, image_source)
        routes._adapter = adapter
        model = self.model(jobs=routes)
        # cloud off: the cloud entry is skipped and the local one answers
        self.assertEqual("local-small", model.answer(f"My token is {SECRET}", CallHandle(), repository_id=self.REPO_ID).endpoint_id)
        converse.assert_not_called()
        # cloud on and the project granted: the cloud entry answers, and the text it gets has no secret in it
        self.turn_cloud()
        completion = model.answer(f"My token is {SECRET}", CallHandle(), repository_id=self.REPO_ID)
        self.assertEqual(("Cloud answer.", "tool"), (completion.content, completion.endpoint_id))
        self.assertNotIn(SECRET, converse.call_args.args[1])
        # a request that names no project cannot use the cloud entry
        converse.reset_mock()
        self.assertEqual("local-small", model.answer("Why?", CallHandle()).endpoint_id)
        converse.assert_not_called()


if __name__ == "__main__":
    unittest.main()
