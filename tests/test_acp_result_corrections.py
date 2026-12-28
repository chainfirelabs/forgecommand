"""F-048: correctable ResultPacket format slips go back to the agent; everything else stays fatal."""
import json
import tempfile
import unittest
from pathlib import Path

from forgecommand.database import Database
from forgecommand.errors import PacketValidationError, ValidationFailure
from forgecommand.runtime.acp import (
    MAX_RESULT_CORRECTIONS,
    ACPCallbackDispatcher,
    ACPSessionMediator,
    ACPStreamDriver,
    BubblewrapTerminalExecutor,
    RecoverableResultError,
    RuntimeRunStore,
    publish_result_packet,
)
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.assume_qualified_dispatch()


RESULT_AGENT_PATH = "/workspace/.herdr-result.json"
IGNORED_NOTE = "model-supplied completed_at was ignored"


def valid_result(**overrides):
    result = {
        "schema_version": "1.0", "task_id": "task", "attempt_id": "attempt", "dispatch_id": "dispatch",
        "status": "NO_CHANGE", "summary": "verified", "base_sha": "a" * 40, "result_commit_sha": "",
        "changed_files": [], "diffstat": "", "tests_run": [], "checks_run": [], "test_results": {},
        "check_results": {}, "blockers": [], "assumptions": [], "warnings": [], "resource_usage": {},
        "worker_identity": "worker", "model_identity": "model", "worker_configuration": {},
        "task_template_version": "1.0", "controller_version": "v", "policy_version": "p1",
        "started_at": "now", "completed_at": "",
    }
    result.update(overrides)
    return result


class ResultCorrectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.worktree = self.root / "worktree"
        (self.worktree / "src").mkdir(parents=True)
        self.result_path = self.root / "controller-results" / "attempt.json"
        self.database = Database(self.root / "corrections.sqlite3")
        self.database.migrate()
        with self.database.transaction() as connection:
            connection.execute("INSERT INTO policy_profiles VALUES(?,?,?, ?,?)", ("p", "1", "p1", "{}", "now"))
            connection.execute(
                """INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,
                   local_checkout,default_branch,visibility,network_requirement,credential_profile,policy_profile,integration_strategy,
                   publication_targets_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("repo", "1", "github", "o", "none", "none", str(self.worktree), "main", "private", "none", "none", "p",
                 "change_request", "[]", "now", "now"),
            )
            connection.execute(
                "INSERT INTO tasks(task_id,repository_id,state,objective,risk_class,documentation_policy,allowed_write_scope_json,"
                "required_checks_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                ("task", "repo", "RUNNING", "x", "LOW", "none", '["src/**"]', '["python3 -m unittest tests/test_tiny.py"]',
                 "now", "now"),
            )
            connection.execute(
                """INSERT INTO attempts(attempt_id,task_id,attempt_number,dispatch_id,base_sha,result_path,task_packet_json,
                   controller_version,policy_version,task_template_version,status) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                ("attempt", "task", 1, "dispatch", "a" * 40, str(self.result_path), "{}", "v", "p1", "1.0", "RUNNING"),
            )
        self.store = RuntimeRunStore(self.database)
        self.store.prepare(runner_id="runner", task_id="task", attempt_id="attempt", dispatch_id="dispatch",
                           configuration_digest="c" * 64, token_digest="t" * 64)
        self.assertTrue(self.store.transition("runner", "PREPARED", "STARTING"))
        self.assertTrue(self.store.transition("runner", "STARTING", "READY", session_id="session"))
        self.packet = {
            "task_id": "task", "attempt_id": "attempt", "dispatch_id": "dispatch", "base_sha": "a" * 40,
            "allowed_write_scope": ["src/**"], "read_scope": ["README.md", "src/**"],
            "required_checks": ["python3 -m unittest tests/test_tiny.py"],
            "result_path": str(self.result_path), "result_agent_path": RESULT_AGENT_PATH,
            "controller_version": "v", "policy_version": "p1", "task_template_version": "1.0",
        }
        self.mediator = ACPSessionMediator(
            database=self.database, task_packet=self.packet, worktree=self.worktree, runner_id="runner",
            session_id="session", worker_identity="worker", model_identity="model",
        )
        self.dispatcher = ACPCallbackDispatcher(
            mediator=self.mediator,
            executor=BubblewrapTerminalExecutor(store=self.store, artifact_dir=self.root / "artifacts"),
            runner_id="runner",
        )

    def write_message(self, number, content):
        return json.dumps({"jsonrpc": "2.0", "id": f"write-{number}", "method": "fs/write_text_file", "params": {
            "sessionId": "session", "path": RESULT_AGENT_PATH, "content": content,
        }}).encode()

    def run_turn(self, contents):
        """Drive one prompt turn whose agent writes each given content in order."""
        messages = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": 1}}).encode(),
            json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"sessionId": "session"}}).encode(),
        ] + [self.write_message(number, content) for number, content in enumerate(contents)] + [
            json.dumps({"jsonrpc": "2.0", "id": 3, "result": {"stopReason": "end_turn"}}).encode(),
        ]
        stream = iter(messages)
        self.wire: list[dict] = []
        driver = ACPStreamDriver(read=lambda: next(stream), write=lambda body: self.wire.append(json.loads(body)))
        driver.initialize()
        session = driver.new_session()
        request_id = driver.begin_prompt(session, "publish result")
        return driver.wait_for_response(
            request_id, callback_dispatcher=self.dispatcher, callback_session_id=session,
            stop_after_callback=lambda: self.dispatcher.result_published,
        )

    def response(self, number):
        return next(item for item in self.wire if item.get("id") == f"write-{number}")

    def runtime_evidence(self):
        return json.loads(self.database.query("SELECT evidence_json FROM runtime_runs WHERE runner_id='runner'")[0]["evidence_json"])

    # --- completed_at is controller-owned, never fatal ---------------------------------------------------------

    def test_model_supplied_completed_at_is_ignored_and_recorded(self):
        outcome = self.run_turn([json.dumps(valid_result(completed_at="2001-01-01T00:00:00+00:00"))])
        self.assertEqual(outcome, {"stopReason": "controller_result_published"})
        self.assertIn("result_digest", self.response(0)["result"])
        published = json.loads(self.result_path.read_text(encoding="utf-8"))
        self.assertNotEqual(published["completed_at"], "2001-01-01T00:00:00+00:00")
        self.assertTrue(published["completed_at"])
        self.assertEqual(published["controller_publication"]["notes"], [IGNORED_NOTE])
        self.assertEqual(self.mediator.result_corrections, [])

    def test_empty_completed_at_records_no_note(self):
        self.run_turn([json.dumps(valid_result())])
        published = json.loads(self.result_path.read_text(encoding="utf-8"))
        self.assertNotIn("notes", published["controller_publication"])

    # --- recoverable slips -------------------------------------------------------------------------------------

    def test_invalid_json_once_then_valid_is_accepted_in_the_same_attempt(self):
        outcome = self.run_turn(['{"schema_version": "1.0", ', json.dumps(valid_result())])
        self.assertEqual(outcome, {"stopReason": "controller_result_published"})
        error = self.response(0)["error"]
        self.assertEqual(error["code"], -32602)
        self.assertIn("the result is not valid JSON", error["message"])
        self.assertIn("write the whole result again", error["message"])
        self.assertIn("result", self.response(1))
        self.assertEqual(len(self.mediator.result_corrections), 1)
        publication = json.loads(self.result_path.read_text(encoding="utf-8"))["controller_publication"]
        self.assertEqual(publication["corrections"], self.mediator.result_corrections)
        self.assertIn("accepted after 1 correction(s)", publication["notes"])
        self.assertEqual(self.dispatcher.result_corrections, self.mediator.result_corrections)

    def test_each_correction_is_recorded_in_runtime_evidence(self):
        with self.assertRaises(RecoverableResultError):
            self.run_turn(["not json", "[1, 2]", "still not json"])
        evidence = self.runtime_evidence()
        self.assertEqual(evidence["event"], "result_correction")
        self.assertEqual(evidence["corrections"], MAX_RESULT_CORRECTIONS)
        self.assertEqual(len(evidence["result_corrections"]), MAX_RESULT_CORRECTIONS)

    def test_not_a_json_object_is_corrected(self):
        self.run_turn(["[1, 2]", json.dumps(valid_result())])
        self.assertIn("one JSON object", self.response(0)["error"]["message"])
        self.assertIn("result", self.response(1))

    def test_third_invalid_write_fails_the_runner_as_before(self):
        with self.assertRaisesRegex(ValidationFailure, "not valid JSON"):
            self.run_turn(["bad one", "bad two", "bad three", json.dumps(valid_result())])
        self.assertIn("error", self.response(0))
        self.assertIn("error", self.response(1))
        self.assertNotIn("write-2", [item.get("id") for item in self.wire])
        self.assertFalse(self.dispatcher.result_published)
        self.assertFalse(self.result_path.exists())

    def test_descriptive_schema_slip_is_corrected_then_accepted(self):
        broken = valid_result()
        del broken["diffstat"]
        self.run_turn([json.dumps(broken), json.dumps(valid_result())])
        self.assertIn("diffstat", self.response(0)["error"]["message"])
        self.assertIn("result", self.response(1))

    def test_invalid_status_is_corrected(self):
        self.run_turn([json.dumps(valid_result(status="DONE")), json.dumps(valid_result())])
        self.assertIn("result.status", self.response(0)["error"]["message"])
        self.assertIn("result", self.response(1))

    def test_controller_filled_descriptive_fields_may_be_omitted(self):
        """F-032: started_at and the other controller-filled fields are not required of the model."""
        sparse = valid_result()
        for name in ("started_at", "controller_version", "policy_version", "task_template_version", "worker_configuration"):
            del sparse[name]
        self.run_turn([json.dumps(sparse)])
        self.assertTrue(self.dispatcher.result_published)
        self.assertEqual(self.mediator.result_corrections, [])

    # --- still immediately fatal -------------------------------------------------------------------------------

    def assert_fatal_without_correction(self, content, pattern):
        with self.assertRaisesRegex(ValidationFailure, pattern):
            self.run_turn([content, json.dumps(valid_result())])
        self.assertNotIn("write-0", [item.get("id") for item in self.wire])
        self.assertEqual(self.mediator.result_corrections, [])
        self.assertFalse(self.dispatcher.result_published)

    def test_supplied_publication_provenance_is_fatal(self):
        self.assert_fatal_without_correction(
            json.dumps(valid_result(controller_publication={"worker_submission_sha256": "x"})),
            "controller publication provenance",
        )

    def test_identity_mismatch_is_fatal(self):
        self.assert_fatal_without_correction(json.dumps(valid_result(attempt_id="other")), "immutable identity")
        self.assertNotIsInstance(ValidationFailure("x"), RecoverableResultError)

    def test_conflicting_publication_is_fatal(self):
        self.run_turn([json.dumps(valid_result())])
        with self.assertRaisesRegex(ValidationFailure, "conflicting ResultPacket publication"):
            self.dispatcher.dispatch({"id": "write-second", "method": "fs/write_text_file", "params": {
                "sessionId": "session", "path": RESULT_AGENT_PATH, "content": json.dumps(valid_result(summary="different")),
            }})
        self.assertEqual(self.mediator.result_corrections, [])

    # --- publish_result_packet in isolation --------------------------------------------------------------------

    def test_publish_classifies_errors(self):
        task = {"task_id": "task", "attempt_id": "attempt", "dispatch_id": "dispatch", "base_sha": "a" * 40}
        path = self.root / "classified.json"

        def publish(content):
            return publish_result_packet(content, result_path=path, task_packet=task, worker_identity="worker",
                                         model_identity="model")

        for content in ("{", "[]", json.dumps({"schema_version": "1.0"})):
            with self.assertRaises(RecoverableResultError) as raised:
                publish(content)
            self.assertIsInstance(raised.exception, ValidationFailure)
            self.assertIsInstance(raised.exception, PacketValidationError)
        for content, pattern in (
            (json.dumps(valid_result(summary="x" * (1024 * 1024 + 1))), "size limit"),
            (json.dumps(valid_result(task_id="other")), "immutable identity"),
            (json.dumps(valid_result(controller_publication={})), "provenance"),
        ):
            with self.assertRaisesRegex(ValidationFailure, pattern) as raised:
                publish(content)
            self.assertNotIsInstance(raised.exception, RecoverableResultError)


if __name__ == "__main__":
    unittest.main()
