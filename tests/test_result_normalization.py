"""F-032: the controller fills its own descriptive ResultPacket fields; identity fields stay strict."""
import hashlib
import json
import shutil
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from forgecommand.controller import Controller
from forgecommand.errors import PacketValidationError
from forgecommand.packets import RESULT_CONTROLLER_FILLED, atomic_write_json
from forgecommand.states import TaskState
from tests import fast_fixtures


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ResultNormalizationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "controller"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", self.root / "config")
        self.repo = Path(self.temp.name) / "repo"
        fast_fixtures.make_repository(self.repo)
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"]["example/forgecommand"]["local_checkout"] = str(self.repo)
        registry_path.write_text(json.dumps(registry))
        self.controller = Controller.from_root(self.root)
        self.controller.settings = replace(
            self.controller.settings, omp_execution_transport="herdr-tui", allow_unchecked_results=True)

    def dispatch(self, task_id):
        self.controller.add_task(
            task_id=task_id, repository_id="example/forgecommand", objective="edit", risk_class="LOW",
            documentation_policy="auto", allowed_write_scope=None, required_checks=None, attempt_limit=3,
        )
        self.controller.refresh_ready()
        self.controller.herdr.health = lambda: {"healthy": True}
        self.controller.herdr.create_workspace = lambda **_: {"result": {"root_pane": {"pane_id": "w1:p1", "workspace_id": "w1"}}}
        self.controller.herdr.start_omp = lambda *a, **k: {"result": {}}
        self.controller.herdr.prompt_agent = lambda *a, **k: {"result": {}}
        return self.controller.dispatch_task(task_id)

    def packet(self, receipt):
        attempt = self.controller.db.query(
            "SELECT base_sha,result_path,task_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]
        template = json.loads(attempt["task_packet_json"])["result_template"]
        packet = dict(template)
        packet.update(status="NO_CHANGE", result_commit_sha=attempt["base_sha"], summary="fixture",
                      completed_at="2026-01-01T00:00:01+00:00")
        return Path(attempt["result_path"]), packet, template

    def events(self, receipt):
        return self.controller.db.query(
            "SELECT details_json FROM audit_events WHERE attempt_id=? AND event_type='RESULT_FIELDS_NORMALIZED'",
            (receipt["attempt_id"],))

    def stored(self, receipt):
        return json.loads(self.controller.db.query(
            "SELECT result_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]["result_packet_json"])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_wrong_or_missing_descriptive_fields_are_replaced_and_audited(self, _health):
        for index, field in enumerate(RESULT_CONTROLLER_FILLED):
            for mode in ("wrong", "missing"):
                receipt = self.dispatch(f"norm-{index}-{mode}")
                path, packet, template = self.packet(receipt)
                if mode == "wrong":
                    packet[field] = {"x": 1} if field == "worker_configuration" else "2026-01-01T00:00:00Z"
                else:
                    del packet[field]
                atomic_write_json(path, packet)
                raw = hashlib.sha256(path.read_bytes()).hexdigest()
                self.assertEqual(self.controller.ingest_result(path), "accepted", (field, mode))
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), raw)
                self.assertEqual(self.stored(receipt)[field], template[field])
                events = self.events(receipt)
                self.assertEqual(len(events), 1)
                fields = json.loads(events[0]["details_json"])["fields"]
                self.assertEqual([item["field"] for item in fields], [field])
                self.assertTrue(all(len(item["worker_value"]) <= 200 and len(item["template_value"]) <= 200 for item in fields))
                if mode == "missing":
                    self.assertEqual(fields[0]["worker_value"], "<missing>")
                self.assertEqual(self.controller.ingest_result(path), "duplicate-identical")
                self.assertEqual(len(self.events(receipt)), 1)

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_matching_packet_records_no_event(self, _health):
        receipt = self.dispatch("norm-clean")
        path, packet, _ = self.packet(receipt)
        atomic_write_json(path, packet)
        self.assertEqual(self.controller.ingest_result(path), "accepted")
        self.assertEqual(self.events(receipt), [])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_every_identity_field_mismatch_is_still_rejected(self, _health):
        for index, field in enumerate(("schema_version", "task_id", "attempt_id", "dispatch_id", "base_sha",
                                        "worker_identity", "model_identity")):
            receipt = self.dispatch(f"norm-strict-{index}")
            path, packet, _ = self.packet(receipt)
            packet[field] = "9" * 40 if field == "base_sha" else "forged"
            atomic_write_json(path, packet)
            with self.assertRaises(Exception):
                self.controller.ingest_result(path)
            self.assertIsNone(self.controller.db.query(
                "SELECT result_packet_json FROM attempts WHERE attempt_id=?", (receipt["attempt_id"],))[0]["result_packet_json"])
            self.assertEqual(self.events(receipt), [])

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_combined_descriptive_and_identity_mismatch_is_rejected_without_event(self, _health):
        receipt = self.dispatch("norm-combined")
        path, packet, _ = self.packet(receipt)
        packet["started_at"] = "2026-01-01T00:00:00Z"
        packet["worker_identity"] = "someone-else"
        atomic_write_json(path, packet)
        with self.assertRaises(PacketValidationError):
            self.controller.ingest_result(path)
        self.assertEqual(self.events(receipt), [])
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM tasks WHERE task_id='norm-combined'")[0]["state"], TaskState.RUNNING)

    def test_acp_publication_accepts_descriptive_slips_but_not_identity_slips(self):
        from forgecommand.errors import ConductorError
        from forgecommand.runtime.acp import publish_result_packet
        task = {"task_id": "t", "attempt_id": "a", "dispatch_id": "d", "base_sha": "b" * 40}
        base = {
            "schema_version": "1.0", "task_id": "t", "attempt_id": "a", "dispatch_id": "d", "status": "NO_CHANGE",
            "summary": "s", "base_sha": "b" * 40, "result_commit_sha": "", "changed_files": [], "diffstat": "",
            "tests_run": [], "checks_run": [], "test_results": {}, "check_results": {}, "blockers": [],
            "assumptions": [], "warnings": [], "resource_usage": {}, "worker_identity": "w", "model_identity": "m",
            "completed_at": "",
        }
        directory = Path(self.temp.name)
        slipped = {**base, "controller_version": "wrong", "policy_version": "wrong", "started_at": "x"}
        publish_result_packet(json.dumps(slipped), result_path=directory / "ok.json", task_packet=task,
                              worker_identity="w", model_identity="m")
        self.assertEqual(json.loads((directory / "ok.json").read_text())["controller_version"], "wrong")
        with self.assertRaises(ConductorError):
            publish_result_packet(json.dumps({**base, "worker_identity": "x"}), result_path=directory / "bad.json",
                                  task_packet=task, worker_identity="w", model_identity="m")

    def _acp_cancel_fixture(self, task_id, *, runner_state, completed_at):
        receipt = self.dispatch(task_id)
        (self.root / "missing.sock").touch()
        with self.controller.db.transaction() as connection:
            connection.execute("UPDATE workers SET runtime_kind='omp-acp',herdr_workspace_id=NULL,herdr_pane_id=NULL WHERE worker_id=?",
                               (receipt["worker_id"],))
            connection.execute("UPDATE worktrees SET herdr_workspace_id=NULL,herdr_pane_id=NULL WHERE worktree_id=?",
                               (receipt["worktree_id"],))
            connection.execute(
                """INSERT INTO runtime_runs(runner_id,task_id,attempt_id,dispatch_id,runtime_kind,protocol_version,
                   configuration_digest,state,pid,boot_id,process_start_ticks,control_socket_path,token_digest,
                   session_id,started_at,completed_at,evidence_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ("runner-" + task_id, task_id, receipt["attempt_id"], receipt["dispatch_id"], "omp-acp", 1, "c" * 64,
                 runner_state, 4242, "boot", "7", str(self.root / "missing.sock"), "t" * 64, "session", "now",
                 completed_at, json.dumps({"reason": "OMP ACP process exited"})))
        return receipt

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_cancel_confirms_a_supervisor_that_exited_normally_while_control_closed(self, _health):
        """F-033: control socket closed because the supervisor was finishing its normal exit."""
        from forgecommand.runtime.acp import ProcessIdentity
        receipt = self._acp_cancel_fixture("cancel-exited", runner_state="EXITED", completed_at="now")
        alive = {"value": True}
        expected = ProcessIdentity(4242, "boot", "7")

        def closed_control(**_):
            alive["value"] = False
            raise OSError("control socket closed")

        with patch("forgecommand.controller.process_identity", side_effect=lambda pid: expected if alive["value"] else None), \
             patch("forgecommand.controller.process_matches", side_effect=lambda *a: alive["value"]), \
             patch("forgecommand.controller.process_absent", side_effect=lambda pid: not alive["value"]), \
             patch.object(self.controller, "_load_acp_runner_token", return_value=b"token"), \
             patch("forgecommand.controller.ACPProcessRunner.request_control", side_effect=closed_control):
            outcome = self.controller.cancel_task("cancel-exited")
        self.assertEqual(outcome["state"], TaskState.CANCELED)
        self.assertEqual(receipt["task_id"], "cancel-exited")

    @patch("forgecommand.controller.endpoint_healthy", return_value=True)
    def test_cancel_stays_protected_when_control_fails_and_runner_is_unproven(self, _health):
        from forgecommand.errors import ConductorError
        from forgecommand.runtime.acp import ProcessIdentity
        self._acp_cancel_fixture("cancel-live", runner_state="RUNNING", completed_at=None)
        expected = ProcessIdentity(4242, "boot", "7")
        with patch("forgecommand.controller.process_identity", return_value=expected), \
             patch("forgecommand.controller.process_matches", return_value=False), \
             patch("forgecommand.controller.process_absent", return_value=True), \
             patch.object(self.controller, "_load_acp_runner_token", return_value=b"token"), \
             patch("forgecommand.controller.ACPProcessRunner.request_control", side_effect=OSError("refused")):
            with self.assertRaisesRegex(ConductorError, "could not authenticate or confirm the runner"):
                self.controller.cancel_task("cancel-live")
        self.assertEqual(self.controller.db.query(
            "SELECT state FROM tasks WHERE task_id='cancel-live'")[0]["state"], TaskState.CANCEL_REQUESTED)


if __name__ == "__main__":
    unittest.main()
