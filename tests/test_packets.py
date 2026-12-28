import json
import tempfile
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

from forgecommand.errors import PacketValidationError
from forgecommand.packets import (
    RESULT_REQUIRED, TASK_REQUIRED, atomic_write_json, load_json,
    validate_result_packet, validate_task_packet,
)


class PacketTests(unittest.TestCase):
    def test_task_requires_every_contract_field(self):
        packet = {name: "x" for name in TASK_REQUIRED}
        packet.update(schema_version="1.0")
        for name in ("dependencies", "allowed_write_scope", "prohibited_actions", "acceptance_criteria", "required_checks"):
            packet[name] = []
        validate_task_packet(packet)
        del packet["base_sha"]
        with self.assertRaises(PacketValidationError):
            validate_task_packet(packet)

    def test_environment_task_packet_11_is_strict_and_excludes_host_paths(self):
        packet = {name: "x" for name in TASK_REQUIRED}
        packet.update(schema_version="1.1", base_sha="a" * 40, repository_id="owner/repo", risk_class="LOW", documentation_policy="none", documentation_scope=[], runtime_limit=1, attempt_limit=1, turn_limit=1, context_limit_or_equivalent=1)
        for name in ("dependencies", "allowed_write_scope", "prohibited_actions", "acceptance_criteria", "required_checks"):
            packet[name] = []
        packet["environment_context"] = {
            "execution_id": "execution", "saga_id": "saga", "environment_id": "environment",
            "spec_digest": "a" * 64, "preview_id": "preview", "preview_digest": "b" * 64,
            "confirmation_digest": "c" * 64, "node_id": "node", "node_digest": "d" * 64,
            "member_id": "member", "repository_id": "owner/repo", "ref": "refs/heads/main",
            "base_sha": "a" * 40, "dependency_evidence": [], "declared_inputs": [],
            "declared_outputs": [], "qualification_requirement_digest": "e" * 64,
            "event_head": {"event_id": "event", "payload_sha256": "f" * 64},
        }
        validate_task_packet(packet)
        packet["environment_context"]["host_path"] = "/not-exported"
        with self.assertRaises(PacketValidationError):
            validate_task_packet(packet)

    def test_task_packet_schema_and_runtime_share_11_wire_rejections(self):
        packet = {name: "x" for name in TASK_REQUIRED}
        packet.update(schema_version="1.1", base_sha="a" * 40, repository_id="owner/repo", risk_class="LOW", documentation_policy="none", documentation_scope=[], runtime_limit=1, attempt_limit=1, turn_limit=1, context_limit_or_equivalent=1)
        for name in ("dependencies", "allowed_write_scope", "prohibited_actions", "acceptance_criteria", "required_checks"):
            packet[name] = []
        packet["environment_context"] = {"execution_id":"e","saga_id":"s","environment_id":"env","spec_digest":"a"*64,"preview_id":"p","preview_digest":"b"*64,"confirmation_digest":"c"*64,"node_id":"n","node_digest":"d"*64,"member_id":"m","repository_id":"owner/repo","ref":"refs/heads/main","base_sha":"a"*40,"dependency_evidence":[],"declared_inputs":[],"declared_outputs":[],"qualification_requirement_digest":"e"*64,"event_head":{"event_id":"head","payload_sha256":"f"*64}}
        schema = json.loads((Path(__file__).parents[1] / "schemas" / "task-packet.schema.json").read_text())
        validator = Draft202012Validator(schema)
        self.assertFalse(list(validator.iter_errors(packet))); validate_task_packet(packet)
        mutations = [("spec_digest", "wrong"), ("base_sha", "a" * 41), ("base_sha", "a" * 63), ("declared_inputs", [7]), ("event_head", {"event_id":"head","payload_sha256":"wrong"})]
        for field, value in mutations:
            bad = json.loads(json.dumps(packet)); bad["environment_context"][field] = value
            self.assertTrue(list(validator.iter_errors(bad)), field)
            with self.assertRaises(PacketValidationError): validate_task_packet(bad)
        legacy = {key: value for key, value in packet.items() if key != "environment_context"}; legacy["schema_version"] = "1.0"
        self.assertFalse(list(validator.iter_errors(legacy))); validate_task_packet(legacy)

    def test_result_rejects_unknown_status(self):
        packet = {name: "x" for name in RESULT_REQUIRED}
        packet["schema_version"] = "1.0"
        packet["status"] = "TRUST_ME"
        for name in ("changed_files", "tests_run", "checks_run", "blockers", "assumptions", "warnings"):
            packet[name] = []
        with self.assertRaises(PacketValidationError):
            validate_result_packet(packet)

    def test_atomic_json_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nested" / "packet.json"
            atomic_write_json(path, {"b": 2, "a": 1})
            self.assertEqual(load_json(path), {"a": 1, "b": 2})
            self.assertFalse(any(path.parent.glob(f".{path.name}.*")))


if __name__ == "__main__":
    unittest.main()
