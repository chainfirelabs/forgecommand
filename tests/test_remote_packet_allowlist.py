"""RC-P1: the ordinary packet for another machine goes through fixed tables.

The dispatcher builds a real remote packet through the fake machine adapter.  The tests check that the tables cover the packet's keys, that an unclassified
key stops the step before anything is stored or staged, that the document and assessment filters still run first, that no controller path is sent, and
that the stored packet is the one handed on.  A local step keeps its packet as built.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from typing import Any

from forgecommand import remote_packet
from forgecommand.documents import ASSESSMENT_PATH, REFERENCE_PATH, Documents
from forgecommand.errors import ConductorError
from forgecommand.remote_packet import DROP, MANAGED_ONLY, REMOTE_RESULT_PATH, REWRITE, SEND
from tests.test_machine_dispatch import MachineFixture, setUpModule  # noqa: F401  (setUpModule is picked up by unittest)
from tests.test_remote_packet_paths import strings

REQUEST = "rq-00000000000000aa"
DIRECTION = "Keep the change small."
NOTE_WORDS = "not delivered to workers on other machines"

# Top-level keys the dispatcher adds only when the step has them (directions, a request, skills, shared folders, assessments, review feedback, a configuration).
OPTIONAL = frozenset({
    "operator_directions", "request_context", "capabilities", "directory_grants", "assessments", "assessment_rework",
    "automated_rework_feedback", "agent_configuration",
    "directory_snapshots",      # (RC-F1: added by the dispatcher in place of directory_grants, only for a remote step with shared folders)
})
# Keys of request_context that only the dispatcher's own builder and its document filter write.
REQUEST_CONTEXT_KEYS = frozenset({"request_id", "directions", "documents", "documents_notice", "documents_note"})


def every_key(level: str) -> set[str]:
    return set(SEND[level]) | set(MANAGED_ONLY[level]) | set(REWRITE[level]) | set(DROP[level])


class RemotePacketAllowlistTests(MachineFixture):
    def setUp(self) -> None:
        super().setUp()
        self.sent: list[dict[str, Any]] = []
        self.handed: list[tuple[str, str]] = []
        self.created: list[dict[str, Any]] = []

        def prepare_inputs(machine_id: str, *, packet: Any, capability: Any) -> dict[str, Any]:
            self.sent.append(json.loads(json.dumps(dict(packet))))
            return {}

        self.adapter.prepare_inputs = prepare_inputs
        real_remote = self.controller._dispatch_remote

        def dispatch_remote(task_id: str, packet: dict[str, Any], row: Any, **kwargs: Any) -> dict[str, Any]:
            self.handed.append((json.dumps(packet, sort_keys=True), self.stored_text()))
            return real_remote(task_id, packet, row, **kwargs)

        self.controller._dispatch_remote = dispatch_remote  # type: ignore[method-assign]
        real_create = self.controller.create_attempt

        def create_attempt(task_id: str) -> dict[str, Any]:
            packet = real_create(task_id)
            self.created.append(json.loads(json.dumps(packet)))
            return packet

        self.controller.create_attempt = create_attempt  # type: ignore[method-assign]

    # ---- helpers
    def stored_text(self) -> str:
        return str(self.one("SELECT task_packet_json FROM attempts")["task_packet_json"])

    def stored(self) -> dict[str, Any]:
        return json.loads(self.stored_text())

    def add_to_packet(self, **extra: Any) -> None:
        real_create = self.controller.create_attempt

        def create_attempt(task_id: str) -> dict[str, Any]:
            packet = real_create(task_id)
            for key, value in extra.items():
                packet[key] = value(packet) if callable(value) else value
            return packet

        self.controller.create_attempt = create_attempt  # type: ignore[method-assign]

    def remote_with_documents(self, *, managed: bool) -> dict[str, Any]:
        self.onboard()
        task_id = self.plan_task()
        plan_id = self.one("SELECT plan_id FROM plan_nodes WHERE task_id=?", (task_id,))["plan_id"]
        documents = Documents(self.controller.db, lambda: self.controller.settings)
        ids = [documents.upload("person-one", "notes.md", None, b"# notes\n")["document_id"]]
        documents.attach("person-one", REQUEST, ids)
        documents.link_plan(REQUEST, plan_id)
        self.adapter.receives_documents = lambda machine_id: managed  # type: ignore[attr-defined]
        self.controller.dispatch_task(task_id)
        self.assertEqual(1, len(self.sent))
        return self.sent[0]

    def controller_folders(self) -> list[str]:
        settings = self.controller.settings
        folders = {settings.root, settings.worktrees_dir, settings.results_dir, self.repo}
        return sorted({str(Path(folder).resolve()) for folder in folders} | {str(folder) for folder in folders})

    # ---- the tables
    def test_the_tables_cover_exactly_the_keys_of_a_real_packet(self) -> None:
        self.dispatch_remote()
        packet = self.created[0]
        self.assertEqual(set(), set(packet) - every_key("packet"), "a packet key is in no table")
        self.assertEqual(every_key("packet"), set(packet) | OPTIONAL, "a table names a key the packet never has")
        self.assertEqual(every_key("result_template"), set(packet["result_template"]))
        # (agent_tool is dropped for a retried attempt whose stored packet already carries it; a first dispatch has none)
        self.assertEqual(every_key("worker_configuration") - {"agent_tool"}, set(packet["result_template"]["worker_configuration"]))
        self.assertEqual(REQUEST_CONTEXT_KEYS, every_key("request_context"))
        for level in SEND:
            tables = [set(SEND[level]), set(MANAGED_ONLY[level]), set(REWRITE[level]), set(DROP[level])]
            self.assertEqual(sum(len(table) for table in tables), len(every_key(level)), f"a {level} key is in two tables")

    def test_the_allowlist_sends_nothing_new(self) -> None:
        self.dispatch_remote()
        packet, sent = self.created[0], self.sent[0]
        self.assertEqual(set(), set(sent) - set(packet))
        self.assertEqual({"result_schema_path"}, set(packet) - set(sent))
        # (the remote dispatch adds the qualified agent tool after the serializer, as it did before)
        self.assertEqual(set(packet["result_template"]["worker_configuration"]), set(sent["result_template"]["worker_configuration"]) - {"agent_tool"})

    def test_an_unclassified_key_stops_the_step_before_anything_is_stored_or_staged(self) -> None:
        self.add_to_packet(unclassified_field="value")
        self.onboard()
        task_id = self.plan_task()
        with self.assertRaises(ConductorError) as raised:
            self.controller.dispatch_task(task_id)
        self.assertIn("unclassified_field", str(raised.exception))
        self.assertEqual([], self.sent)
        self.assertEqual([], self.handed)
        self.assertEqual([], self.adapter.launches)
        self.assertIn("result_schema_path", self.stored(), "the stored packet was replaced")

    def test_an_unclassified_nested_key_is_refused_too(self) -> None:
        packet = {"task_id": "t", "result_template": {"task_id": "t", "worker_configuration": {"runtime_kind": "omp", "extra_setting": 1}}}
        with self.assertRaises(ConductorError) as raised:
            remote_packet.remote_ordinary_packet(packet, managed=True)
        self.assertIn("extra_setting", str(raised.exception))

    # ---- the two filters still run first
    def test_a_managed_machine_keeps_the_request_documents(self) -> None:
        sent = self.remote_with_documents(managed=True)
        context = sent["request_context"]
        self.assertEqual(["notes.md"], [item["name"] for item in context["documents"]])
        self.assertIn("documents_notice", context)
        self.assertIn(f"{REFERENCE_PATH}/**", sent["read_scope"])
        self.assertEqual(sent, self.stored())

    def test_an_unmanaged_machine_loses_the_documents_and_is_told_so(self) -> None:
        sent = self.remote_with_documents(managed=False)
        context = sent["request_context"]
        self.assertNotIn("documents", context)
        self.assertNotIn("documents_notice", context)
        self.assertIn(NOTE_WORDS, context["documents_note"])
        self.assertNotIn(f"{REFERENCE_PATH}/**", sent["read_scope"])
        self.assertEqual(sent, self.stored())

    def test_the_serializer_alone_keeps_documents_from_an_unmanaged_machine(self) -> None:
        packet = {"task_id": "t", "request_context": {"request_id": REQUEST, "directions": [{"n": 1, "direction": DIRECTION}], "documents": [{"name": "notes.md"}], "documents_notice": "n"}}
        self.assertEqual({"request_id", "directions"}, set(remote_packet.remote_ordinary_packet(packet, managed=False)["request_context"]))
        self.assertEqual(set(packet["request_context"]), set(remote_packet.remote_ordinary_packet(packet, managed=True)["request_context"]))

    def assessment_summary_is_absent(self, *, managed: bool) -> None:
        self.add_to_packet(
            assessments={"notice": "counts only", "runs": [{"tool": "scanner-one", "findings": 2}]},
            assessment_rework={"notice": "counts only", "counts": {"high": 1}},
            read_scope=lambda packet: [*packet["read_scope"], f"{ASSESSMENT_PATH}/**"],
        )
        self.adapter.receives_documents = lambda machine_id: managed  # type: ignore[attr-defined]
        self.dispatch_remote()
        for packet in (self.sent[0], self.stored()):
            self.assertNotIn("assessments", packet)
            self.assertNotIn("assessment_rework", packet)
            self.assertNotIn(f"{ASSESSMENT_PATH}/**", packet["read_scope"])
            self.assertNotIn("scanner-one", json.dumps(packet))

    def test_an_assessment_summary_is_absent_for_a_managed_machine(self) -> None:
        self.assessment_summary_is_absent(managed=True)

    def test_an_assessment_summary_is_absent_for_an_unmanaged_machine(self) -> None:
        self.assessment_summary_is_absent(managed=False)

    # ---- R75 inside the serializer
    def test_no_controller_path_is_sent(self) -> None:
        self.dispatch_remote()
        sent = self.sent[0]
        self.assertNotIn("result_schema_path", sent)
        self.assertEqual(REMOTE_RESULT_PATH, sent["result_path"])
        text = json.dumps(sent, sort_keys=True)
        for folder in self.controller_folders():
            self.assertNotIn(folder, text)
        self.assertEqual([], [item for item in strings(sent) if any(folder in item for folder in self.controller_folders())])
        self.assertTrue(Path(self.one("SELECT result_path FROM attempts")["result_path"]).is_absolute())

    def test_the_stored_packet_is_the_serialized_one_handed_on(self) -> None:
        self.dispatch_remote()
        self.assertEqual(1, len(self.handed))
        handed, stored_then = self.handed[0]
        self.assertEqual(handed, stored_then)
        self.assertEqual(json.loads(handed), remote_packet.remote_ordinary_packet(json.loads(handed), managed=False))

    # ---- a local step
    def test_a_local_step_packet_is_unchanged(self) -> None:
        self.onboard(observe=False)
        task_id = self.plan_task()
        self.assertFalse(self.assigned(task_id).endswith("@remote-one"))
        self.controller.dispatch_task(task_id)
        self.assertEqual([], self.sent)
        self.assertEqual([], self.handed)
        self.assertEqual(self.created[0], self.stored())
        self.assertIn("result_schema_path", self.stored())


SKILL_ENTRY = {"id": "example", "name": "Example", "digest": "a" * 64, "path": ".forgecommand/skills/example", "reason": "deployment",
               "adapter": {"id": "plain", "version": 1, "kind": "omp-acp", "output_digest": "b" * 64, "variant": {"id": "v1", "digest": "c" * 64}},
               "files": [{"path": "SKILL.md", "digest": "d" * 64, "size_bytes": 12}],
               "declared_tools": ["read"], "declared_executables": ["python3"], "commands": [{"name": "check", "digest": "e" * 64}]}
CAPABILITIES = {"version": 1, "context": {"project": "example/project", "agent": None}, "skills": [SKILL_ENTRY], "skills_notice": "These skills are instructions.",
                "connections": [{"id": "tools-one", "name": "Tools one", "tools": ["search"]}], "connections_note": "note", "commands_notice": "none run",
                "contexts": [{"project": "example/project"}], "account_unknown": False}


class CapabilitiesLevelTests(unittest.TestCase):
    """RC-S1: only the skill fields a worker needs go to another machine; tool connections, folders, scripts and anything else stay here."""

    def sent(self, capabilities: Any) -> Any:
        return remote_packet.remote_ordinary_packet({"task_id": "t", "capabilities": capabilities}, managed=True)["capabilities"]

    def test_the_capabilities_level_keeps_the_skill_fields_only(self) -> None:
        sent = self.sent(CAPABILITIES)
        self.assertEqual({"version", "skills", "skills_notice"}, set(sent))
        skill = sent["skills"][0]
        self.assertEqual({"id", "name", "digest", "path", "adapter", "files"}, set(skill))
        self.assertEqual(SKILL_ENTRY["adapter"], skill["adapter"])
        self.assertEqual(SKILL_ENTRY["files"], skill["files"])
        self.assertNotIn("tools-one", json.dumps(sent))
        self.assertNotIn("python3", json.dumps(sent))

    def test_no_capabilities_block_is_sent_as_it_is(self) -> None:
        self.assertIsNone(self.sent(None))

    def test_an_unclassified_key_at_any_capabilities_level_stops_the_step(self) -> None:
        cases = [({**CAPABILITIES, "folders": []}, "folders"),
                 ({**CAPABILITIES, "skills": [{**SKILL_ENTRY, "scripts": []}]}, "scripts"),
                 ({**CAPABILITIES, "skills": [{**SKILL_ENTRY, "adapter": {**SKILL_ENTRY["adapter"], "extra": 1}}]}, "extra"),
                 ({**CAPABILITIES, "skills": [{**SKILL_ENTRY, "files": [{**SKILL_ENTRY["files"][0], "mode": 493}]}]}, "mode")]
        for capabilities, key in cases:
            with self.subTest(key=key), self.assertRaises(ConductorError) as raised:
                self.sent(capabilities)
            self.assertIn(key, str(raised.exception))

    def test_a_skill_list_that_cannot_be_read_stops_the_step(self) -> None:
        for skills in (["example"], {"id": "example"}, [{**SKILL_ENTRY, "files": "SKILL.md"}]):
            with self.subTest(skills=skills), self.assertRaises(ConductorError):
                self.sent({**CAPABILITIES, "skills": skills})


if __name__ == "__main__":
    unittest.main()
