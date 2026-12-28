"""A step packet sent to another machine names no path on the controller.

The dispatcher builds a real remote packet through the fake machine adapter.  Every string in the packet the adapter is handed, and in the stored
``attempts.task_packet_json``, is checked against the controller's root, its worktree folder and the project checkout.  A local step keeps both result fields.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator

from tests.test_machine_dispatch import MachineFixture, setUpModule  # noqa: F401  (setUpModule is picked up by unittest)


def strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from strings(item)


class RemotePacketPathTests(MachineFixture):
    def setUp(self) -> None:
        super().setUp()
        self.sent: list[dict[str, Any]] = []

        def prepare_inputs(machine_id: str, *, packet: Any, capability: Any) -> dict[str, Any]:
            self.sent.append(json.loads(json.dumps(dict(packet))))
            return {}

        self.adapter.prepare_inputs = prepare_inputs

    def controller_folders(self) -> list[str]:
        settings = self.controller.settings
        folders = {settings.root, settings.worktrees_dir, self.repo}
        return sorted({str(Path(folder).resolve()) for folder in folders} | {str(folder) for folder in folders})

    def leaks(self, packet: dict[str, Any]) -> list[str]:
        found = []
        for text in strings(packet):
            if any(folder in text for folder in self.controller_folders()):
                found.append(text)
        return found

    def stored_packet(self) -> dict[str, Any]:
        return json.loads(self.one("SELECT task_packet_json FROM attempts")["task_packet_json"])

    def test_the_packet_sent_to_another_machine_names_no_controller_path(self) -> None:
        self.dispatch_remote()
        self.assertEqual(1, len(self.adapter.launches))
        self.assertEqual(1, len(self.sent))
        sent, stored = self.sent[0], self.stored_packet()
        self.assertEqual([], self.leaks(sent), "the sent packet names a controller path")
        self.assertEqual([], self.leaks(stored), "the stored packet names a controller path")
        self.assertEqual(sent, stored, "the stored packet is the one the worker was given")
        self.assertNotIn("result_schema_path", sent)
        self.assertFalse(Path(sent["result_path"]).is_absolute())

    def test_the_controller_still_keeps_its_own_result_path(self) -> None:
        self.dispatch_remote()
        column = self.one("SELECT result_path FROM attempts")["result_path"]
        self.assertTrue(Path(column).is_absolute())
        self.assertTrue(column.startswith(str(self.controller.settings.root)))

    def test_a_local_step_keeps_both_result_fields(self) -> None:
        self.onboard(observe=False)
        task_id = self.plan_task()
        self.assertFalse(self.assigned(task_id).endswith("@remote-one"))
        self.controller.dispatch_task(task_id)
        self.assertEqual([], self.sent)
        stored = self.stored_packet()
        self.assertTrue(Path(stored["result_path"]).is_absolute())
        self.assertEqual(self.one("SELECT result_path FROM attempts")["result_path"], stored["result_path"])
        self.assertTrue(Path(stored["result_schema_path"]).is_absolute())


if __name__ == "__main__":
    import unittest
    unittest.main()
