"""a services entry may name its Docker container; the reported state carries the container's restart count and OOM flag (unknown values are left out, never 0)."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

from forgecommand.worker.services import ServiceEntry, ServicesError, load_services, read_unit_state
from forgecommand.worker_protocol import _schema
from tests.ssh_world import write_services_file

ENTRY = {"name": "model-a", "unit": "model-a.service", "scope": "system", "endpoint": "local-model"}
SHOW = "ActiveState=active\nMainPID=42\nActiveEnterTimestamp=Mon 2026-01-05 10:00:00 UTC\nNRestarts=1\n"


def fake_run(inspect_stdout: str | None = None, *, code: int = 0, raises: BaseException | None = None):
    calls: list[list[str]] = []

    def run(argv, **kwargs):
        calls.append(list(argv))
        if argv[0].endswith("systemctl"):
            return subprocess.CompletedProcess(argv, 0, SHOW, "")
        if raises is not None:
            raise raises
        return subprocess.CompletedProcess(argv, code, inspect_stdout or "", "")
    run.calls = calls  # type: ignore[attr-defined]
    return run


def inspect_json(**state) -> str:
    return json.dumps([{"RestartCount": state.pop("RestartCount", 3), "State": {"OOMKilled": state.pop("OOMKilled", True)}}])


class LoadTests(unittest.TestCase):
    def load(self, *items: dict):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            return load_services(write_services_file(root / "etc", list(items)), owner_uid=os.getuid(), anchor=root)

    def test_entries_with_and_without_a_container_load(self) -> None:
        loaded = self.load(ENTRY, {**ENTRY, "name": "model-b", "unit": "model-b.service", "container": "example-ctr_1.x"})
        self.assertIsNone(loaded[0].container)
        self.assertEqual("example-ctr_1.x", loaded[1].container)

    def test_bad_container_names_and_extra_keys_are_refused(self) -> None:
        for bad in ("-x", "", "a b", "a/b", "a" * 129, 5, None):
            with self.assertRaises(ServicesError, msg=repr(bad)):
                self.load({**ENTRY, "container": bad})
        with self.assertRaises(ServicesError):
            self.load({**ENTRY, "container": "ok", "extra": 1})

    def test_public_carries_the_container_only_when_set(self) -> None:
        self.assertEqual(ENTRY, ServiceEntry(**ENTRY).public())
        self.assertEqual({**ENTRY, "container": "c1"}, ServiceEntry(**ENTRY, container="c1").public())


class StateTests(unittest.TestCase):
    entry = ServiceEntry(**ENTRY, container="c1")

    def state(self, run, docker="/usr/bin/docker"):
        return read_unit_state(self.entry, systemctl="/usr/bin/systemctl", run=run, docker=docker)

    def test_no_container_adds_nothing_and_asks_docker_nothing(self) -> None:
        run = fake_run()
        self.assertNotIn("container", read_unit_state(ServiceEntry(**ENTRY), systemctl="/usr/bin/systemctl", run=run))
        self.assertEqual(1, len(run.calls))

    def test_restart_count_and_oom_flag_are_reported(self) -> None:
        run = fake_run(inspect_json())
        self.assertEqual({"name": "c1", "restart_count": 3, "oom_killed": True}, self.state(run)["container"])
        self.assertEqual(["/usr/bin/docker", "inspect", "--type", "container", "--", "c1"], run.calls[-1])

    def test_unreadable_answers_leave_only_the_name(self) -> None:
        cases = {
            "non-zero": fake_run(inspect_json(), code=1),
            "not json": fake_run("nope"),
            "two objects": fake_run(json.dumps([{"RestartCount": 1, "State": {"OOMKilled": False}}] * 2)),
            "empty list": fake_run("[]"),
            "oserror": fake_run(raises=OSError("x")),
        }
        for label, run in cases.items():
            self.assertEqual({"name": "c1"}, self.state(run)["container"], label)

    def test_wrong_typed_values_are_left_out(self) -> None:
        for body, expected in (
            ([{"RestartCount": True, "State": {"OOMKilled": "no"}}], {"name": "c1"}),
            ([{"RestartCount": -1, "State": {}}], {"name": "c1"}),
            ([{"RestartCount": 2**31, "State": {"OOMKilled": False}}], {"name": "c1", "oom_killed": False}),
            ([{"State": {"OOMKilled": False}}], {"name": "c1", "oom_killed": False}),
        ):
            self.assertEqual(expected, self.state(fake_run(json.dumps(body)))["container"], body)

    def test_a_reported_state_validates_against_the_schema(self) -> None:
        validator = Draft202012Validator({"$ref": "#/$defs/serviceState", "$defs": _schema()["$defs"]})
        for run in (fake_run(inspect_json()), fake_run("nope")):
            validator.validate({**self.entry.public(), **self.state(run)})
        validator.validate({**ENTRY, **read_unit_state(ServiceEntry(**ENTRY), systemctl="/usr/bin/systemctl", run=fake_run())})
        with self.assertRaises(Exception):
            validator.validate({**ENTRY, "active": "active", "container": {"restart_count": 1}})

    def test_an_unreadable_unit_still_reports_the_container_as_an_object(self) -> None:
        from forgecommand.worker.services import ServiceRunner

        def broken(entry: ServiceEntry) -> dict:
            raise OSError("unreadable")
        with tempfile.TemporaryDirectory() as folder:
            runner = ServiceRunner((self.entry,), Path(folder) / "state.json", reader=broken)
            [state] = runner.states()
        self.assertEqual(state["container"], {"name": self.entry.container})
        Draft202012Validator({"$ref": "#/$defs/serviceState", "$defs": _schema()["$defs"]}).validate(state)


if __name__ == "__main__":
    unittest.main()
