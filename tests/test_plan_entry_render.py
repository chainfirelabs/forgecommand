"""The plan text for ``setup endpoint add --plan`` shows the new entry's fields, and ``repo add --plan`` shows the repository entry once."""
from __future__ import annotations

import unittest

from forgecommand import render
from tests.test_setup_endpoint import World


class EndpointPlanText(World):
    def test_the_first_endpoint_plan_lists_the_entry_fields(self) -> None:
        status, plan = self.add("model-server-1", "http://127.0.0.1:8000/v1", "--plan")
        self.assertEqual(4, status, plan)
        text = render.render(("setup", "endpoint", "add"), plan)
        self.assertNotIn("(details in the log)", text)
        for row in ("Served model ID: example-model", "Context capacity: 65536", "Max output tokens: 8192", "Model roles:"):
            self.assertIn(row, text)


class RepoPlanText(unittest.TestCase):
    def test_the_repository_entry_is_printed_once(self) -> None:
        entry = {"local_checkout": "/work/example-repo", "default_branch": "main", "remote_url": "LOCAL_ONLY_PENDING_REVIEW"}
        plan = {"status": "PLAN", "repository_id": "example", "entry": entry, "before": {"repository_ids": []},
                "after": {"repository_ids": ["example"], "adds": {"example": entry}}, "inputs": {"repository_id": "example", "entry": entry}}
        text = render.render(("repo", "add"), plan)
        self.assertEqual(1, text.count("/work/example-repo"), text)
        self.assertIn("Repository: example", text)

    def test_a_local_only_entry_says_so_and_hides_the_inode_binding(self) -> None:
        entry = {"local_checkout": "/work/example-repo", "provider": "github", "remote_url": "LOCAL_ONLY_PENDING_REVIEW",
                 "checkout_binding": {"checkout_dev_ino": [64512, 37271753], "git_dir_dev_ino": [64512, 37271760], "git_config_sha256": "ab" * 32}}
        plan = {"status": "PLAN", "repository_id": "example", "entry": entry, "after": {"adds": {"example": entry}}, "inputs": {"entry": entry}}
        text = render.render(("repo", "add"), plan)
        self.assertNotIn("37271753", text)
        self.assertNotIn("dev ino", text.lower())
        self.assertNotIn("LOCAL_ONLY_PENDING_REVIEW", text)
        self.assertNotIn("Provider: github", text)
        self.assertIn("Provider: none (local only)", text)
        self.assertIn("Remote URL: none (local only)", text)
        self.assertEqual([64512, 37271753], plan["entry"]["checkout_binding"]["checkout_dev_ino"], "the result itself (and its JSON) is unchanged")


def _long(key: str) -> str:
    """A value well past the 300-character cut, distinct per key."""
    return f"/example/{key}/" + "segment/" * 60 + "end"


class SetupInspectPlanWholeText(unittest.TestCase):
    """A path, an address or a command that a person copies is printed whole by `setup inspect` and `setup plan`; prose and file bodies stay cut."""

    def assert_whole(self, text: str, keys: list[str]) -> None:
        for key in keys:
            self.assertIn(_long(key), text, key)

    def test_the_inspection_prints_its_paths_and_addresses_whole(self) -> None:
        keys = ["home", "xdg_config_home", "config_root", "state_root", "endpoint_file", "launcher_path", "unit_path", "omp_executable",
                "omp_configuration_root", "git_executable", "api_listen", "worker_listen"]
        inputs = {key: _long(key) for key in keys}
        inputs["repository_roots"] = [_long("repository_roots")]
        inputs["api_allow_origins"] = [_long("api_allow_origins")]
        payload = {"kind": "WorkstationSetupInspection", "inputs": inputs, "repositories": [{"path": _long("repository"), "head_ref": "main", "dirty": False}],
                   "endpoint": {"path": _long("endpoint"), "activation": "DEFERRED"}, "notification_backend": {"path": _long("notification"), "status": "AVAILABLE"},
                   "roots": {"config_root": {"path": _long("root")}}}
        text = render.render(("setup", "inspect"), {"object_id": "inspection-1", "payload": payload})
        self.assert_whole(text, [*keys, "repository_roots", "api_allow_origins", "repository", "endpoint", "notification", "root"])

    def test_the_plan_prints_its_mutation_and_evidence_paths_whole(self) -> None:
        mutation = {"action": "WRITE_FILE", "path": _long("mutation"), "sha256": "ab" * 32, "backup": _long("backup"), "index": 0, "content": "x " * 400}
        payload = {"kind": "WorkstationSetupPlan", "mode": "CLEAN", "mutations": [mutation], "journal_path": _long("journal_path"),
                   "apply_record_path": _long("apply_record_path"), "unchanged": [_long("unchanged")],
                   "inspection": {"payload": {"inputs": {"config_root": _long("config_root"), "unit_path": _long("unit_path")}}}}
        text = render.render(("setup", "plan"), {"object_id": "plan-1", "payload": payload})
        self.assert_whole(text, ["mutation", "backup", "journal_path", "apply_record_path", "unchanged", "config_root", "unit_path"])
        self.assertNotIn("x " * 400, text, "the file body is a preview and stays cut")

    def test_each_command_prints_its_own_name_whatever_the_payload_kind(self) -> None:
        for payload in ({}, {"kind": "SomethingElse"}, {"kind": "WorkstationSetupInspection"}):
            text = render.render(("setup", "plan"), {"object_id": "plan-1", "payload": payload})
            self.assertIn("forgecommand setup plan", text.splitlines()[0], payload)

    def test_the_inspection_keeps_its_name_when_the_payload_kind_is_a_plan(self) -> None:
        text = render.render(("setup", "inspect"), {"object_id": "inspection-1", "payload": {"kind": "WorkstationSetupPlan"}})
        self.assertIn("forgecommand setup inspect", text.splitlines()[0])


if __name__ == "__main__":
    unittest.main()
