import json
import tempfile
import unittest
from pathlib import Path

from forgecommand.packets import TASK_REQUIRED
from forgecommand.runtime.omp import RUNTIME_ADAPTER_ID, OMPRuntime, PaneLaunchFiles, missing_launch_items, parse_pane_launch_files

# Made-up names: the product ships no layout of its own; a pane install lists its files in controller.json (R21-PANE-NEUTRAL).
FILES = PaneLaunchFiles(
    configuration_files=("settings/first.yml", "settings/second.yml"),
    prompt_files=("notes/first.md", "notes/second.md"),
    extension_file="home/addons/state-report.ts",
    agent_folder="home",
)


def packet() -> dict:
    body = {name: "x" for name in TASK_REQUIRED}
    body.update(schema_version="1.0", runtime_limit=10, result_schema_path="/schema/result.json")
    for name in ("dependencies", "allowed_write_scope", "prohibited_actions", "acceptance_criteria", "required_checks"):
        body[name] = []
    return body


def make_files(root: Path, files: PaneLaunchFiles) -> None:
    for name in (*files.configuration_files, *files.prompt_files, files.extension_file):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text("x", encoding="utf-8")
    (root / files.agent_folder).mkdir(parents=True, exist_ok=True)


class OMPRuntimeTests(unittest.TestCase):
    def test_launch_arguments_come_from_the_configured_file_list(self):
        with tempfile.TemporaryDirectory() as directory:
            launch = OMPRuntime(executable="/opt/test/bin/omp", configuration_root="/config", launch_files=FILES).prepare(
                packet(), Path(directory) / "task.json", Path(directory) / "worktree"
            )
        self.assertEqual(launch.executable, "/opt/test/bin/omp")
        arguments = list(launch.arguments)
        self.assertEqual(["/config/settings/first.yml", "/config/settings/second.yml"], [arguments[i + 1] for i, item in enumerate(arguments) if item == "--config"])
        self.assertEqual(["/config/notes/first.md", "/config/notes/second.md"], [arguments[i + 1] for i, item in enumerate(arguments) if item == "--append-system-prompt"])
        self.assertIn("--no-extensions", launch.arguments)
        self.assertEqual(launch.arguments[launch.arguments.index("--extension") + 1], "/config/home/addons/state-report.ts")
        self.assertIn("/config/home", launch.environment.values())

    def test_the_prompt_keeps_its_rules_and_names_no_pane_tool(self):
        with tempfile.TemporaryDirectory() as directory:
            launch = OMPRuntime(executable="/opt/test/bin/omp", configuration_root="/config", launch_files=FILES).prepare(
                packet(), Path(directory) / "task.json", Path(directory) / "worktree"
            )
        for words in ("authorized task packet", "complete result in one temporary file", "verify every schema-required field",
                      "task_id, attempt_id, dispatch_id, and base_sha", "instead of applying repeated surgical edits",
                      "Start from result_template", "as few approval requests as practical",
                      "The worker's own lifecycle state is not task success."):
            self.assertIn(words, launch.prompt)
        pane_tool = RUNTIME_ADAPTER_ID.split("-")[0]      # (read from the adapter id, so this guard never spells the name it forbids)
        self.assertNotIn(pane_tool, launch.prompt.lower())
        self.assertNotIn(launch.prompt, launch.arguments)

    def test_without_a_list_the_prompt_and_packet_are_still_made_and_no_file_is_named(self):
        """The ACP path uses only the packet write and the prompt; a configuration with no pane list must keep working there."""
        with tempfile.TemporaryDirectory() as directory:
            launch = OMPRuntime(executable="/opt/test/bin/omp", configuration_root="/config").prepare(
                packet(), Path(directory) / "task.json", Path(directory) / "worktree"
            )
            self.assertTrue((Path(directory) / "task.json").is_file())
        self.assertIn("authorized task packet", launch.prompt)
        self.assertFalse(any(str(item).startswith("/config") for item in launch.arguments))
        self.assertNotIn("--config", launch.arguments)
        self.assertNotIn("--extension", launch.arguments)

    def test_every_unlisted_item_is_named(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = missing_launch_items(Path(directory), None)
            self.assertEqual(4, len(missing))
            for words in ("configuration files", "prompt files", "extension file", "agent folder"):
                self.assertTrue(any(words in item for item in missing), (words, missing))
            self.assertEqual(missing, OMPRuntime(executable="/x", configuration_root=directory).missing_launch_items())

    def test_every_listed_item_that_is_not_present_is_named(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            make_files(root, FILES)
            self.assertEqual([], missing_launch_items(root, FILES))
            (root / "settings" / "second.yml").unlink()
            (root / "notes" / "first.md").unlink()
            (root / "home" / "addons" / "state-report.ts").unlink()
            missing = missing_launch_items(root, FILES)
        self.assertEqual(3, len(missing))
        for name in ("settings/second.yml", "notes/first.md", "home/addons/state-report.ts"):
            self.assertTrue(any(name in item for item in missing), (name, missing))
        self.assertFalse(any("settings/first.yml" in item for item in missing))

    def test_a_partial_list_names_only_what_is_left_out(self):
        partial = parse_pane_launch_files({"configuration_files": ["settings/first.yml"]})
        with tempfile.TemporaryDirectory() as directory:
            make_files(Path(directory), FILES)
            missing = missing_launch_items(Path(directory), partial)
        self.assertEqual(3, len(missing))
        self.assertFalse(any("configuration" in item for item in missing))

    def test_the_shipped_example_is_accepted(self):
        root = Path(__file__).resolve().parents[1]
        example = json.loads((root / "examples" / "config" / "legacy-pane-runtime.json").read_text(encoding="utf-8"))
        self.assertEqual(FILES, parse_pane_launch_files(example["legacy_pane_runtime"]["launch_files"]))

    def test_the_list_shape_is_checked(self):
        self.assertEqual(FILES, parse_pane_launch_files({
            "configuration_files": ["settings/first.yml", "settings/second.yml"], "prompt_files": ["notes/first.md", "notes/second.md"],
            "extension_file": "home/addons/state-report.ts", "agent_folder": "home",
        }))
        self.assertEqual(PaneLaunchFiles(), parse_pane_launch_files({}))
        for bad in ([], {"other": "x"}, {"configuration_files": "settings/first.yml"}, {"configuration_files": [""]},
                    {"prompt_files": ["/elsewhere/first.md"]}, {"extension_file": "../outside.ts"}, {"agent_folder": 3},
                    {"configuration_files": ["a.yml"] * 9}):
            with self.assertRaises(ValueError, msg=bad):
                parse_pane_launch_files(bad)


if __name__ == "__main__":
    unittest.main()
