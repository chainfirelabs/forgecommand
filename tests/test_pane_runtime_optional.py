"""Stage 17b.1 (D-030): the pane-based runtime is an optional legacy adapter, off by default.

Off: nothing about it is constructed, called or mentioned (not in capability refresh, health, status or the doctor), the pane transport is refused with a plain message, and the history it
left (columns such as ``herdr_pane_id``) stays readable.  On: behaviour is what it was.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

from forgecommand import cli, doctor
from forgecommand.config import Settings
from forgecommand.controller import Controller
from forgecommand.errors import ConfigurationError
from tests import fast_fixtures

REPOSITORY = "example/forgecommand"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class PaneWorld(unittest.TestCase):
    PANE = False

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "controller"
        source = Path(__file__).resolve().parents[1] / "config"
        if self.PANE:
            fast_fixtures.copy_config(source, self.root / "config")
        else:
            shutil.copytree(source, self.root / "config")                  # the shipped configuration (plus the example model and project): it does not mention the pane runtime at all
            fast_fixtures.overlay_example_config(self.root / "config")
        repo = Path(self.temp.name) / "repo"
        fast_fixtures.make_repository(repo)
        registry_path = self.root / "config" / "repositories.json"
        registry = json.loads(registry_path.read_text())
        registry["repositories"][REPOSITORY]["local_checkout"] = str(repo)
        registry_path.write_text(json.dumps(registry))

    def mentions(self, text: str) -> bool:
        """Whether text names the pane runtime.  The temporary directory a test runs in may itself contain the word (a TMPDIR chosen by the machine), so its path is taken out first."""
        scrubbed = text.replace(self.temp.name, "").replace(tempfile.gettempdir(), "")
        return "herdr" in scrubbed.lower()

    def cli(self, *args: str) -> tuple[int, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["--root", str(self.root), *args])
        return code, out.getvalue() + err.getvalue()


class OffByDefaultTests(PaneWorld):
    def test_the_shipped_configuration_does_not_enable_it_or_name_a_session(self) -> None:
        body = json.loads((self.root / "config" / "controller.json").read_text())
        self.assertNotIn("legacy_pane_runtime", body)
        self.assertNotIn("herdr_session", body)
        settings = Settings.from_root(self.root)
        self.assertEqual((False, None), (settings.legacy_pane_runtime_enabled, settings.herdr_session))

    def test_nothing_is_constructed_or_called(self) -> None:
        guard = Mock(side_effect=AssertionError("the pane runtime must not be constructed while it is off"))
        with patch("forgecommand.controller.HerdrRuntime", guard), patch("forgecommand.doctor.HerdrRuntime", guard), patch("forgecommand.beta_bridges.HerdrRuntime", guard):
            controller = Controller.from_root(self.root)
            self.assertIsNone(controller.herdr)
            self.assertFalse(controller.pane_runtime_healthy())
            controller.refresh_capabilities()
            report = doctor.run_doctor(controller)
        guard.assert_not_called()
        self.assertNotIn("runtime.herdr", [check["check_id"] for check in report["checks"]])
        self.assertFalse(self.mentions(json.dumps([{key: value for key, value in check.items() if key != "evidence"} for check in report["checks"]])))

    def test_the_capability_evidence_does_not_mention_it(self) -> None:
        controller = Controller.from_root(self.root)
        controller.refresh_capabilities()
        evidence = " ".join(str(row["evidence_json"]) for row in controller.db.query("SELECT evidence_json FROM worker_capabilities"))
        self.assertFalse(self.mentions(evidence))

    def test_the_doctor_text_and_status_do_not_mention_it(self) -> None:
        controller = Controller.from_root(self.root)
        text = doctor.format_doctor(doctor.run_doctor(controller))
        self.assertFalse(self.mentions(text))
        controller.db.close() if hasattr(controller.db, "close") else None
        code, out = self.cli("--json", "status")
        self.assertEqual(0, code, out)
        self.assertFalse(self.mentions(out))

    def test_the_pane_transport_is_refused_with_a_plain_message_and_how_to_turn_it_on(self) -> None:
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        body["omp_execution"] = {"schema_version": "1.0", "transport": "herdr-tui", "protocol_version": 1, "sandbox": "bubblewrap", "command_policy": "beta-2.0-v1"}
        path.write_text(json.dumps(body))
        with self.assertRaises(ConfigurationError) as raised:
            Settings.from_root(self.root)
        self.assertIn("optional pane-based runtime, which is off", str(raised.exception))
        self.assertIn("legacy_pane_runtime", str(raised.exception))

    def test_history_it_left_stays_readable(self) -> None:
        controller = Controller.from_root(self.root)
        columns = {row["name"] for row in controller.db.query("PRAGMA table_info(workers)")}
        self.assertLessEqual({"herdr_pane_id", "herdr_workspace_id"}, columns)             # the stored history keeps its names
        self.assertEqual([], controller.db.query("SELECT worker_id,herdr_pane_id,herdr_workspace_id FROM workers"))

    def test_a_worker_that_lived_in_a_pane_is_reported_missing_not_crashed_on_recovery(self) -> None:
        controller = Controller.from_root(self.root)
        with controller.db.transaction() as connection:
            connection.execute("INSERT INTO workers(worker_id,runtime_kind,model_identity,configuration_json,state,herdr_workspace_id,herdr_pane_id,created_at,machine_id) VALUES('legacy-1','omp','m','{}','RUNNING','w1','p1','t','local')")
        outcome = controller.recover()
        self.assertIn("legacy-1", json.dumps(outcome, default=str))


class OnTests(PaneWorld):
    PANE = True

    def test_when_enabled_the_runtime_is_built_with_the_named_session_and_the_doctor_checks_it(self) -> None:
        fake = Mock()
        fake.health.return_value = {"healthy": False, "reason": "test offline"}
        with patch("forgecommand.controller.HerdrRuntime", return_value=fake) as made, patch("forgecommand.doctor.HerdrRuntime", return_value=fake):
            controller = Controller.from_root(self.root)
            self.assertIs(fake, controller.herdr)
            made.assert_called_with("test-session")
            self.assertTrue(any(item["check_id"] == "runtime.herdr" for item in doctor.run_doctor(controller)["checks"]))
        self.assertTrue(Settings.from_root(self.root).legacy_pane_runtime_enabled)


class PaneLaunchFileTests(PaneWorld):
    """R21-PANE-NEUTRAL: the pane runtime's launch files come from its own block in controller.json. A missing item never stops the controller
    loading; it is refused by name at pane dispatch (before an attempt exists) and named by the doctor."""
    PANE = True

    def edit_pane_block(self, launch_files) -> None:
        path = self.root / "config" / "controller.json"
        body = json.loads(path.read_text())
        if launch_files is None:
            body["legacy_pane_runtime"].pop("launch_files", None)
        else:
            body["legacy_pane_runtime"]["launch_files"] = launch_files
        path.write_text(json.dumps(body))

    def configuration_root(self) -> Path:
        return Settings.from_root(self.root).omp_configuration_root

    def test_a_configuration_without_the_list_still_loads_and_the_controller_starts(self) -> None:
        self.edit_pane_block(None)
        settings = Settings.from_root(self.root)
        self.assertTrue(settings.legacy_pane_runtime_enabled)
        self.assertIsNone(settings.legacy_pane_launch_files)
        Controller.from_root(self.root)

    def test_a_list_with_the_wrong_shape_is_refused_at_load(self) -> None:
        self.edit_pane_block({"configuration_files": "one.yml"})
        with self.assertRaises(ConfigurationError) as raised:
            Settings.from_root(self.root)
        self.assertIn("launch_files", str(raised.exception))

    def test_pane_dispatch_is_refused_before_an_attempt_naming_every_missing_item(self) -> None:
        self.edit_pane_block({"configuration_files": ["kept/one.yml", "kept/gone.yml"], "extension_file": "kept/absent.ts"})
        (self.configuration_root() / "kept").mkdir(parents=True, exist_ok=True)
        (self.configuration_root() / "kept" / "one.yml").write_text("x")
        controller = Controller.from_root(self.root)
        controller.settings = replace(controller.settings, omp_execution_transport="herdr-tui")
        controller.herdr.health = lambda: {"healthy": True}
        controller.add_task(task_id="P", repository_id=REPOSITORY, objective="edit", risk_class="LOW")
        controller.refresh_ready()
        with self.assertRaises(Exception) as raised:
            controller.dispatch_task("P")
        message = str(raised.exception)
        for words in ("kept/gone.yml", "kept/absent.ts", "prompt files", "agent folder"):
            self.assertIn(words, message)
        self.assertNotIn("kept/one.yml", message)
        self.assertEqual([], controller.db.query("SELECT attempt_id FROM attempts WHERE task_id='P'"))

    def test_the_doctor_names_every_missing_item_and_is_healthy_when_all_are_there(self) -> None:
        self.edit_pane_block(None)
        fake = Mock()
        fake.health.return_value = {"healthy": False, "reason": "test offline"}
        with patch("forgecommand.controller.HerdrRuntime", return_value=fake), patch("forgecommand.doctor.HerdrRuntime", return_value=fake):
            checks = {item["check_id"]: item for item in doctor.run_doctor(Controller.from_root(self.root))["checks"]}
        check = checks["runtime.pane_launch_files"]
        self.assertEqual("BLOCKED", check["status"])
        for words in ("configuration files", "prompt files", "extension file", "agent folder"):
            self.assertIn(words, check["reason"])
        self.assertIn("launch_files", check["remediation"])
        self.edit_pane_block(fast_fixtures.neutral_pane_launch_files(self.configuration_root()))
        with patch("forgecommand.controller.HerdrRuntime", return_value=fake), patch("forgecommand.doctor.HerdrRuntime", return_value=fake):
            checks = {item["check_id"]: item for item in doctor.run_doctor(Controller.from_root(self.root))["checks"]}
        self.assertEqual("HEALTHY", checks["runtime.pane_launch_files"]["status"])

    def test_a_reload_reads_the_new_list(self) -> None:
        self.edit_pane_block(None)
        controller = Controller.from_root(self.root)
        self.assertEqual(4, len(controller.omp.missing_launch_items()))
        self.edit_pane_block(fast_fixtures.neutral_pane_launch_files(self.configuration_root()))
        path = self.root / "config" / "controller.json"
        stat = path.stat()
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 5_000_000_000))
        fake = Mock()
        fake.health.return_value = {"healthy": False, "reason": "test offline"}
        with patch("forgecommand.controller.HerdrRuntime", return_value=fake):
            self.assertEqual([], controller.dispatch_ready())      # (the public scheduler entry reads the changed file first; the offline fake then stops it)
        self.assertEqual([], controller.omp.missing_launch_items())


if __name__ == "__main__":
    unittest.main()
