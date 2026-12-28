"""M2-FIRSTDAY: the first-day command line journey (run refusals, backups keep the execution policy, placeholders fixed by the guided command)."""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from forgecommand import backups, operator_commands as oc, render
from forgecommand.beta_execution_policy import BetaExecutionPolicy
from forgecommand.errors import ConductorError, ConfigurationError
from forgecommand.run import registered_repository
from tests import fast_fixtures
from tests import test_fc_nofile_nf3a_setting as nf3a
from tests import test_operations as ops
from tests import test_setup_wizard_fleet as twf

REPO_ROOT = Path(__file__).resolve().parents[1]


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def fake_controller(checkouts: dict[str, Path]) -> SimpleNamespace:
    def get(name: str):
        raise ConfigurationError(f"unknown repository {name}")
    repos = {name: SimpleNamespace(local_checkout=path) for name, path in checkouts.items()}
    return SimpleNamespace(registry=SimpleNamespace(repositories=repos, get=get))


class RunRepositoryRefusals(unittest.TestCase):
    """CLI-05"""

    def refusal(self, checkouts: dict[str, Path], **kwargs) -> str:
        with self.assertRaises(ConductorError) as caught:
            registered_repository(fake_controller(checkouts), **kwargs)
        return str(caught.exception)

    def test_no_repository_registered_names_repo_add(self) -> None:
        text = self.refusal({}, cwd="/tmp", override=None)
        self.assertIn("No repository is registered", text)
        self.assertIn("forgecommand repo add", text)

    def test_an_unknown_name_is_named_and_points_to_repo_list(self) -> None:
        text = self.refusal({"a": Path("/srv/a")}, cwd="/tmp", override="nope")
        self.assertIn("'nope'", text)
        self.assertIn("forgecommand repo list", text)

    def test_a_folder_outside_every_repository_suggests_repo(self) -> None:
        text = self.refusal({"a": Path("/srv/a")}, cwd="/tmp", override=None)
        self.assertIn("--repo", text)
        self.assertIn("forgecommand repo list", text)


class RunWhileServiceRuns(unittest.TestCase):
    """HO-RUN-03: the refusal names the working alternative."""

    def test_the_busy_refusal_for_run_names_the_service_and_the_work_page(self) -> None:
        import contextlib
        import io
        from unittest import mock
        from forgecommand import cli
        from forgecommand.controller_lock import ControllerLockHeld
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        fast_fixtures.copy_config(REPO_ROOT / "config", root / "config")
        error = ControllerLockHeld.__new__(ControllerLockHeld)
        error.owner = {"pid": 4242, "purpose": "serve"}
        output = io.StringIO()
        with mock.patch("forgecommand.controller_lock.acquire_controller_lock", side_effect=error), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = cli.main(["--root", str(root), "run", "say hello", "--repo", "example/forgecommand"])
        text = output.getvalue()
        self.assertNotEqual(0, code, text)
        self.assertIn("systemctl --user stop forgecommand-workstation.service", text)
        self.assertIn("Work page", text)


class BackupKeepsExecutionPolicy(ops.OperationsWorld):
    """HO-RUN-09"""

    def test_a_backup_and_restore_round_trip_keeps_the_execution_policy(self) -> None:
        profiles = self.root / "config" / "deployment-profiles"
        profiles.mkdir(parents=True, exist_ok=True)
        (profiles / "beta-2.0-local.json").write_text('{"keep": "me"}\n')
        result = backups.create_backup(self.settings(), include_config=True)
        manifest = json.loads((Path(result["backup"]) / "manifest.json").read_text())
        self.assertIn("config/deployment-profiles/beta-2.0-local.json", [item["path"] for item in manifest["files"]])
        target = Path(self.temp.name) / "restored"
        plan = backups.restore_plan(result["backup"], target, local_root=self.root)
        backups.restore_apply(result["backup"], target, confirm=plan["plan_digest"], local_root=self.root)
        self.assertEqual('{"keep": "me"}\n', (target / "config" / "deployment-profiles" / "beta-2.0-local.json").read_text())

    def test_b_a_file_or_folder_added_to_the_profile_folder_after_the_backup_is_refused(self) -> None:
        """Batch 3 merge (M7 restore proof + HO-RUN-09): the profile subfolder is checked against the manifest like every other config file."""
        profiles = self.root / "config" / "deployment-profiles"
        profiles.mkdir(parents=True, exist_ok=True)
        (profiles / "beta-2.0-local.json").write_text('{"keep": "me"}\n')
        for planted in ("deployment-profiles/extra.json", "unlisted/extra.json"):
            with self.subTest(planted=planted):
                result = backups.create_backup(self.settings(), include_config=True)
                target = Path(self.temp.name) / f"restored-{planted.split('/')[0]}"
                plan = backups.restore_plan(result["backup"], target, local_root=self.root)
                extra = Path(result["backup"]) / "config" / planted
                extra.parent.mkdir(exist_ok=True)
                extra.write_text("{}\n")
                with self.assertRaises(ConfigurationError) as refused:
                    backups.restore_apply(result["backup"], target, confirm=plan["plan_digest"], local_root=self.root)
                self.assertRegex(str(refused.exception), "holds unlisted files|configuration folder changed")
                self.assertFalse((target / "config").exists())


class PolicyFallback(unittest.TestCase):
    def test_a_root_without_the_policy_file_uses_the_packaged_policy(self) -> None:
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        policy = BetaExecutionPolicy.from_root(root)
        self.assertEqual("beta-2.0-current-stack", policy.policy_id)

    def test_a_malformed_file_still_refuses_without_the_old_release_name(self) -> None:
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        path = root / "config" / "deployment-profiles"
        path.mkdir(parents=True)
        (path / "beta-2.0-local.json").write_text("{not json")
        with self.assertRaises(ConfigurationError) as caught:
            BetaExecutionPolicy.from_root(root)
        self.assertNotIn("Beta 2.0", str(caught.exception))
        self.assertIn("beta-2.0-local.json", str(caught.exception))


class PlaceholderFixedByTheGuidedCommand(nf3a.World):
    """HO-CLI-01"""

    def setUp(self) -> None:
        super().setUp()
        body = self.body()
        body["omp_executable"] = "/absolute/path/CHANGE_ME/omp"
        body["omp_configuration_root"] = "/absolute/path/CHANGE_ME/omp-config"
        self.write(body)
        self.tool = shutil.which("true") or "/bin/true"
        self.folder = self.root / "agent-config"
        self.folder.mkdir()

    def set_key(self, key: str, value: str) -> None:
        status, plan = self.run_cli("setup", "setting", key, "--set", value)
        self.assertEqual(4, status, plan)
        status, done = self.run_cli("setup", "setting", key, "--set", value, "--confirm", plan["digest"])
        self.assertEqual(0, status, done)

    def test_both_placeholders_are_set_with_the_guided_command(self) -> None:
        self.set_key("omp_executable", self.tool)
        self.set_key("omp_configuration_root", str(self.folder))
        body = self.body()
        self.assertEqual(self.tool, body["omp_executable"])
        self.assertEqual(str(self.folder), body["omp_configuration_root"])

    def test_the_refusals_never_tell_a_person_to_edit_the_file(self) -> None:
        from forgecommand.config import Settings
        with self.assertRaises(ConfigurationError) as caught:
            Settings.from_root(self.root)
        self.assertNotIn("edit config", str(caught.exception))
        self.assertIn("forgecommand setup setting omp_executable", str(caught.exception))
        _status, repair = self.run_cli("setup", "setting", "repair")
        self.assertNotIn("edit config", json.dumps(repair))
        self.assertIn("setup setting omp_executable", json.dumps(repair))


class SuggestedQualificationCommand(unittest.TestCase):
    """HO-RUN-05"""

    def test_no_invented_unit_name_and_the_container_and_telemetry_routes_are_named(self) -> None:
        command, note = oc.service_unit_argument(None, "model-server-1")
        self.assertNotIn("model-server-model-server-1", command)
        self.assertIn("setup endpoint telemetry", note)
        self.assertIn("--container", note)


class CapabilitiesAreHonest(unittest.TestCase):
    """HO-RUN-04"""

    def test_a_gated_capability_is_not_reported_as_able_to_take_work(self) -> None:
        row = {"capability_id": "omp-acp:a", "availability": "AVAILABLE", "dispatchable": 1, "slot_count": 1, "current_load": 0,
               "model_identity": "m", "observed_at": "2026-01-01T00:00:00+00:00", "work_gate": "no active Fleet and no valid qualification yet"}
        text = render.render(("capabilities",), [row])
        todo = [text]
        self.assertNotIn("can take work", text.replace("cannot take work", ""))
        self.assertIn("no active Fleet", text)
        self.assertTrue(any("forgecommand qualification run" in item for item in todo or []))


class QualifyNeedsARepository(twf.FleetWorld):
    """HO-RUN-02"""

    def test_the_refusal_names_the_next_command(self) -> None:
        self.declare_endpoint()
        self.import_fleet()
        code, data, words = self.command("qualification", "run", "--endpoint", "local-1", "--fleet-id", "fleet-1", "--service-unit", "scratch-model.service",
                                         "--actor", "tester", "--reason", "scratch")
        self.assertEqual("NO_POLICY_PROFILE", data["error"]["code"], words)
        self.assertIn("forgecommand repo add", words)

    def test_the_guide_gives_the_repository_before_qualifying(self) -> None:
        guide = (REPO_ROOT / "docs" / "guides" / "fleet-qualification.md").read_text()
        start = guide.index("A repository must be registered first")
        self.assertIn("repo add", guide[start:start + 600])


if __name__ == "__main__":
    unittest.main()
