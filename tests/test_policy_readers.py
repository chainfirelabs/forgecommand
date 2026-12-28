"""Stage 17b.3a (D-028, D-041): one accessor for the current policy, retry and capacity documents.

Every module that used to read ``config/policies.json``, ``config/retry-policy.json`` or ``config/capacity-policy.json`` directly now reads the controller's current version.  The test
below changes the version (the files stay exactly as they were) and checks each former reader sees the change; a source scan keeps a new direct reader from appearing.
"""
from __future__ import annotations

import io
import json
import re
import shutil
import subprocess
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from forgecommand import beta_bridges, doctor, fleet_requalify, model_change, operator_state, policy_store, qualification_run, upgrade
from forgecommand.cli import main
from forgecommand.config import Settings
from forgecommand.contracts import TaskBrief
from forgecommand.controller import Controller
from forgecommand.database import read_only_connection
from tests import fast_fixtures, policy_helpers
from tests.intent_world import REPOSITORY, IntentWorld

SOURCE = Path(__file__).resolve().parents[1] / "src" / "forgecommand"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def real_requirement(self):
    """What ``EffectivePolicy.qualification_requirement`` really answers (the shared test fixtures read every policy as not requiring qualified dispatch)."""
    return bool(self.flags.get("require_qualified_dispatch", False)), self.min_qualification_kind


class EveryFormerReaderSeesTheControllersVersionTests(IntentWorld):
    CLOUD_ALLOWED = False

    def setUp(self) -> None:
        super().setUp()
        patcher = patch("forgecommand.profiles.EffectivePolicy.qualification_requirement", real_requirement)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.prepare()

    def prepare(self) -> None:
        shutil.copytree(Path(__file__).resolve().parents[1] / "schemas", self.root / "schemas")
        self.settings = Settings.from_root(self.root)
        self.files = {name: (self.root / "config" / name).read_bytes() for name in ("policies.json", "retry-policy.json", "capacity-policy.json")}

    def change_every_document(self) -> None:
        """Version 2 of each document, none of the files touched: stricter qualification, automatic self-deployment allowed, a retry rule and a pool changed."""
        def policies(body):
            for profile in body["profiles"].values():
                profile["min_qualification_kind"] = "STANDARD"
                profile["require_qualified_dispatch"] = True
                profile["automatic_self_deployment"] = True
        policy_helpers.change_policies(self.db, policies)
        policy_helpers.change_retry(self.db, lambda body: body["rules"]["TIMEOUT"].update({"max_retries": 1, "delays_seconds": [30]}))
        policy_helpers.set_capacity(self.db, {"schema_version": "1.0", "kind": "CapacityPolicy", "policy_id": "changed-in-the-controller",
                                              "pools": [{"pool_id": "example-pool", "selector": {"global": ["all"]}, "group_by": [], "limit": 3, "unit": "slots", "on_unknown": "refuse"}]})

    def test_the_files_are_untouched_and_each_reader_sees_the_new_version(self) -> None:
        # before: the shipped values
        before_doctor = doctor.ReadOnlyDoctorContext(self.root).policy.version
        self.assertEqual("2026-09-12.1", before_doctor)
        self.assertIsNotNone(upgrade.automatic_deployment_refusal(self.settings))
        with read_only_connection(self.settings.database, expected_schema_version=policy_store_schema(), verify_integrity=False) as connection:
            self.assertEqual("QUICK", model_change._minimum_kind(connection, self.settings))
            self.assertEqual((True, "QUICK"), fleet_requalify._requirement(connection, self.settings))
        self.change_every_document()
        for name, content in self.files.items():
            self.assertEqual(content, (self.root / "config" / name).read_bytes(), f"{name} is not touched by a change")

        # the running controller object, with no restart
        self.assertEqual(("controller-2", "controller-2"), (self.controller.policy.version, self.controller.retry_policy.version))
        self.assertEqual(1, self.controller.retry_policy_body["rules"]["TIMEOUT"]["max_retries"])
        self.assertEqual("STANDARD", self.controller.policy_body["profiles"]["orchestrator_core"]["min_qualification_kind"])
        self.controller._sync_capacity_policy()
        self.assertEqual("changed-in-the-controller", self.controller.capacity_report()["policy"]["policy_id"])
        # a controller started afterwards
        reopened = Controller.from_root(self.root)
        self.assertEqual("controller-2", reopened.policy.version)
        self.assertEqual({"policies": 2, "retry": 2, "capacity": 2}, reopened.current_policy_versions())
        # the policy_profiles projection and the metadata
        self.assertEqual({"controller-2"}, {row[0] for row in self.db.query("SELECT DISTINCT version FROM policy_profiles")})
        self.assertEqual(("controller-2", "controller-2"), tuple(self.db.query("SELECT value FROM controller_metadata WHERE key=? ORDER BY key", (key,))[0][0] for key in ("policy_version", "retry_policy_version")))
        # PolicyEngine (and the retry policy) as the other modules build them
        self.assertEqual(("controller-2", "controller-2"), (policy_store.policy_engine(self.settings).version, policy_store.retry_policy(self.settings).version))
        # doctor
        self.assertEqual("controller-2", doctor.ReadOnlyDoctorContext(self.root).policy.version)
        # fleet requalification and model change
        with read_only_connection(self.settings.database, expected_schema_version=policy_store_schema(), verify_integrity=False) as connection:
            self.assertEqual("STANDARD", model_change._minimum_kind(connection, self.settings))
            self.assertEqual((True, "STANDARD"), fleet_requalify._requirement(connection, self.settings))
        # upgrade
        self.assertIsNone(upgrade.automatic_deployment_refusal(self.settings))
        # the throwaway world a qualification run builds from the live policies
        body, _relaxed = qualification_run._relaxed_policy(self.settings)
        self.assertEqual("controller-2", body["version"])
        # the operator view's qualification health reads the same document
        with patch("forgecommand.policy_store.live_policies_body", wraps=policy_store.live_policies_body) as spy, read_only_connection(
                self.settings.database, expected_schema_version=policy_store_schema(), verify_integrity=False) as connection:
            operator_state.healthy_summary(connection, self.settings, now=datetime.now(UTC))
        self.assertTrue(spy.called, "the operator view reads the policies through the accessor")
        self.assertEqual("controller-2", policy_store.live_policies_body(self.settings)["version"])

    def test_the_command_line_shows_both_documents_and_the_assignment(self) -> None:
        self.change_every_document()
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["--root", str(self.root), "--json", "policy", "show"])
        shown = json.loads(out.getvalue())
        self.assertEqual(0, code)
        self.assertEqual(("controller-2", 2, "controller", "controller-2", 2, "controller"), (shown["policy_version"], shown["policies_version"], shown["policies_origin"],
                                                                                           shown["retry_policy_version"], shown["retry_version"], shown["retry_origin"]))
        self.assertEqual(1, shown["retry_rules"]["TIMEOUT"]["max_retries"])
        profile = self.controller.registry.get(REPOSITORY).policy_profile
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["--root", str(self.root), "--json", "policy", "explain", "--repository", REPOSITORY])
        self.assertEqual((0, profile), (code, json.loads(out.getvalue())["policy_profile"]))

    def test_the_bridges_read_the_controllers_version(self) -> None:
        self.change_every_document()
        seen: list[tuple[str, str]] = []
        real_policy, real_retry = policy_store.policy_engine, policy_store.retry_policy

        def spy_policy(settings):
            engine = real_policy(settings)
            seen.append(("policy", engine.version))
            return engine

        def spy_retry(settings):
            engine = real_retry(settings)
            seen.append(("retry", engine.version))
            return engine
        brief = TaskBrief.legacy(task_id="reader-brief", repository_id=REPOSITORY, objective="Check which policy a bundle names", write_scope=["src/**"], checks=[],
                                 created_at=datetime(2026, 9, 20, tzinfo=UTC).isoformat())
        brief_path = Path(self.temp.name) / "brief.json"
        brief_path.write_text(json.dumps(brief.to_object()))
        with patch("forgecommand.beta_bridges.policy_engine", spy_policy), patch("forgecommand.beta_bridges.retry_policy", spy_retry), \
                patch("forgecommand.beta_bridges.endpoint_healthy", return_value=True), patch("forgecommand.beta_bridges.HerdrRuntime.health", return_value={"healthy": True}):
            bundle = beta_bridges.planning_bundle(self.root, brief_path)
            with self.assertRaises(beta_bridges.ReadOnlyBridgeError):
                beta_bridges.review_bundle(self.root, "missing-plan")
        self.assertEqual(("controller-2", "controller-2"), (bundle["constraints"]["policy_version"], bundle["constraints"]["retry_policy_version"]))
        self.assertEqual([("policy", "controller-2"), ("retry", "controller-2"), ("policy", "controller-2"), ("retry", "controller-2")], seen)


def policy_store_schema() -> int:
    from forgecommand.database import CURRENT_SCHEMA_VERSION
    return CURRENT_SCHEMA_VERSION


class NoDirectReaderTests(unittest.TestCase):
    """The only modules that load a policy, retry or capacity file are the accessor and the loader of the capacity file; the others write the files (setup, a throwaway root), copy them
    (backups) or name their paths (configuration)."""

    LOADERS = {"policy_store.py": "the accessor and the first-start import", "capacity.py": "the capacity file loader", "capacity_controller.py": "a capacity file that was unusable at the first start"}
    PATH_USERS = {"config.py": "the path of each file", "backups.py": "copies the files into a backup's configuration set, for import",
                  "workstation_setup.py": "writes the files when it sets a workstation up", "qualification_run.py": "writes the files of a throwaway root"}
    LOAD = re.compile(r"load_object\([^)]*(policies|retry_policy)|load_policy_file\(|(policies|retry_policy)\)?\.(read_text|read_bytes|open)\(|json\.loads?\([^)]*(settings|live)\.(policies|retry_policy)")
    PATH = re.compile(r"\b(settings|live|self\.settings)\.(policies|retry_policy)\b")

    def scan(self, pattern, allowed):
        found = []
        for path in sorted(SOURCE.glob("*.py")):
            if path.name in allowed:
                continue
            for number, line in enumerate(path.read_text().splitlines(), start=1):
                if not line.strip().startswith("#") and pattern.search(line):
                    found.append(f"{path.name}:{number}: {line.strip()[:140]}")
        return found

    def test_no_module_outside_the_accessor_loads_a_policy_file(self) -> None:
        self.assertEqual([], self.scan(self.LOAD, self.LOADERS), "read the controller's version through policy_store (read_current, policy_engine, retry_policy, live_policies_body)")

    def test_no_module_outside_the_setup_and_copy_code_even_names_a_policy_files_path(self) -> None:
        self.assertEqual([], self.scan(self.PATH, {**self.LOADERS, **self.PATH_USERS}))

    def test_the_throwaway_root_of_a_qualification_run_is_built_from_the_controllers_versions(self) -> None:
        text = (SOURCE / "qualification_run.py").read_text()
        for needed in ("read_current(live, POLICIES)", "read_current(live, RETRY)"):
            self.assertIn(needed, text)
        self.assertNotIn("read_current(live, CAPACITY)", text, "a qualification root carries no capacity pools of the live controller (it gets the empty default document)")

    def test_the_capacity_loader_is_used_only_where_a_file_is_the_source(self) -> None:
        users = sorted(path.name for path in SOURCE.glob("*.py") if "load_policy_file(" in path.read_text() and path.name != "capacity.py")
        self.assertEqual(["capacity_controller.py", "policy_store.py"], users)


if __name__ == "__main__":
    unittest.main()
