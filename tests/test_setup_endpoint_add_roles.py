"""R22-ADD-ROLES: ``setup endpoint add-roles`` adds roles to a model server after setup (plan, then confirm), the tier check, the roles plan's next steps and the
recorded telemetry source in ``qualification run``.  A temporary root, no network, no live controller, no qualification run."""
from __future__ import annotations

import contextlib
import io
import json
import os
import shlex
import shutil
import sqlite3
import unittest
from unittest import mock
from contextlib import closing
from pathlib import Path

from forgecommand.config import Settings
from forgecommand.controller import Controller
from forgecommand.database import Database
from forgecommand.environment_contracts import FleetManifest
from forgecommand import cli
from forgecommand import operator_commands as oc
from forgecommand import qualification_run as qrun
from forgecommand.qualification_run import RunRequest, draft_fleet_manifest

from tests.test_setup_endpoint import World

UNIT = "model-a.service"


class Base(World):
    def world(self, *, unit: bool = True) -> Path:
        source = Path(__file__).resolve().parents[1] / "config"
        for name in ("repositories.json", "policies.json", "retry-policy.json"):        # the files a controller opens besides controller.json
            shutil.copyfile(source / name, self.root / "config" / name)
        status, result = self.plan_then_confirm("model-server-1", "http://127.0.0.1:8000/v1")
        self.assertEqual(0, status, result)
        if unit:
            body = self.body()
            body["qualification_service_units"] = {"model-server-1": {"unit": UNIT}}
            self.write(body)
        settings = Settings.from_root(self.root)
        path = Path(settings.database)
        path.parent.mkdir(parents=True, exist_ok=True)
        Database(path).migrate()
        envelope, _notes = draft_fleet_manifest(settings, fleet_id="team", deployment_profile_id="deploy", endpoint_ids=["model-server-1"])
        manifest = Controller.from_root(self.root).import_fleet_manifest(FleetManifest.from_object(envelope), actor="a", reason="r")
        with closing(sqlite3.connect(path)) as connection:
            connection.execute("PRAGMA foreign_keys=OFF")
            data = {"event_id": "e1", "payload_sha256": "1" * 64, "schema_version": "1.0", "payload_json": "{}", "event_type": "ACTIVATED", "fleet_id": "team",
                    "manifest_digest": manifest.envelope.payload_sha256, "plan_digest": "0" * 64, "deployment_profile_id": "deploy", "resource_snapshot_digest": "0" * 64,
                    "qualification_snapshot_digest": "0" * 64}
            names = [row[1] for row in connection.execute("PRAGMA table_info(fleet_activation_events)").fetchall() if row[3] and row[4] is None and row[1] != "sequence_id"]
            for name in names:
                data.setdefault(name, "0" if name.endswith("epoch") else ("0" * 64 if name.endswith("digest") else ("[]" if name.endswith("_json") else "2026-01-01T00:00:00Z")))
            connection.execute(f"INSERT INTO fleet_activation_events({','.join(data)}) VALUES({','.join('?' * len(data))})", tuple(data.values()))
            connection.commit()
        return path

    def add_roles(self, *words: str) -> tuple[int, dict]:
        return self.run_cli("setup", "endpoint", "add-roles", *words)

    def refusal(self, code: str, *words: str) -> str:
        before = self.config.read_bytes()
        status, result = self.add_roles(*words, "--plan")
        self.assertEqual(1, status, result)
        self.assertEqual(f"SETUP_ENDPOINT_{code}", result["error"]["code"], result)
        self.assertEqual(before, self.config.read_bytes())
        return result["error"]["message"]

    def versions(self, path: Path) -> list[str]:
        with closing(sqlite3.connect(path)) as connection:
            return sorted(str(row[0]) for row in connection.execute("SELECT fleet_id FROM fleet_manifests"))


class AddRoles(Base):
    def test_plan_names_the_next_free_fleet_id_and_profile_and_changes_nothing(self) -> None:
        path = self.world()
        status, plan = self.add_roles("model-server-1", "--role", "test", "--role", "implementation", "--plan")
        self.assertEqual(4, status, plan)
        self.assertEqual("PLAN", plan["status"])
        self.assertEqual(["test"], plan["roles_added"])                       # a role it already has is not added twice
        self.assertEqual(["implementation", "test"], plan["roles_in_new_version"])
        self.assertEqual("team-001", plan["new_fleet_id"])
        self.assertEqual("deploy", plan["deployment_profile_id"])
        self.assertIn("qualified as a whole", plan["qualification"])
        self.assertIn("setup endpoint add-roles model-server-1 --role test --confirm " + plan["digest"], plan["next"][0])
        self.assertEqual(["team"], self.versions(path))
        self.assertEqual(["implementation"], self.body()["inference_endpoints"]["endpoints"][0]["model_roles"])

    def test_confirm_writes_the_roles_imports_the_new_version_and_prints_the_qualification(self) -> None:
        path = self.world()
        status, plan = self.add_roles("model-server-1", "--role", "test", "--plan")
        self.assertEqual(4, status, plan)
        status, done = self.add_roles("model-server-1", "--role", "test", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual("IMPORTED", done["status"])
        self.assertEqual(["implementation", "test"], self.body()["inference_endpoints"]["endpoints"][0]["model_roles"])
        self.assertEqual(["team", "team-001"], self.versions(path))
        joined = " ".join(done["next"])
        self.assertIn("qualification run --endpoint model-server-1 --fleet-id team-001 --service-unit " + UNIT, joined)
        self.assertIn("--activate", joined)
        self.assertNotIn("requalify-fleet", joined)
        status, again = self.add_roles("model-server-1", "--role", "test", "--confirm", plan["digest"])
        self.assertEqual("SETUP_ENDPOINT_CHANGED", again["error"]["code"], again)

    def test_confirm_from_a_terminal_starts_qualification_run_with_activate_and_every_option_it_reads(self) -> None:
        self.world()
        status, plan = self.add_roles("model-server-1", "--role", "test", "--plan")
        self.assertEqual(4, status, plan)
        seen = []
        with mock.patch.object(qrun, "interactive_terminal", return_value=True), mock.patch.object(cli, "run_qualification", side_effect=lambda args: seen.append(args) or 0):
            self.add_roles("model-server-1", "--role", "test", "--confirm", plan["digest"])
        self.assertEqual(1, len(seen))
        parsed = cli.build_parser().parse_args(["qualification", "run", "--endpoint", "model-server-1", "--fleet-id", "team-001", "--actor", "a", "--reason", "r", "--activate"])
        given = vars(seen[0])
        self.assertTrue(given["activate"])
        self.assertEqual("team-001", given["fleet_id"])
        expected = {name for name in vars(parsed) if name not in ("command", "qualification_command", "json", "actor_label")}
        self.assertEqual(set(), expected - set(given))
        for name in ("kind", "ttl_days", "roles", "system_service", "service_unit", "container", "telemetry_machine", "machine_service"):
            self.assertEqual(getattr(parsed, name), given[name], name)

    def test_roles_already_in_the_configuration_but_not_in_the_fleet_are_still_added(self) -> None:
        self.world()
        body = self.body()
        body["inference_endpoints"]["endpoints"][0]["model_roles"] = ["implementation", "test"]
        self.write(body)
        status, plan = self.add_roles("model-server-1", "--role", "test", "--plan")
        self.assertEqual(4, status, plan)
        self.assertIn("is not changed", plan["steps"][0])

    def test_a_role_above_the_server_tier_is_refused_with_the_tier_command(self) -> None:
        self.world()
        message = self.refusal("TIER", "model-server-1", "--role", "bounded_repair")
        self.assertIn(f"forgecommand --root {self.root} setup setting capability_tier --endpoint model-server-1 --set advanced", message)
        self.assertIn("bounded_repair (needs advanced)", message)

    def test_no_recorded_telemetry_is_refused_before_anything_is_written(self) -> None:
        path = self.world(unit=False)
        self.assertIn("setup endpoint telemetry model-server-1 --local --plan", self.refusal("TELEMETRY", "model-server-1", "--role", "test"))
        self.assertEqual(["team"], self.versions(path))

    def test_a_role_the_fleet_already_gives_is_nothing_to_do(self) -> None:
        self.world()
        self.refusal("UNCHANGED", "model-server-1", "--role", "implementation")

    def test_no_active_fleet_is_refused(self) -> None:
        self.plan_then_confirm("model-server-1", "http://127.0.0.1:8000/v1")
        self.assertIn("setup wizard", self.refusal("NO_FLEET", "model-server-1", "--role", "test"))


class RolesPlan(Base):
    def test_roles_plan_prints_the_roles_once_and_real_next_steps(self) -> None:
        self.world()
        status, plan = self.run_cli("setup", "endpoint", "roles", "model-server-1", "--role", "implementation", "--role", "test", "--plan")
        self.assertEqual(4, status, plan)
        self.assertNotIn("changes", plan)                                     # the new roles are shown once (roles_after), not again under changes
        joined = " ".join(plan["next"])
        self.assertNotIn("NEW_FLEET_ID", joined)
        self.assertNotIn("PROFILE_ID", joined)
        self.assertNotIn("requalify-fleet", joined)
        self.assertIn("setup endpoint add-roles model-server-1 --role test --plan", joined)
        self.assertIn("team-001", joined)

    def test_roles_plan_warns_about_a_role_above_the_tier(self) -> None:
        self.world()
        status, plan = self.run_cli("setup", "endpoint", "roles", "model-server-1", "--role", "implementation", "--role", "bounded_repair", "--plan")
        self.assertEqual(4, status, plan)
        self.assertIn(self.tier_line(), " ".join(plan["warnings"]))

    def tier_line(self) -> str:
        return f"forgecommand --root {self.root} setup setting capability_tier --endpoint model-server-1 --set advanced"

    def basic(self) -> None:
        self.world()
        body = self.body()
        body["inference_endpoints"]["endpoints"][0]["capability_tier"] = "basic"
        self.write(body)

    def as_printed(self, command: str) -> tuple[int, dict]:
        words = shlex.split(command)
        self.assertEqual("forgecommand", words[0])
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            status = cli.main([*words[1:], "--json"])
        return status, json.loads(out.getvalue())

    def test_the_tier_command_in_next_runs_as_printed_after_the_roles_change(self) -> None:
        self.basic()
        words = ("setup", "endpoint", "roles", "model-server-1", "--role", "implementation", "--role", "bounded_repair")
        _status, plan = self.run_cli(*words, "--plan")
        lines = [line for line in plan["next"] if self.tier_line() in line]
        self.assertEqual(1, len(lines), plan["next"])
        self.assertLess(plan["next"].index(lines[0]), next(i for i, line in enumerate(plan["next"]) if "setup endpoint add-roles" in line))
        status, done = self.run_cli(*words, "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertTrue(any(self.tier_line() in line for line in done["next"]), done["next"])
        self.assertIn(self.tier_line(), done["repair_tasks"])
        status, tier = self.as_printed(self.tier_line())
        self.assertEqual((4, "PLAN"), (status, tier["status"]), tier)
        confirm = tier["next"][0].split("run: ", 1)[1]
        status, changed = self.as_printed(confirm)
        self.assertEqual((0, "SETTING_CHANGED"), (status, changed["status"]), changed)
        self.assertEqual("advanced", Settings.from_root(self.root).endpoint("model-server-1").capability_tier)

    def test_a_role_the_server_already_has_above_its_tier_is_warned(self) -> None:
        self.basic()
        body = self.body()
        body["inference_endpoints"]["endpoints"][0]["model_roles"] = ["implementation", "bounded_repair"]
        self.write(body)
        _status, plan = self.run_cli("setup", "endpoint", "roles", "model-server-1", "--role", "implementation", "--role", "bounded_repair", "--role", "answer", "--plan")
        self.assertIn("bounded_repair (needs advanced)", " ".join(plan.get("warnings", [])), plan)
        self.assertTrue(any(self.tier_line() in line for line in plan["next"]), plan["next"])

    def test_no_tier_step_when_every_role_fits_the_tier(self) -> None:
        self.world()
        _status, plan = self.run_cli("setup", "endpoint", "roles", "model-server-1", "--role", "implementation", "--role", "answer", "--plan")
        self.assertNotIn("warnings", plan)
        self.assertNotIn("setup setting capability_tier", " ".join(plan["next"]))

    def test_the_plain_output_prints_the_tier_command_whole(self) -> None:
        self.basic()
        out = io.StringIO()
        with mock.patch.dict(os.environ, {cli.OUTPUT_ENVIRONMENT_VARIABLE: ""}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            cli.main(["--root", str(self.root), "setup", "endpoint", "roles", "model-server-1", "--role", "implementation", "--role", "bounded_repair", "--plan"])
        warnings = out.getvalue().split("Warnings:", 1)[1].split("Digest:", 1)[0].split("Repair tasks:")
        for part in warnings:
            self.assertIn(self.tier_line(), part)


class Uncovered(Base):
    def test_the_activation_refusal_prints_the_recorded_service_unit(self) -> None:
        from types import SimpleNamespace
        from forgecommand.fleet_lifecycle import FleetLifecycle
        self.world()
        settings = Settings.from_root(self.root)
        envelope, _notes = draft_fleet_manifest(settings, fleet_id="team-001", deployment_profile_id="deploy", endpoint_ids=["model-server-1"])
        manifest = FleetManifest.from_object(envelope)
        uncovered = {("model-server-1", "implementation", "forgecommand-quick", "4")}
        message = FleetLifecycle.uncovered_message(SimpleNamespace(_settings_of=lambda: settings), manifest, uncovered)
        self.assertIn("--service-unit " + UNIT, message)
        self.assertNotIn(oc.EXAMPLE_UNIT_NOTE.strip(), message)


class RecordedTelemetry(World):
    def test_a_recorded_local_unit_is_used_when_no_source_is_given(self) -> None:
        self.plan_then_confirm("model-server-1", "http://127.0.0.1:8000/v1")
        body = self.body()
        body["qualification_service_units"] = {"model-server-1": {"unit": UNIT, "system": True}}
        self.write(body)
        request = RunRequest(root=self.root, endpoint_id="model-server-1", fleet_id="team", actor="a", reason="r")
        status, result = self.run_cli("qualification", "run", "--endpoint", "model-server-1", "--fleet-id", "team", "--actor", "a", "--reason", "r")
        self.assertEqual(1, status, result)
        self.assertNotEqual("RESTART_TELEMETRY_UNKNOWN", result["error"]["code"], result)
        filled = qrun.with_recorded_telemetry(request)
        self.assertEqual((UNIT, True), (filled.service_unit, filled.system_service))
        given = qrun.with_recorded_telemetry(RunRequest(root=self.root, endpoint_id="model-server-1", fleet_id="team", actor="a", reason="r", service_unit="other.service"))
        self.assertEqual("other.service", given.service_unit)                 # a unit that was given wins


if __name__ == "__main__":
    unittest.main()
