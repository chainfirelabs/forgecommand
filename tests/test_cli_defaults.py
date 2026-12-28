"""Zero-setup controller root (D-015) and Fleet defaults for the operator CLI."""
from __future__ import annotations

import copy
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import UTC, datetime
from io import StringIO
from pathlib import Path
from unittest import mock

import forgecommand.cli as cli
from tests.agent_tool_seam import make_dispatch_grade
from forgecommand.cli import _CliRefusal, _root, main
from forgecommand.environment_contracts import FleetManifest, payload_sha256
from tests import fast_fixtures
from tests.test_environment_contracts import envelope, fleet_body, qualification_body


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def _environment(**values: str) -> dict[str, str]:
    base = {key: value for key, value in os.environ.items() if key not in {"FORGECOMMAND_ROOT", "XDG_STATE_HOME", "HOME"}}
    base.update(values)
    return base



def _renamed_fleet(value: dict, fleet_id: str) -> dict:
    payload = copy.deepcopy(value["payload"]); payload["fleet_id"] = fleet_id
    return envelope(fleet_id, payload)

class RootResolutionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.home = self.base / "home"; self.home.mkdir()

    def installed(self):
        """Pretend the package is installed (site-packages), not running from a source checkout."""
        return mock.patch.object(cli, "__file__", str(self.base / "venv/lib/python3.12/site-packages/forgecommand/cli.py"))

    def test_explicit_root_wins_over_everything(self) -> None:
        explicit = self.base / "explicit"; explicit.mkdir()
        other = self.base / "other"; other.mkdir()
        with mock.patch.dict(os.environ, _environment(HOME=str(self.home), FORGECOMMAND_ROOT=str(other)), clear=True):
            self.assertEqual(explicit, _root(str(explicit)))

    def test_environment_root_wins_over_checkout_and_state_root(self) -> None:
        chosen = self.base / "chosen"; chosen.mkdir()
        with mock.patch.dict(os.environ, _environment(HOME=str(self.home), FORGECOMMAND_ROOT=str(chosen)), clear=True):
            self.assertEqual(chosen, _root(None))
            with self.installed():
                self.assertEqual(chosen, _root(None))

    def test_source_checkout_keeps_its_own_root(self) -> None:
        checkout = Path(cli.__file__).resolve().parents[2]
        self.assertTrue((checkout / "pyproject.toml").is_file())
        with mock.patch.dict(os.environ, _environment(HOME=str(self.home)), clear=True):
            self.assertEqual(checkout, _root(None))

    def test_a_package_inside_src_without_pyproject_is_not_a_checkout(self) -> None:
        state = self.home / ".local/state/forgecommand"; state.mkdir(parents=True)
        fake = self.base / "tree/src/forgecommand/cli.py"; fake.parent.mkdir(parents=True)
        with mock.patch.dict(os.environ, _environment(HOME=str(self.home)), clear=True), mock.patch.object(cli, "__file__", str(fake)):
            self.assertEqual(state, _root(None))
            (self.base / "tree/pyproject.toml").write_text("[project]\n")
            self.assertEqual(self.base / "tree", _root(None))

    def test_installed_package_uses_the_xdg_state_root_or_the_home_default(self) -> None:
        default = self.home / ".local/state/forgecommand"; default.mkdir(parents=True)
        xdg = self.base / "xdg-state"; (xdg / "forgecommand").mkdir(parents=True)
        with self.installed():
            with mock.patch.dict(os.environ, _environment(HOME=str(self.home)), clear=True):
                self.assertEqual(default, _root(None))
            with mock.patch.dict(os.environ, _environment(HOME=str(self.home), XDG_STATE_HOME=str(xdg)), clear=True):
                self.assertEqual(xdg / "forgecommand", _root(None))
            # A relative XDG_STATE_HOME is not valid XDG; the home default applies.
            with mock.patch.dict(os.environ, _environment(HOME=str(self.home), XDG_STATE_HOME="relative/state"), clear=True):
                self.assertEqual(default, _root(None))

    def test_a_missing_root_is_refused_in_plain_language_naming_the_root_and_how_to_choose_another(self) -> None:
        for label, environment, argument, expected in (
            ("default", {"HOME": str(self.home)}, None, self.home / ".local/state/forgecommand"),
            ("environment", {"HOME": str(self.home), "FORGECOMMAND_ROOT": str(self.base / "nowhere")}, None, self.base / "nowhere"),
            ("explicit", {"HOME": str(self.home)}, str(self.base / "typo"), self.base / "typo"),
        ):
            with self.subTest(label), self.installed(), mock.patch.dict(os.environ, _environment(**environment), clear=True):
                with self.assertRaises(_CliRefusal) as raised:
                    _root(argument)
                message = str(raised.exception)
                self.assertEqual("CONTROLLER_ROOT_MISSING", raised.exception.code)
                self.assertIn(str(expected), message)
                self.assertIn("--root", message)
                self.assertIn("FORGECOMMAND_ROOT", message)
                self.assertFalse(expected.exists(), "resolving a root must never create it")

    def test_commands_refuse_a_missing_default_root_with_the_structured_error_and_create_nothing(self) -> None:
        for command in (["status"], ["doctor"], ["tasks"], ["fleet", "list"], ["fleet", "status"], ["events"]):
            with self.subTest(command=command), self.installed(), mock.patch.dict(os.environ, _environment(HOME=str(self.home)), clear=True):
                output = StringIO()
                with redirect_stdout(output):
                    status = main(command)
                self.assertEqual(1, status, output.getvalue())
                error = json.loads(output.getvalue())["error"]
                self.assertIn(str(self.home / ".local/state/forgecommand"), error["message"])
                self.assertIn("--root", error["message"])
                if command in (["status"], ["fleet", "list"], ["fleet", "status"]):  # other runners wrap the refusal in their own error code
                    self.assertEqual("CONTROLLER_ROOT_MISSING", error["code"])
                self.assertEqual([], list(self.home.iterdir()))

    def test_serve_defaults_the_desktop_state_root_to_the_setup_state_root(self) -> None:
        from forgecommand.workstation_setup import default_setup_state_root
        with mock.patch.dict(os.environ, _environment(HOME=str(self.home)), clear=True):
            self.assertEqual(self.home / ".local/state/forgecommand-setup", default_setup_state_root())
        with mock.patch.dict(os.environ, _environment(HOME=str(self.home), XDG_STATE_HOME=str(self.base / "xdg")), clear=True):
            self.assertEqual(self.base / "xdg/forgecommand-setup", default_setup_state_root())


class FleetDefaultTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "controller"
        fast_fixtures.copy_config(Path(__file__).resolve().parents[1] / "config", self.root / "config")
        # The zero-setup path: the command finds its root from the environment, with no --root.
        patcher = mock.patch.dict(os.environ, _environment(HOME=str(self.base / "home"), FORGECOMMAND_ROOT=str(self.root)), clear=True)
        patcher.start(); self.addCleanup(patcher.stop)
        (self.base / "home").mkdir()

    def invoke(self, *arguments: str) -> tuple[int, dict]:
        output = StringIO()
        with redirect_stdout(output):
            status = main(list(arguments))
        return status, json.loads(output.getvalue())

    def import_and_activate(self) -> tuple[FleetManifest, dict]:
        value = fleet_body(); fleet = FleetManifest.from_object(value)
        qualification = copy.deepcopy(qualification_body(fleet.digest))
        qualification["payload"]["observed_at"] = datetime.now(UTC).isoformat()
        qualification["payload"]["expires_at"] = "2099-01-01T00:00:00+00:00"
        make_dispatch_grade(self.root, qualification["payload"])   # FC-48f1: activation accepts only a dispatch-grade record
        qualification["payload_sha256"] = payload_sha256(qualification["payload"])
        (self.base / "fleet.json").write_text(json.dumps(value)); (self.base / "qualification.json").write_text(json.dumps(qualification))
        self.assertEqual(0, self.invoke("fleet", "import", "--manifest", str(self.base / "fleet.json"), "--actor", "release", "--reason", "fixture")[0])
        self.assertEqual(0, self.invoke("qualification", "record", "--record", str(self.base / "qualification.json"), "--actor", "operator-one", "--reason", "fixture")[0])
        status, plan = self.invoke("fleet", "plan-activate", "--fleet-id", "fleet-one", "--manifest-digest", fleet.digest, "--confirm-id", "confirm-release")
        self.assertEqual(0, status)
        (self.base / "plan.json").write_text(json.dumps(plan))
        self.assertEqual(0, self.invoke("fleet", "confirm-activation", "--confirmation-id", "confirm-release", "--confirmation-type", "FLEET_ACTIVATION",
                                        "--plan", str(self.base / "plan.json"), "--expires-at", "2099-01-01T00:00:00+00:00", "--actor", "release", "--reason", "approve")[0])
        self.assertEqual(0, self.invoke("fleet", "activate", "--event-id", "activation-release", "--plan", str(self.base / "plan.json"),
                                        "--confirm", plan["plan_digest"], "--actor", "release", "--reason", "activate")[0])
        return fleet, plan

    def test_without_any_fleet_the_defaulting_commands_refuse_and_say_how_to_create_one(self) -> None:
        self.assertEqual(0, self.invoke("upgrade", "apply")[0])  # an initialized controller with no Fleet at all
        for command in (["fleet", "status"], ["fleet", "plan-activate"], ["qualification", "status", "--record-id", "qualification-one"]):
            with self.subTest(command=command):
                status, result = self.invoke(*command)
                self.assertEqual((1, "NO_ACTIVE_FLEET"), (status, result["error"]["code"]))
                self.assertIn("fleet draft", result["error"]["message"])
                self.assertIn("--fleet-id", result["error"]["message"])
        with mock.patch("forgecommand.qualification_run.execute", side_effect=AssertionError("must refuse before running")):
            status, result = self.invoke("qualification", "run", "--endpoint", "local-primary", "--service-unit", "x.service", "--actor", "operator-one", "--reason", "fixture")
        self.assertEqual((1, "NO_ACTIVE_FLEET"), (status, result["error"]["code"]))

    def test_a_first_install_defaults_to_its_only_imported_fleet(self) -> None:
        # An imported, never activated Fleet is the default only while it is the only one (a first install).
        value = fleet_body(); (self.base / "fleet.json").write_text(json.dumps(value))
        self.assertEqual(0, self.invoke("fleet", "import", "--manifest", str(self.base / "fleet.json"), "--actor", "release", "--reason", "fixture")[0])
        status, listing = self.invoke("fleet", "list")
        self.assertEqual(0, status)
        self.assertIsNone(listing["active_fleet_id"])
        self.assertEqual([("fleet-one", "INACTIVE")], [(item["fleet_id"], item["state"]) for item in listing["fleets"]])
        self.assertEqual(self.invoke("fleet", "status", "--fleet-id", "fleet-one"), self.invoke("fleet", "status"))
        seen = []
        def fake_execute(request):
            seen.append(request.fleet_id)
            return 0, {"status": "STUB"}
        with mock.patch("forgecommand.qualification_run.execute", fake_execute):
            status, _ = self.invoke("qualification", "run", "--endpoint", "local-primary", "--service-unit", "x.service", "--actor", "operator-one", "--reason", "fixture")
        self.assertEqual((0, ["fleet-one"]), (status, seen))

    def test_several_inactive_fleets_have_no_default(self) -> None:
        for fleet_id in ("fleet-one", "fleet-two"):
            value = fleet_body()
            if fleet_id != "fleet-one":
                value = _renamed_fleet(value, fleet_id)
            (self.base / f"{fleet_id}.json").write_text(json.dumps(value))
            self.assertEqual(0, self.invoke("fleet", "import", "--manifest", str(self.base / f"{fleet_id}.json"), "--actor", "release", "--reason", "fixture")[0])
        status, result = self.invoke("fleet", "status")
        self.assertEqual((1, "NO_ACTIVE_FLEET"), (status, result["error"]["code"]))
        self.assertIn("forgecommand fleet list", result["error"]["message"])

    def test_fleet_list_shows_the_active_fleet_with_its_activation_event_and_time(self) -> None:
        fleet, _plan = self.import_and_activate()
        status, listing = self.invoke("fleet", "list")
        self.assertEqual(0, status)
        self.assertEqual("fleet-one", listing["active_fleet_id"])
        [item] = listing["fleets"]
        self.assertEqual(("fleet-one", fleet.digest, len(fleet.envelope.payload["endpoints"]), "ACTIVE", "activation-release"),
                         (item["fleet_id"], item["manifest_digest"], item["endpoint_count"], item["state"], item["activation_event_id"]))
        self.assertTrue(datetime.fromisoformat(item["activated_at"]).tzinfo)

    def test_status_and_plan_default_to_the_active_fleet_and_an_explicit_id_still_wins(self) -> None:
        fleet, _plan = self.import_and_activate()
        explicit = self.invoke("fleet", "status", "--fleet-id", "fleet-one")
        self.assertEqual((0, explicit[1]), self.invoke("fleet", "status"))
        self.assertEqual("ACTIVE", explicit[1]["activation"])
        status, replanned = self.invoke("fleet", "plan-activate", "--confirm-id", "confirm-again")
        self.assertEqual(0, status)
        self.assertEqual(("fleet-one", fleet.digest), (replanned["fleet_id"], replanned["manifest_digest"]))
        status, result = self.invoke("fleet", "status", "--fleet-id", "unknown-fleet")
        self.assertEqual(1, status)
        self.assertNotEqual("NO_ACTIVE_FLEET", result["error"]["code"])
        status, availability = self.invoke("qualification", "status", "--record-id", "qualification-one")
        self.assertEqual(0, status)
        self.assertEqual((0, availability), self.invoke("qualification", "status", "--record-id", "qualification-one", "--fleet-id", "fleet-one"))

    def test_qualification_run_defaults_to_the_active_fleet(self) -> None:
        self.import_and_activate()
        seen = []
        def fake_execute(request):
            seen.append(request.fleet_id)
            return 0, {"status": "STUB"}
        with mock.patch("forgecommand.qualification_run.execute", fake_execute):
            status, _ = self.invoke("qualification", "run", "--endpoint", "local-primary", "--service-unit", "x.service", "--actor", "operator-one", "--reason", "fixture")
            self.assertEqual(0, status)
            self.invoke("qualification", "run", "--endpoint", "local-primary", "--fleet-id", "other-fleet", "--service-unit", "x.service", "--actor", "operator-one", "--reason", "fixture")
        self.assertEqual(["fleet-one", "other-fleet"], seen)

    def test_deactivation_leaves_no_active_fleet_and_import_draft_deactivate_keep_an_explicit_id(self) -> None:
        self.import_and_activate()
        self.assertEqual(0, self.invoke("fleet", "deactivate", "--event-id", "deactivate-one", "--fleet-id", "fleet-one", "--actor", "release", "--reason", "stop")[0])
        status, listing = self.invoke("fleet", "list")
        self.assertEqual((0, None, "INACTIVE"), (status, listing["active_fleet_id"], listing["fleets"][0]["state"]))
        self.assertEqual("INACTIVE", self.invoke("fleet", "status")[1]["activation"])  # the only imported Fleet is still the default
        parser = cli.build_parser()
        for arguments in (["fleet", "deactivate", "--event-id", "e", "--actor", "a", "--reason", "r"],
                          ["fleet", "draft", "--deployment-profile-id", "p", "--endpoint", "e"]):
            with self.subTest(arguments=arguments), self.assertRaises(SystemExit):
                with redirect_stdout(StringIO()), mock.patch("sys.stderr", new=StringIO()):
                    parser.parse_args(arguments)


class OperatorDocumentationTests(unittest.TestCase):
    CURRENT = ("README.md", "docs/guides/install.md", "docs/guides/setup-wizard.md", "docs/operations/README.md", "docs/workstation-setup.md", "docs/recovery/README.md")

    def test_current_operator_documents_use_the_zero_setup_command_and_new_names(self) -> None:
        repository = Path(__file__).resolve().parents[1]
        for relative in self.CURRENT:
            text = (repository / relative).read_text()
            with self.subTest(relative):
                for retired in ("forgecommand() {", "FLEET_ID=", "example-fleet", "herdr-conductor", "herdr-orchestrator", "example-setup",
                                "example-model", "example-primary", "example-owner/herdr-conductor"):
                    self.assertNotIn(retired, text)
        install = (repository / "docs/guides/install.md").read_text()
        for needed in ("./install.sh", "forgecommand-workstation.service", "~/.local/state/forgecommand", "~/.local/state/forgecommand-setup", "~/.local/share/forgecommand/<release>"):
            self.assertIn(needed, install)
        wizard = (repository / "docs/guides/setup-wizard.md").read_text()
        for needed in ("model-server-1", "forgecommand fleet list", "forgecommand qualification run", "example/project", "--endpoint model-server-1"):
            self.assertIn(needed, wizard)
        administer = (repository / "docs/guides/administer-from-the-cli.md").read_text()
        daily = administer.split("## Standby, and what to check before work\n", 1)[1].split("## Finish a session, and recover after a failure\n", 1)[0]
        self.assertNotIn("--root", daily)


if __name__ == "__main__":
    unittest.main()
