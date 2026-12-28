"""Stage 17a.5 (D-028, D-035): the workstation commands for the identity provider: ``forgecommand sign-in oidc show|configure|disable|test``, and ``settings set`` for the new-project default.

Each change is tested first, shown as before → after and asked y/N (``--yes`` for scripts); the output is plain English with runnable examples that use real values, and the JSON is
the log.  The client secret is read from the source the setting names and never appears anywhere.
"""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import operator_commands as oc
from forgecommand.service import build_control_socket_server, write_control_socket_record, BackgroundServer
from forgecommand.settings_store import NEW_PROJECTS_DEFAULT, SIGN_IN_OIDC
from tests import fast_fixtures
from forgecommand.intents import API_LISTENER_RECORD, write_api_listener_record
from tests.oidc_world import CLIENT_ID, CLIENT_SECRET, StandInProvider, certificates
from tests.test_settings_cli import SettingsCliWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()
    certificates()


class OidcCliWorld(SettingsCliWorld):
    def setUp(self) -> None:
        super().setUp()
        self.provider = StandInProvider()
        self.addCleanup(self.provider.stop)
        self.directory = Path(self.db.path).resolve().parent / "oidc"          # the controller's private directory (the command makes it when it is missing)
        self.directory.mkdir(mode=0o700)
        self.secret_file = self.directory / "client-secret"
        self.secret_file.write_text(CLIENT_SECRET + "\n")
        os.chmod(self.secret_file, 0o600)
        self.ca_file = self.directory / "provider-ca.pem"
        shutil.copyfile(certificates()["ca.pem"], self.ca_file)
        os.chmod(self.ca_file, 0o644)
        # A running controller records the dashboard addresses it allows; the test needs one to name the return address (<address>/sign-in) to the provider.
        self.listener_dir = Path(self.db.path).resolve().parent
        write_api_listener_record(self.listener_dir, address="127.0.0.1:0", allowed_origins=("https://controller.example.test",), allowed_hosts=("controller.example.test",))
        self.addCleanup(lambda: (self.listener_dir / API_LISTENER_RECORD).unlink(missing_ok=True))
        self.flags = ["--issuer", self.provider.issuer, "--client-id", CLIENT_ID, "--secret", f"file:{self.secret_file}", "--ca-file", str(self.ca_file),
                      "--admin-group", "forge-admins", "--operator-group", "forge-operators", "--label", "Example ID"]

    def configure(self, *extra: str, answers: list[str] | None = None, terminal: bool = True, json_output: bool = True):
        return self.cli("sign-in", "oidc", "configure", *self.flags, *extra, answers=answers or ["y"], terminal=terminal, json_output=json_output)


class ShowTests(OidcCliWorld):
    def test_show_on_a_fresh_install_says_it_is_off_and_gives_a_runnable_example(self) -> None:
        code, out, err = self.cli("sign-in", "oidc", "show", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("Sign-in with an identity provider is off. People sign in with a password or an access token.", out)
        self.assertIn("Nothing about an identity provider is assumed", out)
        self.assertIn("forgecommand sign-in oidc configure --issuer https://id.example.test", out)
        for line in out.splitlines():
            if "forgecommand sign-in oidc configure" in line:
                self.assertEqual([], oc.placeholder_tokens(line.split(": ", 1)[1]), line)
        self.assertNotIn('"configured"', out)                                   # plain English; the JSON is only logged
        self.assertEqual(0, self.provider.requests.__len__())                   # showing contacts nobody

    def test_show_after_configure_names_everything_except_the_secret(self) -> None:
        self.assertEqual(0, self.configure("--yes")[0])
        code, out, err = self.cli("sign-in", "oidc", "show", json_output=False)
        self.assertEqual(0, code, out + err)
        for words in ("Sign-in with an identity provider is on.", f"Provider address (issuer): {self.provider.issuer}", f"Client id: {CLIENT_ID}", f"file:{self.secret_file}",
                      "Button on the sign-in page: Sign in with Example ID", "Groups that become Admin: forge-admins", "Groups that become Operator: forge-operators",
                      "forgecommand sign-in oidc test", "forgecommand sign-in oidc disable"):
            self.assertIn(words, out)
        self.assertNotIn(CLIENT_SECRET, out + err)


class ConfigureTests(OidcCliWorld):
    def test_configure_tests_shows_the_change_asks_and_saves(self) -> None:
        code, out, err = self.configure()
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertEqual(("CHANGED", 1, 0, True), (result["status"], result["version"], result["was_version"], result["test"]["ok"]))
        self.assertEqual(["The setting", "Client secret", "Certificate authority", "Provider settings", "Token exchange"], [step["name"] for step in result["test"]["steps"]])
        for words in ("Sign-in with an identity provider: off → on (sign in with Example ID", "Provider address (issuer):", "The test passed:"):
            self.assertIn(words, err)
        record = self.store().current()
        self.assertEqual("Example ID", record.oidc["label"])
        self.assertEqual(f"file:{self.secret_file}", record.oidc["client_secret_source"])
        self.assertEqual(["Save these sign-in settings? [y/N]"], self.asked)
        self.assertNotIn(CLIENT_SECRET, out + err + json.dumps([dict(row) for row in self.db.query("SELECT * FROM controller_settings_versions")]))
        audit = json.loads(self.db.query("SELECT details_json FROM audit_events WHERE event_type='CLOUD_SETTINGS_CHANGED'")[0][0])
        self.assertEqual("Example ID", audit["changes"][SIGN_IN_OIDC]["now"]["label"])

    def test_configure_in_plain_english_ends_with_what_to_do_next(self) -> None:
        code, out, err = self.configure("--yes", json_output=False)
        self.assertEqual(0, code, out + err)
        self.assertIn("The settings are now version 1 (they were version 0).", out)
        self.assertIn("The test passed:", out)
        self.assertIn("forgecommand sign-in oidc show", out)
        self.assertNotIn('"status"', out)

    def test_declining_changes_nothing(self) -> None:
        code, out, err = self.configure(answers=["n"])
        self.assertEqual(0, code, out + err)
        self.assertEqual("DECLINED", json.loads(out)["status"])
        self.assertEqual(0, self.store().current().version)

    def test_without_a_terminal_and_without_yes_nothing_is_changed(self) -> None:
        code, out, err = self.configure(terminal=False)
        self.assertEqual(1, code)
        self.assertIn("Add --yes to confirm when not run in a terminal", out + err)
        self.assertEqual(0, self.store().current().version)

    def test_a_setting_that_fails_its_test_is_not_saved_and_says_why(self) -> None:
        self.provider.secret = "a-different-secret"
        code, out, err = self.configure("--yes")
        self.assertEqual(1, code, out + err)
        result = json.loads(out)
        self.assertEqual("FAILED", result["status"])
        self.assertIn("refused this client", result["summary"])
        self.assertEqual(0, self.store().current().version)
        code, out, err = self.configure("--yes", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("The settings were not saved because the test did not pass", out)
        self.assertIn("Problem: Token exchange", out)

    def test_without_an_allowed_dashboard_address_the_test_says_to_allow_one_and_saves_nothing(self) -> None:
        (self.listener_dir / API_LISTENER_RECORD).unlink()
        code, out, err = self.configure("--yes")
        self.assertEqual(1, code, out + err)
        summary = json.loads(out)["summary"]
        self.assertIn("No dashboard address is allowed yet", summary)
        self.assertIn("--api-allow-origin", summary)
        self.assertEqual(0, self.store().current().version)

    def test_flags_change_one_field_and_keep_the_others(self) -> None:
        self.assertEqual(0, self.configure("--yes")[0])
        code, out, err = self.cli("sign-in", "oidc", "configure", "--label", "Renamed ID", "--yes")
        self.assertEqual(0, code, out + err)
        record = self.store().current()
        self.assertEqual(("Renamed ID", self.provider.issuer, ["forge-admins"]), (record.oidc["label"], record.oidc["issuer"], record.oidc["admin_groups"]))
        self.assertEqual(2, record.version)
        code, out, err = self.cli("sign-in", "oidc", "configure", "--label", "Renamed ID", "--yes")
        self.assertEqual(0, code)
        self.assertEqual("UNCHANGED", json.loads(out)["status"])

    def test_bad_values_are_refused_in_plain_words_before_anything_is_contacted(self) -> None:
        for flags, words in ((["--issuer", "http://id.example.test"], "https://"), (["--secret", "plain-text-secret"], "systemd:"), (["--label", "<b>"], "button label"),
                             (["--extra-host", "bad host!"], "extra host")):
            code, out, err = self.cli("sign-in", "oidc", "configure", *self.flags, *flags, "--yes")
            self.assertEqual(1, code, flags)
            self.assertIn(words, out + err, flags)
            self.assertNotIn("plain-text-secret", out + err)
        self.assertEqual(0, self.store().current().version)
        self.assertEqual([], self.provider.requests)
        code, out, err = self.cli("sign-in", "oidc", "configure", "--yes")
        self.assertEqual(1, code)
        self.assertIn("needed", out + err)

    def test_the_structured_setting_cannot_be_set_or_imported_around_the_test(self) -> None:
        code, out, err = self.cli("settings", "set", SIGN_IN_OIDC, "on", "--yes")
        self.assertEqual(1, code)
        self.assertIn("forgecommand sign-in oidc configure", out + err)
        self.assertEqual(0, self.store().current().version)
        self.assertEqual(0, self.configure("--yes")[0])
        path = Path(tempfile.mkdtemp(prefix="fc-oidc-export-")) / "settings.json"
        self.addCleanup(shutil.rmtree, path.parent, True)
        self.assertEqual(0, self.cli("settings", "export", str(path))[0])
        document = json.loads(path.read_text())
        self.assertNotIn(CLIENT_SECRET, path.read_text())
        document["settings"][SIGN_IN_OIDC]["issuer"] = "https://elsewhere.example.test"
        edited = path.with_name("edited.json")
        edited.write_text(json.dumps(document))
        code, out, err = self.cli("settings", "import", str(edited), "--yes")
        self.assertEqual(1, code)
        self.assertIn("is tested before it is saved", out + err)
        self.assertEqual(self.provider.issuer, self.store().current().oidc["issuer"])


class ControllerTestTests(OidcCliWorld):
    """S4: the network test runs inside the running controller (so a systemd credential, which only its service is given, can be read); the command line validates the form."""

    def start_controller(self) -> None:
        socket_dir = Path(tempfile.mkdtemp(prefix="fc-sock-"))
        self.addCleanup(shutil.rmtree, socket_dir, True)
        os.chmod(socket_dir, 0o700)
        from forgecommand.intents import IntentService
        self.controller_service = IntentService(self.db, root=self.root, controller_provider=lambda: self.controller, clock=self.clock)
        server = build_control_socket_server(socket_dir / "c.sock", database_path=str(self.db.path), safe_settings={}, intents=self.controller_service, state_dir=Path(self.db.path).parent)
        self.addCleanup(BackgroundServer(server, "test-control-socket").start().stop)
        write_control_socket_record(Path(self.db.path).parent, str(socket_dir / "c.sock"))
        self.asked_here = []
        real = self.controller_service.oidc.test

        def watched(config, **kwargs):
            self.asked_here.append(config["client_secret_source"])
            return real(config, **kwargs)
        self.controller_service.oidc.test = watched

    def test_the_test_is_asked_of_the_running_controller_and_the_result_is_used_to_save(self) -> None:
        self.start_controller()
        code, out, err = self.configure("--yes")
        self.assertEqual(0, code, out + err)
        self.assertEqual([f"file:{self.secret_file}"], self.asked_here)                              # one test, made by the controller, not by the command line
        self.assertEqual("CHANGED", json.loads(out)["status"])
        self.assertEqual(1, len([item for item in self.provider.requests if item["path"] == "/token"]))   # and not repeated when saving
        code, out, err = self.cli("sign-in", "oidc", "test")
        self.assertEqual((0, "PASSED"), (code, json.loads(out)["status"]))
        self.assertEqual(2, len(self.asked_here))

    def test_a_systemd_credential_works_through_the_controller_and_is_refused_without_one(self) -> None:
        credentials = Path(self.db.path).resolve().parent / "credentials"
        credentials.mkdir(mode=0o700)
        (credentials / "forgecommand-oidc-secret").write_text(CLIENT_SECRET)
        os.chmod(credentials / "forgecommand-oidc-secret", 0o400)
        flags = [flag if not flag.startswith("file:") else "systemd:forgecommand-oidc-secret" for flag in self.flags]
        with patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": str(credentials)}):
            code, out, err = self.cli("sign-in", "oidc", "configure", *flags, "--yes")
            self.assertEqual(1, code, out + err)                                                       # no controller is running: a systemd credential cannot be tested from here
            self.assertIn("can be read only by the running controller", out + err)
            self.assertEqual(0, self.store().current().version)
            self.assertEqual([], self.provider.requests)
            self.start_controller()
            code, out, err = self.cli("sign-in", "oidc", "configure", *flags, "--yes")
            self.assertEqual(0, code, out + err)
        self.assertEqual(["systemd:forgecommand-oidc-secret"], self.asked_here)
        self.assertEqual("systemd:forgecommand-oidc-secret", self.store().current().oidc["client_secret_source"])

    def test_only_the_operating_system_user_may_use_the_socket_and_a_bad_body_is_refused(self) -> None:
        import http.client
        import socket
        self.start_controller()
        from forgecommand.service import read_control_socket_record
        path = read_control_socket_record(Path(self.db.path).parent)

        class Connection(http.client.HTTPConnection):
            def connect(self) -> None:
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.connect(path)
        for body, words in ((b'{"config": {"issuer": "http://id.example.test"}}', "https://"), (b'{"config": 5}', "named values"), (b"[]", "named values")):
            connection = Connection("localhost")
            connection.request("POST", "/api/v1/sign-in/oidc/test", body=body, headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            answer = json.loads(response.read())
            connection.close()
            self.assertEqual(400, response.status, answer)
            self.assertIn(words, answer["message"])
        self.assertEqual([], self.provider.requests)
        self.assertEqual([], self.asked_here)


class SecretPlaceTests(OidcCliWorld):
    def test_a_secret_outside_the_private_directory_is_refused_and_nothing_is_sent(self) -> None:
        stray = Path(self.db.path).resolve().parent / "credential-key"
        stray.write_text("controller key\n")
        os.chmod(stray, 0o600)
        flags = [flag if flag != f"file:{self.secret_file}" else f"file:{stray}" for flag in self.flags]
        code, out, err = self.cli("sign-in", "oidc", "configure", *flags, "--yes")
        self.assertEqual(1, code, out + err)
        self.assertIn("directly inside", out + err)
        self.assertEqual([item for item in self.provider.requests if item["path"] == "/token"], [])
        self.assertEqual(0, self.store().current().version)

    def test_configure_makes_the_private_directory_when_it_is_missing_and_show_names_it(self) -> None:
        shutil.rmtree(self.directory)
        code, out, err = self.cli("sign-in", "oidc", "configure", *self.flags, "--yes")
        self.assertEqual(1, code)                                                                      # (the secret file is gone with the directory)
        self.assertEqual(0o700, self.directory.stat().st_mode & 0o777)
        code, out, err = self.cli("sign-in", "oidc", "show", json_output=False)
        self.assertIn(f"directly inside {self.directory}", out)


class TestAndDisableTests(OidcCliWorld):
    def test_test_checks_without_saving_and_with_nothing_set_up_says_how(self) -> None:
        code, out, err = self.cli("sign-in", "oidc", "test", *self.flags)
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertEqual(("PASSED", True), (result["status"], result["ok"]))
        self.assertEqual(0, self.store().current().version)
        code, out, err = self.cli("sign-in", "oidc", "test", *self.flags, json_output=False)
        self.assertIn("The test passed. Nothing was saved.", out)
        self.assertIn("OK: Token exchange", out)
        self.assertIn("forgecommand sign-in oidc configure", out)
        code, out, err = self.cli("sign-in", "oidc", "test")
        self.assertEqual(1, code)
        self.assertIn("not set up", out + err)

    def test_test_without_flags_checks_the_saved_setting_and_reports_a_failure(self) -> None:
        self.assertEqual(0, self.configure("--yes")[0])
        self.assertEqual("PASSED", json.loads(self.cli("sign-in", "oidc", "test")[1])["status"])
        self.provider.secret = "rotated-at-the-provider"
        code, out, err = self.cli("sign-in", "oidc", "test", json_output=False)
        self.assertEqual(1, code)
        self.assertIn("The test did not pass. Nothing was saved.", out)
        self.assertIn("Problem: Token exchange", out)
        self.assertIn("Fix the problem named above", out)

    def test_disable_shows_what_happens_asks_and_turns_it_off(self) -> None:
        self.assertEqual(0, self.configure("--yes")[0])
        code, out, err = self.cli("sign-in", "oidc", "disable", answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertEqual(("CHANGED", False, 2), (result["status"], result["configured"], result["version"]))
        self.assertIn("Everyone signed in through the identity provider is signed out", err)
        self.assertIsNone(self.store().current().oidc)
        code, out, err = self.cli("sign-in", "oidc", "disable", "--yes")
        self.assertEqual("UNCHANGED", json.loads(out)["status"])
        self.assertEqual(2, self.store().current().version)

    def test_disable_declined_changes_nothing(self) -> None:
        self.assertEqual(0, self.configure("--yes")[0])
        code, out, err = self.cli("sign-in", "oidc", "disable", answers=["n"], terminal=True)
        self.assertEqual("DECLINED", json.loads(out)["status"])
        self.assertIsNotNone(self.store().current().oidc)


class NewProjectDefaultTests(OidcCliWorld):
    def test_settings_set_changes_the_default_with_a_confirmation(self) -> None:
        code, out, err = self.cli("settings", "set", NEW_PROJECTS_DEFAULT, "cloud", answers=["y"], terminal=True)
        self.assertEqual(0, code, out + err)
        result = json.loads(out)
        self.assertEqual(("CHANGED", "cloud"), (result["status"], result["settings"][NEW_PROJECTS_DEFAULT]))
        self.assertIn("New projects on the request form: local", err)
        self.assertEqual("cloud", self.store().current().new_projects_default)
        code, out, err = self.cli("settings", "set", NEW_PROJECTS_DEFAULT, "sometimes", "--yes")
        self.assertEqual(1, code)
        self.assertIn("either local or cloud", out + err)

    def test_show_names_the_default_and_the_provider_in_words(self) -> None:
        code, out, err = self.cli("settings", "show", json_output=False)
        self.assertIn("New projects on the request form: cloud is not pre-selected (the person chooses)", out)
        self.assertIn("Sign-in with an identity provider: off", out)
        self.assertEqual(0, self.cli("settings", "set", NEW_PROJECTS_DEFAULT, "cloud", "--yes")[0])
        self.assertEqual(0, self.configure("--yes")[0])
        code, out, err = self.cli("settings", "show", json_output=False)
        self.assertIn("New projects on the request form: cloud planning and review is pre-selected", out)
        self.assertIn("Sign-in with an identity provider: on (Example ID)", out)
        self.assertNotIn(CLIENT_SECRET, out)


if __name__ == "__main__":
    unittest.main()
