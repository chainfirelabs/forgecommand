"""FC-NOFILE NF3f: the ``api_allow_origins`` setting (the browser addresses behind a reverse proxy): one check, browser form, round trip, load, repair and the serve union.  Temporary root, no network."""
from __future__ import annotations

import unittest

from forgecommand import service, setup_setting, workstation_setup as ws
from forgecommand.config import Settings
from forgecommand.errors import ConductorError, ConfigurationError
from tests.test_fc_nofile_nf3a_setting import World

KEY = "api_allow_origins"
REFUSED = ("*", "null", "ftp://ops.example.test", "ops.example.test", "https://user@ops.example.test", "https://ops.example.test/", "https://ops.example.test/path",
           "https://ops.example.test?x=1", "https://ops.example.test#top", "https://", "https://ops.example.test:99999", "")


class OneCheck(unittest.TestCase):
    def test_browser_form(self) -> None:
        for given, wanted in (("HTTPS://OPS.Example.Test", "https://ops.example.test"), ("https://ops.example.test:443", "https://ops.example.test"), ("http://ops.example.test:80", "http://ops.example.test"),
                              ("https://ops.example.test:8443", "https://ops.example.test:8443"), ("http://ops.example.test:443", "http://ops.example.test:443"), ("http://[fd00::5]:8766", "http://[fd00::5]:8766")):
            self.assertEqual(wanted, ws.normalize_api_origin(given), given)

    def test_every_caller_refuses_the_same_things(self) -> None:
        for bad in REFUSED:
            with self.subTest(bad):
                with self.assertRaises(ConfigurationError):
                    ws.validate_api_allow_origins([bad])
                with self.assertRaises(ConductorError):
                    service.validate_allowed_origins((bad,))

    def test_count_and_repeats(self) -> None:
        with self.assertRaises(ConfigurationError):
            ws.validate_api_allow_origins([f"https://h{n}.example.test" for n in range(ws.MAX_API_ORIGINS + 1)])
        with self.assertRaises(ConfigurationError):
            ws.validate_api_allow_origins(["https://ops.example.test", "HTTPS://ops.example.test:443"])


class Setting(World):
    def test_add_shows_the_stored_form_and_round_trips(self) -> None:
        plan = self.plan(KEY, "--add", "HTTPS://Ops.Example.Test:443")
        self.assertEqual(["https://ops.example.test"], plan["changes"][KEY]["after"])
        self.assertEqual(setup_setting.LIVE_BROWSER, plan["takes_effect"])
        status, done = self.run_cli("setup", "setting", KEY, "--add", "HTTPS://Ops.Example.Test:443", "--confirm", plan["digest"])
        self.assertEqual((0, "SETTING_CHANGED"), (status, done["status"]), done)
        self.assertEqual(["https://ops.example.test"], self.body()[KEY])
        self.assertEqual(("https://ops.example.test",), Settings.from_root(self.root).api_allow_origins)
        again = self.run_cli("setup", "setting", KEY, "--add", "https://ops.example.test")
        self.assertEqual("NO_CHANGE", again[1]["status"])
        gone = self.plan(KEY, "--remove", "https://OPS.example.test")
        self.assertEqual([], gone["changes"][KEY]["after"])

    def test_removing_an_address_the_start_line_also_allows_says_it_stays_allowed(self) -> None:
        """Issues row 151: the remove plan names the way to withdraw a start-line address of the same value."""
        from pathlib import Path
        from forgecommand.intents import write_api_listener_record
        self.run_cli("setup", "setting", KEY, "--add", "https://ops.example.test", "--confirm", self.plan(KEY, "--add", "https://ops.example.test")["digest"])
        self.run_cli("setup", "setting", KEY, "--add", "https://other.example.test", "--confirm", self.plan(KEY, "--add", "https://other.example.test")["digest"])
        state = Path(Settings.from_root(self.root).database).parent
        state.mkdir(parents=True, exist_ok=True)
        write_api_listener_record(state, address="127.0.0.1:8766", allowed_origins=("https://ops.example.test", "https://other.example.test"), allowed_hosts=(),
                                  start_line=("https://ops.example.test",))
        kept = self.plan(KEY, "--remove", "https://OPS.example.test")
        self.assertIn("https://ops.example.test stays allowed after this change, because the controller's start line also allows it", kept["note"])
        self.assertIn("forgecommand setup api-listener --no-origins --plan", kept["note"])
        other = self.plan(KEY, "--remove", "https://other.example.test")
        self.assertNotIn("note", other)                         # an address only this list allows is simply gone

    def test_refusals_change_nothing(self) -> None:
        for bad in REFUSED[:-1]:
            if bad == "https://ops.example.test/":      # the setter takes one trailing slash off (RC-ORIGIN-SLASH); the stored form stays strict
                continue
            with self.subTest(bad):
                self.refused("VALUE", KEY, "--add", bad)
        self.refused("ABSENT", KEY, "--remove", "https://nowhere.example.test")
        self.refused("FORM", KEY, "--set", "https://ops.example.test")
        self.refused("FORM", KEY, "--add", "https://ops.example.test", "--account", "none")

    def test_the_sixteenth_plus_one_is_refused(self) -> None:
        self.write({**self.body(), KEY: [f"https://h{n}.example.test" for n in range(ws.MAX_API_ORIGINS)]})
        self.refused("VALUE", KEY, "--add", "https://extra.example.test")

    def test_the_title_and_no_restart(self) -> None:
        self.assertEqual("Dashboard addresses behind a proxy", setup_setting.KEYS[KEY].title)
        self.assertEqual(setup_setting.LIVE_BROWSER, setup_setting.KEYS[KEY].effect)


class LoadAndRepair(World):
    def test_a_bad_saved_entry_fails_the_load_and_repair_drops_only_it(self) -> None:
        self.write({**self.body(), KEY: ["https://ok.example.test", "*", "https://ops.example.test/path", "https://two.example.test"]})
        with self.assertRaises(ConfigurationError) as caught:
            Settings.from_root(self.root)
        self.assertIn("api_allow_origins", str(caught.exception))
        self.assertNotIn("setup:", str(caught.exception))
        status, plan = self.run_cli("setup", "setting", "repair")
        self.assertEqual((4, ["api_allow_origins", "api_allow_origins"]), (status, [item["section"] for item in plan["repairs"]]), plan)
        status, done = self.run_cli("setup", "setting", "repair", "--confirm", plan["digest"])
        self.assertEqual(0, status, done)
        self.assertEqual(["https://ok.example.test", "https://two.example.test"], self.body()[KEY])
        Settings.from_root(self.root)

    def test_a_section_that_is_not_a_list_is_reset(self) -> None:
        self.write({**self.body(), KEY: "https://ops.example.test"})
        status, plan = self.run_cli("setup", "setting", "repair")
        self.assertEqual(4, status, plan)
        self.run_cli("setup", "setting", "repair", "--confirm", plan["digest"])
        self.assertEqual([], self.body()[KEY])


if __name__ == "__main__":
    unittest.main()
