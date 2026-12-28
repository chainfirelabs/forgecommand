"""FC-TRUSTED-PROXY: ``trusted_proxies`` (the gateways whose X-Forwarded-For is believed): the shared client-address helper, the one entry check, load and setter.  No network."""
from __future__ import annotations

import unittest

from forgecommand import service, setup_setting, workstation_setup as ws
from forgecommand.config import Settings
from forgecommand.errors import ConfigurationError
from tests.test_fc_nofile_nf3a_setting import World

KEY = "trusted_proxies"
GATEWAY = "192.0.2.10"
NETS = ("192.0.2.0/24", "2001:db8:1::/48")


class Resolve(unittest.TestCase):
    def test_loopback_peer_is_believed_with_no_list(self) -> None:
        self.assertEqual("198.51.100.7", service.resolve_client_address("127.0.0.1", "198.51.100.7"))
        self.assertEqual("198.51.100.7", service.resolve_client_address("::1", "198.51.100.7"))

    def test_untrusted_peer_header_is_ignored(self) -> None:
        self.assertEqual("203.0.113.9", service.resolve_client_address("203.0.113.9", "198.51.100.7", NETS))
        self.assertEqual(GATEWAY, service.resolve_client_address(GATEWAY, "198.51.100.7"))

    def test_trusted_network_peer_is_believed(self) -> None:
        self.assertEqual("198.51.100.7", service.resolve_client_address(GATEWAY, "198.51.100.7", NETS))
        self.assertEqual("198.51.100.7", service.resolve_client_address(GATEWAY, "198.51.100.7", (GATEWAY,)))

    def test_walk_from_the_right_beats_a_spoofed_leftmost(self) -> None:
        self.assertEqual("198.51.100.7", service.resolve_client_address(GATEWAY, "10.9.9.9, 198.51.100.7", NETS))

    def test_chained_trusted_proxies_are_skipped(self) -> None:
        self.assertEqual("198.51.100.7", service.resolve_client_address(GATEWAY, "198.51.100.7, 192.0.2.20, 127.0.0.1", NETS))

    def test_invalid_entry_stops_the_walk(self) -> None:
        self.assertEqual(GATEWAY, service.resolve_client_address(GATEWAY, "198.51.100.7, not-an-address", NETS))
        self.assertEqual(GATEWAY, service.resolve_client_address(GATEWAY, "198.51.100.7, 192.0.2.20, bogus, 192.0.2.30", NETS))

    def test_nothing_usable_uses_the_peer(self) -> None:
        for header in ("", " , ", "192.0.2.20", "192.0.2.20, 127.0.0.1"):
            self.assertEqual(GATEWAY, service.resolve_client_address(GATEWAY, header, NETS), header)

    def test_ipv6(self) -> None:
        self.assertEqual("2001:db8:ffff::5", service.resolve_client_address("2001:db8:1::1", "2001:db8:ffff::5", NETS))
        self.assertEqual("2001:db8:ffff::5", service.resolve_client_address("2001:db8:1::1", "2001:db8:ffff::5, 2001:db8:1::2", NETS))
        self.assertEqual("2001:db8:2::1", service.resolve_client_address("2001:db8:2::1", "198.51.100.7", NETS))

    def test_mapped_peer_matches_its_ipv4_network(self) -> None:
        self.assertEqual("198.51.100.7", service.resolve_client_address("::ffff:192.0.2.10", "198.51.100.7", NETS))


class OneCheck(unittest.TestCase):
    def test_forms(self) -> None:
        self.assertEqual("192.0.2.0/24", ws.normalize_trusted_proxy("192.0.2.5/24"))
        self.assertEqual("2001:db8::/32", ws.normalize_trusted_proxy("2001:DB8::/32"))
        self.assertEqual("192.0.2.10", ws.normalize_trusted_proxy(" 192.0.2.10 "))

    def test_refusals(self) -> None:
        for bad in ("", "  ", "gateway.example.test", "192.0.2.300", "192.0.2.0/33", "0.0.0.0/0", "::/0", "*", "192.0.2.1, 192.0.2.2", None, 5):
            with self.subTest(bad), self.assertRaises(ConfigurationError):
                ws.normalize_trusted_proxy(bad)

    def test_list(self) -> None:
        for bad in ("192.0.2.1", [f"192.0.2.{n}" for n in range(ws.MAX_TRUSTED_PROXIES + 1)], ["192.0.2.1", "192.0.2.1"]):
            with self.assertRaises(ConfigurationError):
                ws.validate_trusted_proxies(bad)


class Setting(World):
    def test_add_remove_round_trip_and_takes_effect(self) -> None:
        plan = self.plan(KEY, "--add", "192.0.2.5/24")
        self.assertEqual(["192.0.2.0/24"], plan["changes"][KEY]["after"])
        self.assertEqual(setup_setting.RESTART_NEEDED, plan["takes_effect"])
        status, done = self.run_cli("setup", "setting", KEY, "--add", "192.0.2.5/24", "--confirm", plan["digest"])
        self.assertEqual((0, "SETTING_CHANGED"), (status, done["status"]), done)
        self.assertEqual(("192.0.2.0/24",), Settings.from_root(self.root).trusted_proxies)
        self.assertEqual("NO_CHANGE", self.run_cli("setup", "setting", KEY, "--add", "192.0.2.0/24")[1]["status"])
        self.assertEqual([], self.plan(KEY, "--remove", "192.0.2.0/24")["changes"][KEY]["after"])

    def test_refusals_change_nothing(self) -> None:
        for bad in ("gateway.example.test", "0.0.0.0/0", "::/0", "x"):
            with self.subTest(bad):
                self.refused("VALUE", KEY, "--add", bad)
        self.refused("ABSENT", KEY, "--remove", "192.0.2.99")
        self.refused("FORM", KEY, "--set", "192.0.2.1")
        self.refused("FORM", KEY, "--add", "192.0.2.1", "--account", "none")

    def test_a_bad_saved_value_stops_the_load(self) -> None:
        self.write({**self.body(), KEY: ["0.0.0.0/0"]})
        with self.assertRaises(ConfigurationError):
            Settings.from_root(self.root)

    def test_listed(self) -> None:
        row = next(item for item in setup_setting.listing(Settings.from_root(self.root))["settings"] if item["key"] == KEY)
        self.assertEqual([], row["current"])
        self.assertEqual(setup_setting.RESTART_NEEDED, row["takes_effect"])


if __name__ == "__main__":
    unittest.main()
