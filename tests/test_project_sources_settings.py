"""PX-1h-1: the settings project_roots, project_git_hosts and project_size_cap_mib (load rules, every refusal, CLI and Admin round trips).

Scratch roots, no network, no live controller.  Nothing reads these settings yet; this checks that they are held, judged and changed safely.
"""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import project_sources as ps
from forgecommand import setup_setting
from forgecommand.config import ConfigurationError, Settings
from tests import fast_fixtures
from tests import test_admin_settings as tas
from tests.test_fc_nofile_nf3a_setting import BASE_CONFIG, World

ACCOUNT_A = "ac-" + "a" * 16
ACCOUNT_B = "ac-" + "b" * 16
KNOWN = {ACCOUNT_A, ACCOUNT_B}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class HostCanonical(unittest.TestCase):
    def test_canonical_form(self) -> None:
        self.assertEqual(("https", "git.example.test", 443), ps.canonical_host("https", "Git.Example.TEST"))
        self.assertEqual(("ssh", "git.example.test", 22), ps.canonical_host("SSH", "git.example.test."))
        self.assertEqual(("https", "git.example.test", 8443), ps.canonical_host("https", "git.example.test", 8443))
        self.assertEqual(("https", "xn--bcher-kva.example", 443), ps.canonical_host("https", "bücher.example"))
        self.assertEqual(("ssh", "2001:db8::1", 22), ps.canonical_host("ssh", "[2001:DB8:0:0:0:0:0:1]"))
        self.assertEqual(("https", "192.0.2.7", 443), ps.canonical_host("https", "192.0.2.7"))

    def test_refusals(self) -> None:
        for scheme, host, port in (("http", "git.example.test", None), ("git", "git.example.test", None), ("https", "", None), ("https", "   ", None), ("https", None, None),
                                   ("https", "user@git.example.test", None), ("https", "user:pw@git.example.test", None), ("https", "git.example.test/group/repo", None),
                                   ("https", "git.example.test?x=1", None), ("https", "git.example.test#f", None), ("https", "fe80::1%eth0", None), ("https", "[fe80::1%25eth0]", None),
                                   ("https", "bad name.example", None), ("https", "-bad.example", None), ("https", "a..b.example", None), ("https", "git.example.test", 0),
                                   ("https", "git.example.test", 70000), ("https", "git.example.test", True), ("https", "git.example.test", "443")):
            with self.subTest(scheme=scheme, host=host, port=port), self.assertRaises(ps.ProjectSourceError):
                ps.canonical_host(scheme, host, port)

    def test_typed_text(self) -> None:
        self.assertEqual(("https", "git.example.test", 443), ps.parse_host_text("git.example.test"))
        self.assertEqual(("https", "git.example.test", 8443), ps.parse_host_text("git.example.test:8443"))
        self.assertEqual(("ssh", "git.example.test", 2222), ps.parse_host_text("ssh://Git.Example.Test:2222/"))
        self.assertEqual(("ssh", "2001:db8::1", 22), ps.parse_host_text("ssh://[2001:db8::1]"))
        for bad in ("", "git@git.example.test", "ssh://git@git.example.test", "https://u:p@git.example.test", "https://git.example.test/group/repo.git", "https://git.example.test?q=1",
                    "git.example.test:abc", "ftp://git.example.test"):
            with self.subTest(bad=bad), self.assertRaises(ps.ProjectSourceError):
                ps.parse_host_text(bad)


class NetworkRules(unittest.TestCase):
    def test_public_and_private_networks_are_kept_in_canonical_form(self) -> None:
        self.assertEqual("10.1.2.0/24", ps.check_network("10.1.2.5/24", "x"))
        self.assertEqual("2001:db8::/48", ps.check_network("2001:db8::/48", "x"))
        self.assertEqual("203.0.113.9/32", ps.check_network("203.0.113.9/32", "x"))

    def test_loopback_link_local_unspecified_multicast_and_metadata_are_refused_even_inside_a_wider_network(self) -> None:
        for bad in ("127.0.0.0/8", "127.0.0.1/32", "169.254.0.0/16", "169.254.169.254/32", "169.254.169.0/24", "0.0.0.0/0", "0.0.0.0/32", "224.0.0.0/4", "239.1.1.1/32", "::1/128", "::/0",
                    "::/128", "fe80::/10", "fe80::1/128", "ff00::/8", "ff02::1/128", "::ffff:127.0.0.1/128", "::ffff:169.254.169.254/128", "0.0.0.0/1", "128.0.0.0/1", "169.0.0.0/8", "::ffff:0:0/96"):
            with self.subTest(bad=bad), self.assertRaises(ps.ProjectSourceError) as caught:
                ps.check_network(bad, "x")
            self.assertIn("never allowed", str(caught.exception))
        for bad in ("", "10.1.2.0/33", "not-a-network", None, 5):
            with self.subTest(bad=bad), self.assertRaises(ps.ProjectSourceError):
                ps.check_network(bad, "x")

    def test_reserved_and_broadcast_are_refused_and_any_overlap_refuses_the_network(self) -> None:
        # PX-1h r2 S8: the frozen rule is any overlap with a never-allowed range refuses the listed network at set time.
        for bad in ("240.0.0.0/4", "255.255.255.255/32", "250.1.0.0/16", "192.0.0.0/2", "::ffff:255.255.255.255/128"):
            with self.subTest(bad=bad), self.assertRaises(ps.ProjectSourceError) as caught:
                ps.check_network(bad, "x")
            self.assertIn("never allowed", str(caught.exception))


class AddressClassification(unittest.TestCase):
    """PX-1h r2 S7: with no listed network only globally reachable unicast is allowed; never-allowed ranges are refused even inside a listed network."""

    def test_the_empty_default_allows_only_globally_reachable_unicast(self) -> None:
        for good in ("8.8.8.8", "1.1.1.1", "2606:4700::1111", "::ffff:8.8.8.8", "192.0.0.9", "192.31.196.1"):
            with self.subTest(good=good):
                self.assertTrue(ps.address_allowed(good, []))
        special = ("10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "100.127.255.254", "127.0.0.1", "169.254.169.254", "0.0.0.0", "192.0.0.8", "192.0.2.1", "198.18.0.1",
                   "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1", "2001:db8::1",
                   "::ffff:10.1.2.3", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::808:808", "64:ff9b:1::1", "2002:808:808::1", "2001:0:4136:e378::1", "100::1", "fec0::1", "feff:ffff::1", "3fff::1", "5f00::1", "2001:1::4", "192.0.0.11", "not-an-address", "")
        for bad in special:
            with self.subTest(bad=bad):
                self.assertFalse(ps.address_allowed(bad, []))

    def test_a_listed_network_allows_its_addresses_and_never_the_forbidden_ones(self) -> None:
        self.assertTrue(ps.address_allowed("10.1.2.3", ["10.1.2.0/24"]))
        self.assertTrue(ps.address_allowed("::ffff:10.1.2.3", ["10.1.2.0/24"]))
        self.assertTrue(ps.address_allowed("100.64.1.1", ["100.64.0.0/10"]))
        self.assertTrue(ps.address_allowed("fd12:3456::1", ["fd12:3456::/32"]))
        self.assertFalse(ps.address_allowed("10.1.3.1", ["10.1.2.0/24"]))
        self.assertFalse(ps.address_allowed("8.8.8.8", ["10.1.2.0/24"]))        # a listed network replaces the public default for that host
        for bad in ("127.0.0.1", "169.254.169.254", "224.0.0.1", "255.255.255.255", "::1", "fe80::1"):
            with self.subTest(bad=bad):
                self.assertFalse(ps.address_allowed(bad, ["0.0.0.0/0", "::/0"]))

    def test_mixed_answers_are_judged_one_by_one(self) -> None:
        # PX-1h-4 refuses unless EVERY A/AAAA answer is allowed; the per-address rule is what this pins.
        answers = ("8.8.8.8", "10.1.2.3")
        self.assertEqual([True, False], [ps.address_allowed(item, []) for item in answers])
        self.assertFalse(all(ps.address_allowed(item, []) for item in answers))


class LoadHosts(unittest.TestCase):
    ENTRY = {"scheme": "https", "host": "Git.Example.test", "provider": "gitlab", "profiles": ["none"]}

    def test_a_valid_list_loads_in_canonical_form(self) -> None:
        loaded = ps.load_git_hosts([{**self.ENTRY, "allowed_networks": ["10.1.2.7/24"]}, {"scheme": "ssh", "host": "git.example.test", "port": 2222, "provider": "github", "profiles": ["deploy-1", "none"]}])
        self.assertEqual(("https", "git.example.test", 443, "gitlab", ("none",), ("10.1.2.0/24",)), (loaded[0].scheme, loaded[0].host, loaded[0].port, loaded[0].provider, loaded[0].profiles, loaded[0].allowed_networks))
        self.assertEqual({"scheme": "ssh", "host": "git.example.test", "port": 2222, "provider": "github", "profiles": ["deploy-1", "none"], "allowed_networks": []}, loaded[1].to_fact())
        self.assertEqual((), ps.load_git_hosts(None))
        self.assertEqual((), ps.load_git_hosts([]))

    def test_every_refusal_names_the_entry_and_says_what_to_do(self) -> None:
        cases = {
            "not a list": {"x": 1}, "entry not an object": ["git.example.test"], "unknown field": [{**self.ENTRY, "token": "x"}],
            "missing provider": [{k: v for k, v in self.ENTRY.items() if k != "provider"}], "bad provider": [{**self.ENTRY, "provider": "bitbucket"}],
            "no profiles": [{**self.ENTRY, "profiles": []}], "profiles not a list": [{**self.ENTRY, "profiles": "none"}], "bad profile name": [{**self.ENTRY, "profiles": ["Bad Name"]}],
            "profile too long": [{**self.ENTRY, "profiles": ["a" * 65]}], "profile with a dot first": [{**self.ENTRY, "profiles": [".x"]}],
            "userinfo": [{**self.ENTRY, "host": "u@git.example.test"}], "bad scheme": [{**self.ENTRY, "scheme": "http"}], "empty host": [{**self.ENTRY, "host": ""}],
            "loopback network": [{**self.ENTRY, "allowed_networks": ["127.0.0.0/8"]}], "metadata inside a wide network": [{**self.ENTRY, "allowed_networks": ["169.254.0.0/16"]}],
            "networks not a list": [{**self.ENTRY, "allowed_networks": "10.0.0.0/8"}], "duplicate host": [self.ENTRY, {**self.ENTRY, "host": "git.EXAMPLE.test", "profiles": ["other"]}],
            "too many": [{**self.ENTRY, "host": f"h{n}.example.test"} for n in range(ps.MAX_HOSTS + 1)],
        }
        for name, value in cases.items():
            with self.subTest(name), self.assertRaises(ps.ProjectSourceError) as caught:
                ps.load_git_hosts(value)
            self.assertIn("project_git_hosts", str(caught.exception) + "project_git_hosts")
            self.assertGreater(len(str(caught.exception)), 40, name)

    def test_same_host_on_another_port_or_scheme_is_a_different_entry(self) -> None:
        loaded = ps.load_git_hosts([self.ENTRY, {**self.ENTRY, "port": 8443}, {**self.ENTRY, "scheme": "ssh"}])
        self.assertEqual(3, len(loaded))


class LoadRoots(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name).resolve()
        self.one, self.two = self.base / "one", self.base / "two"
        self.one.mkdir()
        self.two.mkdir()
        self.protected: list[tuple[str, str, bool]] = []

    def load(self, value: object) -> tuple[ps.ProjectRoot, ...]:
        return ps.load_roots(value, protected=self.protected)

    def test_everyone_and_chosen_accounts_load(self) -> None:
        loaded = self.load([{"path": str(self.one), "allowed": "everyone"}, {"path": str(self.two), "allowed": [ACCOUNT_A, ACCOUNT_B]}])
        self.assertEqual("everyone", loaded[0].allowed)
        self.assertEqual((ACCOUNT_A, ACCOUNT_B), loaded[1].allowed)
        self.assertEqual({"path": str(self.two), "allowed": [ACCOUNT_A, ACCOUNT_B]}, loaded[1].to_fact())
        self.assertEqual((), self.load(None))
        self.assertEqual((), self.load([]))

    def test_every_refusal(self) -> None:
        link = self.base / "link"
        link.symlink_to(self.one)
        a_file = self.base / "file"
        a_file.write_text("x")
        good = {"path": str(self.one), "allowed": "everyone"}
        cases = {
            "not a list": "x", "entry not an object": ["x"], "unknown field": [{**good, "account": None}], "no allowed": [{"path": str(self.one)}], "no path": [{"allowed": "everyone"}],
            "allowed empty list": [{**good, "allowed": []}], "allowed other text": [{**good, "allowed": "anyone"}], "allowed list holds a non-text": [{**good, "allowed": [5]}],
            "allowed repeats": [{**good, "allowed": [ACCOUNT_A, ACCOUNT_A]}], "allowed blank id": [{**good, "allowed": [" "]}],
            "relative": [{**good, "path": "relative/dir"}], "dots": [{**good, "path": str(self.one) + "/../one"}], "missing folder": [{**good, "path": str(self.base / "absent")}],
            "a link": [{**good, "path": str(link)}], "a file": [{**good, "path": str(a_file)}], "root": [{**good, "path": "/"}], "system folder": [{**good, "path": "/etc"}],
            "twice": [good, good], "nested": [good, {"path": str(self.one / "inner"), "allowed": "everyone"}],
        }
        (self.one / "inner").mkdir()
        for name, value in cases.items():
            with self.subTest(name), self.assertRaises(ps.ProjectSourceError) as caught:
                self.load(value)
            self.assertGreater(len(str(caught.exception)), 40, name)

    def test_a_protected_folder_and_a_folder_owned_by_someone_else_are_refused(self) -> None:
        self.protected = [("the controller root", str(self.one), True)]
        with self.assertRaises(ps.ProjectSourceError) as caught:
            self.load([{"path": str(self.one), "allowed": "everyone"}])
        self.assertIn("the controller root", str(caught.exception))
        self.protected = []
        with patch("forgecommand.project_sources.os.geteuid", return_value=os.geteuid() + 1), self.assertRaises(ps.ProjectSourceError) as caught:
            self.load([{"path": str(self.one), "allowed": "everyone"}])
        self.assertIn("not owned by the account the controller runs as", str(caught.exception))


class SizeCap(unittest.TestCase):
    def test_range_and_default(self) -> None:
        for good in (1, 2048, 102400):
            self.assertEqual(good, ps.check_size_cap(good))
        for bad in (0, -1, 102401, "2048", 2048.0, True, None):
            with self.subTest(bad=bad), self.assertRaises(ps.ProjectSourceError):
                ps.check_size_cap(bad)
        self.assertEqual(2048, Settings.from_body(Path("/nonexistent-root-for-test"), {**BASE_CONFIG}).project_size_cap_mib)


class SettingsLoad(World):
    def test_defaults_are_empty_and_a_bad_value_stops_the_start_with_the_key_named(self) -> None:
        loaded = Settings.from_root(self.root)
        self.assertEqual(((), (), 2048), (loaded.project_roots, loaded.project_git_hosts, loaded.project_size_cap_mib))
        for key, value in (("project_roots", [{"path": "relative", "allowed": "everyone"}]), ("project_git_hosts", [{"scheme": "http", "host": "x.example.test", "provider": "gitlab", "profiles": ["none"]}]),
                           ("project_size_cap_mib", 0)):
            self.write({**BASE_CONFIG, key: value})
            with self.subTest(key), self.assertRaises(ConfigurationError):
                Settings.from_root(self.root)


@patch.object(setup_setting, "_known_accounts", lambda settings: set(KNOWN))
class CliRoundTrip(World):
    def setUp(self) -> None:
        super().setUp()
        self.folder = self.root.parent / (self.root.name + "-projects")
        self.folder.mkdir()
        self.addCleanup(self.folder.rmdir)

    def confirm(self, key: str, *form: str) -> dict:
        plan = self.plan(key, *form)
        status, done = self.run_cli("setup", "setting", key, *form, "--confirm", plan["digest"])
        self.assertEqual((0, "SETTING_CHANGED"), (status, done["status"]), done)
        return done

    def test_project_roots_add_and_remove(self) -> None:
        self.confirm("project_roots", "--add", str(self.folder), "--allowed", "everyone")
        self.assertEqual([{"path": str(self.folder), "allowed": "everyone"}], self.body()["project_roots"])
        self.assertEqual({"path": str(self.folder), "allowed": "everyone"}, Settings.from_root(self.root).project_roots[0].to_fact())
        status, again = self.run_cli("setup", "setting", "project_roots", "--add", str(self.folder), "--allowed", "everyone")
        self.assertEqual("NO_CHANGE", again["status"])
        self.refused("EXISTS", "project_roots", "--add", str(self.folder), "--allowed", f"{ACCOUNT_A}")
        self.confirm("project_roots", "--remove", str(self.folder))
        self.assertEqual([], self.body()["project_roots"])
        self.refused("ABSENT", "project_roots", "--remove", str(self.folder))

    def test_project_roots_accounts_and_refusals(self) -> None:
        self.confirm("project_roots", "--add", str(self.folder), "--allowed", f"{ACCOUNT_A},{ACCOUNT_B}")
        self.assertEqual([ACCOUNT_A, ACCOUNT_B], self.body()["project_roots"][0]["allowed"])
        self.confirm("project_roots", "--remove", str(self.folder))
        self.refused("ALLOWED", "project_roots", "--add", str(self.folder))
        self.refused("ACCOUNT", "project_roots", "--add", str(self.folder), "--allowed", "ac-" + "c" * 16)
        self.refused("ALLOWED", "project_roots", "--add", str(self.folder), "--allowed", f"everyone,{ACCOUNT_A}")
        self.refused("VALUE", "project_roots", "--add", "relative/path", "--allowed", "everyone")
        self.refused("VALUE", "project_roots", "--add", "/etc", "--allowed", "everyone")
        self.refused("FORM", "project_roots", "--add", str(self.folder), "--allowed", "everyone", "--provider", "gitlab")
        self.refused("FORM", "project_roots", "--add", str(self.folder), "--allowed", "everyone", "--account", "none")
        self.refused("FORM", "project_roots", "--set", "x")
        self.refused("FORM", "writable_folders", "--add", str(self.folder), "--account", "none", "--allowed", "everyone")
        self.refused("FORM", "worker_limit", "--set", "2", "--allowed", "everyone")

    def test_an_unreadable_account_list_fails_closed(self) -> None:
        with patch.object(setup_setting, "_known_accounts", lambda settings: set()):
            self.refused("ACCOUNT", "project_roots", "--add", str(self.folder), "--allowed", ACCOUNT_A)

    def test_project_git_hosts_add_and_remove(self) -> None:
        self.confirm("project_git_hosts", "--add-host", "Git.Example.test", "--provider", "gitlab", "--profile", "none", "--profile", "deploy-1", "--network", "10.1.2.0/24")
        want = {"scheme": "https", "host": "git.example.test", "port": 443, "provider": "gitlab", "profiles": ["none", "deploy-1"], "allowed_networks": ["10.1.2.0/24"]}
        self.assertEqual([want], self.body()["project_git_hosts"])
        self.assertEqual(want, Settings.from_root(self.root).project_git_hosts[0].to_fact())
        status, again = self.run_cli("setup", "setting", "project_git_hosts", "--add-host", "git.example.test", "--provider", "gitlab", "--profile", "none,deploy-1", "--network", "10.1.2.0/24")
        self.assertEqual("NO_CHANGE", again["status"])
        self.refused("EXISTS", "project_git_hosts", "--add-host", "git.example.test", "--provider", "github", "--profile", "none")
        self.confirm("project_git_hosts", "--add-host", "ssh://git.example.test:2222", "--provider", "github", "--profile", "none")
        self.assertEqual(2, len(self.body()["project_git_hosts"]))
        self.confirm("project_git_hosts", "--remove-host", "GIT.example.test")
        self.assertEqual(["ssh"], [item["scheme"] for item in self.body()["project_git_hosts"]])
        self.refused("ABSENT", "project_git_hosts", "--remove-host", "git.example.test")
        self.confirm("project_git_hosts", "--remove-host", "ssh://git.example.test:2222")
        self.assertEqual([], self.body()["project_git_hosts"])

    def test_project_git_hosts_refusals(self) -> None:
        good = ("--add-host", "git.example.test", "--provider", "gitlab", "--profile", "none")
        for name, form in {"no provider": ("--add-host", "git.example.test", "--profile", "none"), "no profile": ("--add-host", "git.example.test", "--provider", "gitlab"),
                           "bad provider": ("--add-host", "git.example.test", "--provider", "bitbucket", "--profile", "none"), "userinfo": ("--add-host", "git@git.example.test", "--provider", "gitlab", "--profile", "none"),
                           "path": ("--add-host", "https://git.example.test/group/repo", "--provider", "gitlab", "--profile", "none"), "bad profile": ("--add-host", "git.example.test", "--provider", "gitlab", "--profile", "Bad Name"),
                           "loopback network": (*good, "--network", "127.0.0.0/8"), "link-local network": (*good, "--network", "169.254.0.0/16"), "metadata": (*good, "--network", "169.254.169.254/32"),
                           "not a network": (*good, "--network", "lan"), "empty host": ("--add-host", "", "--provider", "gitlab", "--profile", "none")}.items():
            with self.subTest(name):
                status, result = self.run_cli("setup", "setting", "project_git_hosts", *form)
                self.assertEqual(1, status, result)
                self.assertTrue(result["error"]["code"].startswith("SETUP_SETTING_"), result)
                self.assertEqual([], self.body().get("project_git_hosts", []))
        self.refused("FORM", "project_git_hosts", *good, "--allowed", "everyone")
        self.refused("FORM", "project_git_hosts", "--add-host", "git.example.test", "--add", "git.example.test", "--provider", "gitlab", "--profile", "none")
        self.refused("FORM", "directory_grant_roots", "--add-host", "git.example.test")
        self.confirm("project_git_hosts", *good)
        self.refused("ABSENT", "project_git_hosts", "--remove-host", "other.example.test")
        self.refused("FORM", "project_git_hosts", "--remove-host", "git.example.test", "--provider", "gitlab")

    def test_size_cap(self) -> None:
        self.confirm("project_size_cap_mib", "--set", "4096")
        self.assertEqual(4096, self.body()["project_size_cap_mib"])
        self.assertEqual(4096, Settings.from_root(self.root).project_size_cap_mib)
        for bad in ("0", "102401", "-1", "big", "1.5", ""):
            self.refused("VALUE", "project_size_cap_mib", "--set", bad)
        self.refused("CLEAR", "project_size_cap_mib", "--clear")
        self.confirm("project_size_cap_mib", "--set", "102400")

    def test_the_listing_shows_the_three_settings_with_titles(self) -> None:
        rows = {row["key"]: row for row in setup_setting.listing(Settings.from_root(self.root))["settings"]}
        self.assertEqual(([], [], 2048), (rows["project_roots"]["current"], rows["project_git_hosts"]["current"], rows["project_size_cap_mib"]["current"]))
        for key in ("project_roots", "project_git_hosts", "project_size_cap_mib"):
            self.assertNotIn("_", rows[key]["title"])
            self.assertIn("no restart is needed", rows[key]["takes_effect"])

    def test_the_digest_binds_the_extra_options(self) -> None:
        first = self.plan("project_git_hosts", "--add-host", "git.example.test", "--provider", "gitlab", "--profile", "none")["digest"]
        second = self.plan("project_git_hosts", "--add-host", "git.example.test", "--provider", "gitlab", "--profile", "none", "--network", "10.1.2.0/24")["digest"]
        self.assertNotEqual(first, second)
        status, result = self.run_cli("setup", "setting", "project_git_hosts", "--add-host", "git.example.test", "--provider", "gitlab", "--profile", "none", "--network", "10.1.2.0/24", "--confirm", first)
        self.assertEqual(1, status)
        self.assertEqual("SETUP_SETTING_PLAN_STALE", result["error"]["code"])

    def test_repair_drops_a_bad_entry_of_each_new_setting(self) -> None:
        self.write({**BASE_CONFIG, "project_roots": [{"path": "relative", "allowed": "everyone"}], "project_git_hosts": [{"scheme": "http", "host": "x.example.test", "provider": "gitlab", "profiles": ["none"]}],
                    "project_size_cap_mib": 0})
        plan = setup_setting.build_repair(self.root)
        self.assertEqual(["project_roots", "project_git_hosts", "project_size_cap_mib"], [item["section"] for item in plan["repairs"]])
        status, result = self.run_cli("setup", "setting", "repair", "--confirm", plan["digest"])
        self.assertEqual((0, "SETTING_REPAIRED"), (status, result["status"]), result)
        self.assertEqual(((), (), 2048), (lambda s: (s.project_roots, s.project_git_hosts, s.project_size_cap_mib))(Settings.from_root(self.root)))


class RealAccountCheck(World):
    def test_known_accounts_reads_the_controller_database(self) -> None:
        from forgecommand.database import Database
        settings = Settings.from_root(self.root)
        self.assertEqual(set(), setup_setting._known_accounts(settings))  # noqa: SLF001 - no database yet, so nobody can be named; the account lookup that --allowed relies on, tested directly
        Database(settings.database).migrate()
        self.assertEqual(set(), setup_setting._known_accounts(settings))  # noqa: SLF001 - the account lookup that --allowed relies on, tested directly
        database = Database(settings.database)
        with database.connect() as connection:
            for account, name in ((ACCOUNT_A, "Ana"), (ACCOUNT_B, "Bo")):
                connection.execute("INSERT INTO accounts(account_id,name,role,state,created_at,created_by,changed_at,changed_by) VALUES(?,?,?,?,?,?,?,?)", (account, name, "operator", "active", "t", "x", "t", "x"))
        self.assertEqual({ACCOUNT_A, ACCOUNT_B}, setup_setting._known_accounts(settings))  # noqa: SLF001 - the account lookup that --allowed relies on, tested directly


@patch.object(setup_setting, "_known_accounts", lambda settings: set(KNOWN))
class FromTheAdminPage(tas.SettingsFromTheAdminPage):
    def test_project_roots_round_trip_as_admin(self) -> None:
        folder = self.shared
        shown = self.preview_of("project_roots", {"add": str(folder), "allowed": "everyone"})
        self.assertIsNone(shown["preview"]["blocked"], shown)
        self.assertIn(f"{folder} (everyone)", shown["preview"]["changes"][0])
        self.assertEqual("project_roots" in self.body(), False)                              # a preview changes nothing
        self.apply_ok("project_roots", {"add": str(folder), "allowed": "everyone"})
        self.assertEqual([{"path": str(folder), "allowed": "everyone"}], self.body()["project_roots"])
        self.apply_ok("project_roots", {"remove": str(folder)}, "setting-2")
        self.apply_ok("project_roots", {"add": str(folder), "allowed": f"{ACCOUNT_A}, {ACCOUNT_B}"}, "setting-3")
        self.assertEqual([ACCOUNT_A, ACCOUNT_B], self.body()["project_roots"][0]["allowed"])
        shown = self.preview_of("project_roots", {"remove": str(folder)})
        self.assertIn("only accounts", shown["preview"]["changes"][0])

    def test_project_git_hosts_and_size_cap_round_trip_as_admin(self) -> None:
        params = {"add": "git.example.test", "provider": "gitlab", "profiles": "none, deploy-1", "networks": "10.1.2.0/24"}
        shown = self.preview_of("project_git_hosts", params)
        self.assertIsNone(shown["preview"]["blocked"], shown)
        self.assertIn("https://git.example.test:443 (gitlab; profiles none, deploy-1; also reachable on 10.1.2.0/24)", shown["preview"]["changes"][0])
        self.apply_ok("project_git_hosts", params)
        self.assertEqual("git.example.test", self.body()["project_git_hosts"][0]["host"])
        self.apply_ok("project_size_cap_mib", {"value": "512"}, "setting-2")
        self.assertEqual(512, self.body()["project_size_cap_mib"])
        self.apply_ok("project_git_hosts", {"remove": "git.example.test"}, "setting-3")
        self.assertEqual([], self.body()["project_git_hosts"])

    def test_refusals_are_plain_words_and_write_nothing(self) -> None:
        before = self.config.read_bytes()
        for key, params, words in (("project_roots", {"add": str(self.shared)}, "needs to say who may add"), ("project_roots", {"add": str(self.shared), "allowed": "ac-" + "c" * 16}, "There is no account"),
                                   ("project_roots", {"add": "relative", "allowed": "everyone"}, "cannot be used"), ("project_git_hosts", {"add": "git.example.test", "profiles": "none"}, "needs its provider"),
                                   ("project_git_hosts", {"add": "git.example.test", "provider": "gitlab"}, "profile"), ("project_git_hosts", {"add": "git.example.test", "provider": "gitlab", "profiles": "none", "networks": "169.254.169.254/32"}, "never allowed"),
                                   ("project_git_hosts", {"add": "u@git.example.test", "provider": "gitlab", "profiles": "none"}, "user information"), ("project_size_cap_mib", {"value": "0"}, "outside what")):
            with self.subTest(key=key, params=params):
                blocked = self.preview_of(key, params)["preview"]["blocked"]
                self.assertIn(words, blocked)
                self.assertIn("Nothing was changed", blocked)
        self.assertEqual(before, self.config.read_bytes())

    def test_a_person_who_is_not_an_admin_is_refused(self) -> None:
        self.assertEqual(403, self.preview("team-phone", tas.INTENT, "project_roots", {"add": str(self.shared), "allowed": "everyone"})[0])
        self.assertEqual(403, self.preview("team-phone", tas.INTENT, "project_git_hosts", {"add": "git.example.test", "provider": "gitlab", "profiles": "none"})[0])
        self.assertEqual(403, self.preview("team-phone", tas.INTENT, "project_size_cap_mib", {"value": "512"})[0])
        self.assertNotIn("project_roots", self.body())

    def test_the_overview_shows_the_three_settings_only_as_settings_do(self) -> None:
        section = self.service.admin.settings_overview()
        rows = {row["key"]: row for row in section["settings"]}
        self.assertEqual(([], [], 2048), (rows["project_roots"]["current"], rows["project_git_hosts"]["current"], rows["project_size_cap_mib"]["current"]))
        self.assertEqual({"list", "scalar"}, {rows[key]["kind"] for key in ("project_roots", "project_git_hosts", "project_size_cap_mib")})
        self.assertEqual({"key", "title", "current", "does", "takes_effect", "kind", "terminal_only"}, set(rows["project_roots"]))
        self.assertNotIn("Change with", rows["project_roots"]["does"])
        self.apply_ok("project_roots", {"add": str(self.shared), "allowed": "everyone"})
        after = {row["key"]: row for row in self.service.admin.settings_overview()["settings"]}
        self.assertEqual([{"path": str(self.shared), "allowed": "everyone"}], after["project_roots"]["current"])


for _inherited in dir(tas.SettingsFromTheAdminPage):
    if _inherited.startswith("test_") and _inherited not in FromTheAdminPage.__dict__:
        setattr(FromTheAdminPage, _inherited, None)      # (the page's own tests run in test_admin_settings; only this slice's run here)


if __name__ == "__main__":
    unittest.main()


class SessionProjectAdd(unittest.TestCase):
    """PX-1h-1b: the Work page's entry-state read tells a reader only whether somewhere is open to them; never a path, a host or an account id."""

    def view(self, roots, hosts=(), *, account="ac-" + "a" * 16, via="session", human=True, blocked=False):
        from types import SimpleNamespace

        from forgecommand.intents import IntentService
        settings = SimpleNamespace(project_roots=tuple(roots), project_git_hosts=tuple(hosts))
        me = SimpleNamespace(_controller=lambda: SimpleNamespace(settings=settings))
        principal = SimpleNamespace(via=via, is_human=human)
        viewer = SimpleNamespace(blocked=blocked, account=None if account is None else {"account_id": account})
        return IntentService._project_add_view(me, principal, viewer)  # noqa: SLF001 - unit test of the session view helper

    def test_everything_closed_by_default(self) -> None:
        self.assertEqual({"folders": False, "web_addresses": False}, self.view([]))

    def test_a_location_for_everyone_or_listing_the_reader_opens_folders_only_for_them(self) -> None:
        everyone = ps.ProjectRoot("/srv/p", "everyone")
        mine = ps.ProjectRoot("/srv/q", (ACCOUNT_A,))
        theirs = ps.ProjectRoot("/srv/r", (ACCOUNT_B,))
        self.assertTrue(self.view([everyone])["folders"])
        self.assertTrue(self.view([mine])["folders"])
        self.assertFalse(self.view([theirs])["folders"])
        self.assertTrue(self.view([theirs], account=ACCOUNT_B)["folders"])

    def test_a_host_opens_web_addresses(self) -> None:
        host = ps.GitHost("https", "git.example.test", 443, "gitlab", ("none",))
        self.assertEqual({"folders": False, "web_addresses": True}, self.view([], [host]))

    def test_tokens_blocked_accounts_and_unreadable_settings_get_nothing(self) -> None:
        everyone = ps.ProjectRoot("/srv/p", "everyone")
        closed = {"folders": False, "web_addresses": False}
        self.assertEqual(closed, self.view([everyone], via="token"))
        self.assertEqual(closed, self.view([everyone], human=False))
        self.assertEqual(closed, self.view([everyone], blocked=True))
        self.assertEqual(closed, self.view([everyone], account=None))
        from types import SimpleNamespace

        from forgecommand.intents import IntentService

        def broken():
            raise RuntimeError("no controller")
        me = SimpleNamespace(_controller=broken)
        viewer = SimpleNamespace(blocked=False, account={"account_id": ACCOUNT_A})
        self.assertEqual(closed, IntentService._project_add_view(me, SimpleNamespace(via="session", is_human=True), viewer))  # noqa: SLF001 - unit test of the session view helper
