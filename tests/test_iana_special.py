"""PX-1h-4a-i (contract F8r4, F8r5): the pinned IANA special-purpose registry table behind ``project_sources.address_allowed``.

The generated table is checked against the raw files by a second, minimal parser that shares no code with the generator."""
from __future__ import annotations

import datetime
import hashlib
import ipaddress
import re
import unittest
from pathlib import Path

from forgecommand import iana_special, project_sources as ps

RAW = Path(__file__).resolve().parent.parent / "scripts" / "iana"
RAW_FILES = ("iana-ipv4-special-registry-1.csv", "iana-ipv6-special-registry-1.csv")
MAX_AGE_DAYS = 365


def minimal_parse(path: Path) -> list[tuple[str, bool]]:
    """A deliberately separate reader: split lines on commas outside double quotes by hand, no csv module, no generator helper."""
    out: list[tuple[str, bool]] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines()):
        if number == 0 or not line.strip():
            continue
        cells: list[str] = []
        cell, quoted = "", False
        for char in line:
            if char == '"':
                quoted = not quoted
            elif char == "," and not quoted:
                cells.append(cell)
                cell = ""
            else:
                cell += char
        cells.append(cell)
        assert len(cells) == 10, (path.name, number, len(cells))
        reachable = re.sub(r"\s*\[\d+\]$", "", cells[8].strip()) == "True"
        for prefix in re.sub(r"\s*\[\d+\]$", "", cells[0].strip()).split(","):
            out.append((prefix.strip(), reachable))
    return out


def raw_records() -> list[tuple[str, bool]]:
    return [item for name in RAW_FILES for item in minimal_parse(RAW / name)]


class Provenance(unittest.TestCase):
    def test_the_table_equals_the_raw_registry_files(self) -> None:
        raw = raw_records()
        self.assertEqual(51, len(raw), "the pinned snapshot holds 26 IPv4 and 25 IPv6 prefixes")
        self.assertEqual(len(raw), len(iana_special.RECORDS))
        for expected, got in zip(raw, iana_special.RECORDS):
            with self.subTest(prefix=expected[0]):
                self.assertEqual(expected, got)
        self.assertEqual(set(raw), set(iana_special.RECORDS))

    def test_the_raw_files_are_the_pinned_ones(self) -> None:
        self.assertEqual(2, len(iana_special.SOURCES))
        for name, (url, digest) in zip(RAW_FILES, iana_special.SOURCES):
            with self.subTest(file=name):
                self.assertEqual(digest, hashlib.sha256((RAW / name).read_bytes()).hexdigest())
                self.assertTrue(url.startswith("https://www.iana.org/assignments/") and url.endswith(name))
                self.assertIn(digest, (RAW / "SOURCE.md").read_text(encoding="utf-8"))

    def test_quirks_of_the_registry_files_are_read_correctly(self) -> None:
        table = dict(iana_special.RECORDS)
        self.assertIs(False, table["192.0.0.0/24"])         # footnote mark on the prefix
        self.assertIs(True, table["192.0.0.9/32"])
        self.assertIn("192.0.0.170/32", table)               # one record, two prefixes
        self.assertIn("192.0.0.171/32", table)
        self.assertIs(False, table["2002::/16"])             # "N/A [3]" is not True
        self.assertIs(False, table["2001::/32"])             # "N/A [2]"
        self.assertIs(False, table["192.88.99.0/24"])        # an empty cell is not True
        self.assertIs(False, table["2001::/23"])             # "False [1]"

    def test_the_snapshot_is_not_stale(self) -> None:
        """Release-time check: refresh the snapshot before releasing when it is more than a year old."""
        taken = datetime.date.fromisoformat(iana_special.SNAPSHOT_DATE)
        age = (datetime.date.today() - taken).days
        self.assertLessEqual(age, MAX_AGE_DAYS, f"The pinned IANA special-purpose registry snapshot is {age} days old (taken {taken}; the limit is {MAX_AGE_DAYS}). Download the two "
                             "registry files again into scripts/iana/ (see scripts/iana/SOURCE.md), update the Retrieved date there, and rerun python3 scripts/gen_iana_special.py.")


class Classification(unittest.TestCase):
    def test_every_snapshot_prefix_is_judged_by_its_flag_with_longest_prefix_nesting(self) -> None:
        raw = [(ipaddress.ip_network(prefix), reachable) for prefix, reachable in raw_records()]
        reachable_seen = 0
        for network, _flag in raw:
            holders = [(item.prefixlen, flag) for item, flag in raw if item.version == network.version and network.network_address in item]
            expected = max(holders)[1]
            if network.version == 6 and network.network_address not in ipaddress.ip_network("2000::/3"):
                expected = False
            with self.subTest(prefix=str(network)):
                self.assertEqual(expected, ps.address_allowed(str(network.network_address), []))
            reachable_seen += 1 if expected else 0
        self.assertGreater(reachable_seen, 10, "the test must exercise reachable prefixes too")

    def test_a_reachable_exception_inside_a_refused_block_wins_by_longest_prefix(self) -> None:
        self.assertTrue(ps.address_allowed("192.0.0.9", []))
        self.assertTrue(ps.address_allowed("192.0.0.10", []))
        self.assertFalse(ps.address_allowed("192.0.0.11", []))
        self.assertFalse(ps.address_allowed("192.0.0.170", []))
        self.assertTrue(ps.address_allowed("2001:1::1", []))
        self.assertFalse(ps.address_allowed("2001:1::4", []))   # inside 2001::/23, not one of the three reachable anycast addresses

    def test_named_addresses(self) -> None:
        for bad in ("3fff::1", "5f00::1", "fec0::1", "2002::1", "2001:db8::1", "64:ff9b::1", "100::1", "fc00::1", "10.0.0.1", "192.0.2.1", "240.0.0.1"):
            with self.subTest(bad=bad):
                self.assertFalse(ps.address_allowed(bad, []))
        for good in ("8.8.8.8", "2606:4700::1", "192.175.48.1", "2620:4f:8000::1"):
            with self.subTest(good=good):
                self.assertTrue(ps.address_allowed(good, []))

    def test_unlisted_ipv6_outside_global_unicast_is_refused(self) -> None:
        for bad in ("4000::1", "e000::1", "8000::1", "1fff::1"):
            with self.subTest(bad=bad):
                self.assertFalse(ps.address_allowed(bad, []))

    def test_listed_networks_still_decide_when_given(self) -> None:
        self.assertTrue(ps.address_allowed("10.1.2.3", ["10.1.2.0/24"]))
        self.assertFalse(ps.address_allowed("127.0.0.1", ["127.0.0.0/8"]))


if __name__ == "__main__":
    unittest.main()
