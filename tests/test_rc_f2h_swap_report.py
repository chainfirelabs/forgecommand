"""RC-F2h (row F-28): a worker says whether its swap is encrypted, the controller keeps it with the machine's facts, and the Admin card says it next to the memory-copy line.

The swap read runs on fake proc and sys trees in a scratch folder.  Neutral names only; nothing here reaches a network or the live controller.  Without node the card scenarios skip.
"""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand.worker import swap_facts
from forgecommand.worker.swap_facts import swap_encrypted
from forgecommand.worker_protocol import ProtocolError, validate
from tests.test_px11_r8_retained_release import setUpModule  # noqa: F401
from tests.test_rc_f2b_card import CardWorld
from tests.test_rc_f2g_worker_reports_copies import RecordingClient, RunnerWorld, folders_module
from tests.test_rc_s7_machine_words import MachineWordsTests
from tests.worker_world import good_report

HEADER = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
SWAP_YES = "Swap on this machine is encrypted."
SWAP_NO = "Swap on this machine is not encrypted, so a copy kept in memory can reach the disk."
SWAP_UNKNOWN = "This machine has not shown whether its swap is encrypted, so a copy kept in memory may reach the disk."


class FakeTree(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(tempfile.mkdtemp(prefix="rc-f2h-"))
        self.addCleanup(shutil.rmtree, self.base, True)
        self.proc, self.sys = self.base / "proc", self.base / "sys"
        (self.sys / "block").mkdir(parents=True)
        self.proc.mkdir()

    def swaps(self, *lines: str) -> None:
        (self.proc / "swaps").write_text(HEADER + "".join(line + "\n" for line in lines), encoding="utf-8")

    def dm(self, number: int, uuid: str, name: str = "", slaves: tuple[str, ...] = ()) -> None:
        folder = self.sys / "devices" / "virtual" / "block" / f"dm-{number}"
        (folder / "dm").mkdir(parents=True)
        (folder / "slaves").mkdir()
        (folder / "dm" / "uuid").write_text(uuid + "\n", encoding="utf-8")
        (folder / "dm" / "name").write_text((name or f"volume{number}") + "\n", encoding="utf-8")
        for slave in slaves:
            (folder / "slaves" / slave).mkdir()
        os.symlink(os.path.join("..", "devices", "virtual", "block", f"dm-{number}"), self.sys / "block" / f"dm-{number}")

    def read(self) -> str:
        return swap_encrypted(self.proc, self.sys)

    def device(self, major: int, minor: int, *parts: str) -> Path:
        """A block device folder under ``sys/devices`` and the ``sys/dev/block/MAJ:MIN`` link to it."""
        folder = self.sys.joinpath("devices", *parts)
        folder.mkdir(parents=True, exist_ok=True)
        (self.sys / "dev" / "block").mkdir(parents=True, exist_ok=True)
        os.symlink(os.path.relpath(folder, self.sys / "dev" / "block"), self.sys / "dev" / "block" / f"{major}:{minor}")
        return folder

    def stat_as(self, path: str, major: int | None, minor: int = 0):
        """A fake ``os.stat``: ``path`` is on device MAJ:MIN (``None`` major: the path cannot be stat'ed); every other path is answered for real."""
        real = os.stat

        def fake(target, *args, **kwargs):
            if str(target) != path:
                return real(target, *args, **kwargs)
            if major is None:
                raise FileNotFoundError(path)
            return types.SimpleNamespace(st_dev=os.makedev(major, minor))
        return patch.object(swap_facts.os, "stat", fake)


class SwapReadTests(FakeTree):
    def test_no_active_swap_reads_yes(self) -> None:
        self.swaps()
        self.assertEqual("yes", self.read())

    def test_a_swap_file_on_a_dm_crypt_device_reads_yes(self) -> None:
        self.dm(0, "CRYPT-LUKS2-0123456789abcdef-cryptroot")
        self.device(254, 0, "virtual", "block", "dm-0")
        self.swaps("/var/swapfile                           file\t\t2097148\t\t0\t\t-2")
        with self.stat_as("/var/swapfile", 254, 0):
            self.assertEqual("yes", self.read(), "a swap file on an encrypted disk reads yes")

    def test_a_swap_file_on_a_plain_partition_reads_no(self) -> None:
        self.device(8, 2, "pci0", "block", "sda", "sda2")
        self.swaps("/var/swapfile                           file\t\t2097148\t\t0\t\t-2")
        with self.stat_as("/var/swapfile", 8, 2):
            self.assertEqual("no", self.read(), "a swap file on a plain partition reads no")

    def test_a_swap_file_on_lvm_over_luks_reads_yes_and_on_lvm_over_a_plain_partition_reads_no(self) -> None:
        self.dm(0, "CRYPT-LUKS2-x", name="luks")
        self.dm(1, "LVM-root", name="vg-root", slaves=("dm-0",))
        self.dm(2, "LVM-plain", name="vg-plain", slaves=("sda3",))
        self.device(254, 1, "virtual", "block", "dm-1")
        self.device(254, 2, "virtual", "block", "dm-2")
        self.swaps("/var/swapfile file 1 0 -2")
        with self.stat_as("/var/swapfile", 254, 1):
            self.assertEqual("yes", self.read())
        with self.stat_as("/var/swapfile", 254, 2):
            self.assertEqual("no", self.read())

    def test_a_swap_file_whose_device_cannot_be_found_reads_unknown(self) -> None:
        self.swaps("/var/swapfile file 1 0 -2")
        with self.stat_as("/var/swapfile", 0, 45):
            self.assertEqual("unknown", self.read(), "no block device behind the filesystem (tmpfs, several-device btrfs, network)")
        with self.stat_as("/var/swapfile", None):
            self.assertEqual("unknown", self.read(), "a file that cannot be stat'ed")
        self.dm(0, "CRYPT-LUKS2-x")      # (a dm device with no /sys/dev/block link is still not found)
        with self.stat_as("/var/swapfile", 254, 0):
            self.assertEqual("unknown", self.read())

    def test_a_swap_file_device_link_out_of_the_sys_tree_is_not_followed(self) -> None:
        outside = self.base / "outside" / "dm-0"
        (outside / "dm").mkdir(parents=True)
        (outside / "dm" / "uuid").write_text("CRYPT-LUKS2-x\n", encoding="utf-8")
        (self.sys / "dev" / "block").mkdir(parents=True)
        os.symlink(outside, self.sys / "dev" / "block" / "254:0")
        self.swaps("/var/swapfile file 1 0 -2")
        with self.stat_as("/var/swapfile", 254, 0):
            self.assertEqual("unknown", self.read())

    def test_a_swap_file_that_cannot_be_read_does_not_hide_a_plain_partition(self) -> None:
        self.swaps("/var/swapfile file 1 0 -2", "/dev/sda2 partition 1 0 -3")
        with self.stat_as("/var/swapfile", None):
            self.assertEqual("no", self.read())

    def test_a_plain_partition_reads_no(self) -> None:
        self.swaps("/dev/sda2                               partition\t2097148\t\t0\t\t-2")
        self.assertEqual("no", self.read())

    def test_a_dm_crypt_device_reads_yes(self) -> None:
        self.dm(0, "CRYPT-LUKS2-0123456789abcdef-cryptswap")
        self.swaps("/dev/dm-0                               partition\t2097148\t\t0\t\t-2")
        self.assertEqual("yes", self.read())

    def test_a_mapper_name_is_found_through_sysfs(self) -> None:
        self.dm(0, "LVM-abc", name="data")
        self.dm(1, "CRYPT-PLAIN-cryptswap", name="cryptswap")
        self.swaps("/dev/mapper/cryptswap                   partition\t2097148\t\t0\t\t-2")
        self.assertEqual("yes", self.read())

    def test_a_mapper_name_sysfs_does_not_know_reads_unknown(self) -> None:
        self.dm(0, "CRYPT-LUKS2-x", name="other")
        self.swaps("/dev/mapper/cryptswap                   partition\t2097148\t\t0\t\t-2")
        self.assertEqual("unknown", self.read())

    def test_lvm_on_luks_reads_yes_and_lvm_on_a_plain_partition_reads_no(self) -> None:
        self.dm(0, "CRYPT-LUKS2-x", name="luks")
        self.dm(1, "LVM-swap", name="vg-swap", slaves=("dm-0",))
        self.dm(2, "LVM-plain", name="vg-plain", slaves=("sda3",))
        self.swaps("/dev/dm-1                               partition\t2097148\t\t0\t\t-2")
        self.assertEqual("yes", self.read())
        self.swaps("/dev/mapper/vg-plain                    partition\t2097148\t\t0\t\t-2")
        self.assertEqual("no", self.read())

    def test_zram_reads_yes(self) -> None:
        (self.sys / "block" / "zram0").mkdir()
        self.swaps("/dev/zram0                              partition\t4194300\t\t0\t\t100")
        self.assertEqual("yes", self.read())

    def zram(self, backing: str | None) -> None:
        (self.sys / "block" / "zram0").mkdir(exist_ok=True)
        if backing is not None:
            (self.sys / "block" / "zram0" / "backing_dev").write_text(backing + "\n", encoding="utf-8")
        self.swaps("/dev/zram0                              partition\t4194300\t\t0\t\t100")

    def test_zram_with_no_writeback_device_reads_yes(self) -> None:
        self.zram("none")
        self.assertEqual("yes", self.read(), "backing_dev none: pages stay in memory")

    def test_zram_with_a_plain_writeback_device_reads_no(self) -> None:
        self.zram("/dev/sdb1")
        self.assertEqual("no", self.read(), "pages can be written to a plain partition")

    def test_zram_with_an_encrypted_writeback_device_reads_yes(self) -> None:
        self.dm(0, "CRYPT-LUKS2-x")
        self.zram("/dev/dm-0")
        self.assertEqual("yes", self.read())

    def test_zram_with_a_writeback_device_that_cannot_be_resolved_reads_unknown(self) -> None:
        for value in ("/dev/mapper/missing", "/dev/dm-9", "/dev/zram1", "somewhere", "/dev/../etc/passwd", ""):
            with self.subTest(value=value):
                self.zram(value)
                self.assertEqual("unknown", self.read())

    def test_one_plain_device_among_encrypted_ones_reads_no_and_one_odd_one_reads_unknown(self) -> None:
        self.dm(0, "CRYPT-LUKS2-x")
        (self.sys / "block" / "zram0").mkdir()
        self.swaps("/dev/dm-0 partition 1 0 -2", "/dev/zram0 partition 1 0 100", "/dev/sda2 partition 1 0 -3")
        self.assertEqual("no", self.read())
        self.swaps("/dev/dm-0 partition 1 0 -2", "/dev/dm-7 partition 1 0 -3")
        self.assertEqual("unknown", self.read())

    def test_unreadable_or_odd_input_reads_unknown(self) -> None:
        self.assertEqual("unknown", self.read(), "no swaps file")
        (self.proc / "swaps").write_text("not a swaps table\n", encoding="utf-8")
        self.assertEqual("unknown", self.read())
        self.swaps("/dev/../etc/passwd partition 1 0 -2")
        self.assertEqual("unknown", self.read())
        self.swaps("/dev/sdb1 something 1 0 -2")
        self.assertEqual("unknown", self.read())
        self.swaps(*["/dev/sdb1 partition 1 0 -2"] * 40)
        self.assertEqual("unknown", self.read(), "more devices than the bound")
        (self.proc / "swaps").write_text(HEADER + "x" * (swap_facts.MAX_SWAPS_BYTES + 1), encoding="utf-8")
        self.assertEqual("unknown", self.read(), "an oversized file is not read")

    def test_a_link_out_of_the_sys_tree_is_not_followed(self) -> None:
        outside = self.base / "outside" / "dm-0"
        (outside / "dm").mkdir(parents=True)
        (outside / "dm" / "uuid").write_text("CRYPT-LUKS2-x\n", encoding="utf-8")
        os.symlink(outside, self.sys / "block" / "dm-0")
        self.swaps("/dev/dm-0 partition 1 0 -2")
        self.assertEqual("unknown", self.read())

    def test_a_swaps_link_out_of_the_proc_tree_is_not_followed(self) -> None:
        elsewhere = self.base / "elsewhere"
        elsewhere.write_text(HEADER, encoding="utf-8")
        os.symlink(elsewhere, self.proc / "swaps")
        self.assertEqual("unknown", self.read())

    def test_the_real_machine_gives_one_of_the_three_words(self) -> None:
        self.assertIn(swap_encrypted(), ("yes", "no", "unknown"))


class ReportTests(RunnerWorld):
    def test_swap_encrypted_goes_next_to_snapshot_storage_and_validates(self) -> None:
        client = self.serve(RecordingClient())
        with patch.object(swap_facts, "swap_encrypted", return_value="no"):
            self.runner.report_once()
        body = client.bodies[0]
        self.assertEqual(("disk", "no"), (body["snapshot_storage"], body["swap_encrypted"]))
        validate("report", body)
        with patch.object(folders_module(), "LAUNCH_TAKES_COPIES", False):
            self.runner.report_once()
        self.assertNotIn("swap_encrypted", client.bodies[1])

    def test_a_failing_read_sends_unknown(self) -> None:
        client = self.serve(RecordingClient())
        with patch.object(swap_facts, "swap_encrypted", side_effect=RuntimeError("x")):
            self.runner.report_once()
        self.assertEqual("unknown", client.bodies[0]["swap_encrypted"])

    def test_the_schema_takes_only_the_three_words(self) -> None:
        for word in ("yes", "no", "unknown"):
            validate("report", {**good_report(), "swap_encrypted": word})
        with self.assertRaises(ProtocolError):
            validate("report", {**good_report(), "swap_encrypted": "maybe"})


class ControllerTests(CardWorld):
    def test_a_worker_that_sends_none_reads_unknown(self) -> None:
        self.assertEqual("unknown", self.card()["folder_copies"]["swap_encrypted"])

    def test_the_reported_value_is_kept_with_the_facts_and_returned(self) -> None:
        self.report(swap_encrypted="no")
        facts = json.loads(self.db.query("SELECT facts_json FROM machine_identities")[0]["facts_json"])
        self.assertEqual("no", facts["swap_encrypted"])
        self.assertEqual("no", self.card()["folder_copies"]["swap_encrypted"])
        self.report()
        self.assertEqual("unknown", self.card()["folder_copies"]["swap_encrypted"], "a later report without it does not keep the old value")

    def test_a_stored_value_outside_the_three_words_reads_unknown(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("UPDATE machine_identities SET facts_json=?", (json.dumps({"snapshot_storage": "memory", "swap_encrypted": "<b>yes</b>"}),))
        self.assertEqual("unknown", self.card()["folder_copies"]["swap_encrypted"])


class CardWordsTests(unittest.TestCase):
    card = MachineWordsTests.card      # (the RC-S7 node harness, without running its own scenarios here)

    def swap_card(self, snapshot: str, storage: str, swap: str | None) -> str:
        extra = "" if swap is None else ",swap_encrypted:'" + swap + "'"
        return self.card("{trust_zone:'managed',reports_skills:true,reports_folders:true,skills_flagged:false,folder_copies:{snapshot_storage:'" + snapshot + "'" + extra
                         + ",copies:[{grant_name:'Reference data',files:2,bytes:10,storage:'" + storage + "',storage_expected:'" + storage + "',state:'SENT'}]}}")

    def test_the_swap_line_follows_the_memory_copy_line(self) -> None:
        text = self.swap_card("memory", "memory", "no")
        self.assertIn("New folder copies on this machine are kept in memory. " + SWAP_NO, text)
        self.assertIn(SWAP_YES, self.swap_card("memory", "memory", "yes"))
        self.assertIn(SWAP_UNKNOWN, self.swap_card("memory", "memory", None))
        self.assertIn(SWAP_UNKNOWN, self.swap_card("memory", "memory", "<b>no</b>"))
        self.assertIn(SWAP_UNKNOWN, self.swap_card("memory", "memory", "constructor"))

    def test_a_copy_kept_in_memory_brings_the_line_without_the_prediction(self) -> None:
        self.assertIn(SWAP_NO, self.swap_card("", "memory", "no"))

    def test_disk_copies_say_nothing_about_swap(self) -> None:
        text = self.swap_card("disk", "disk", "no")
        for line in (SWAP_YES, SWAP_NO, SWAP_UNKNOWN):
            self.assertNotIn(line, text)


del MachineWordsTests, CardWorld, RunnerWorld      # (bases only: their own scenarios run in their own modules)


if __name__ == "__main__":
    unittest.main()
