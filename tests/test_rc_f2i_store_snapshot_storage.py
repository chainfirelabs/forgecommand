"""RC-F2i: the controller keeps where a machine says it keeps new folder copies, from the machine's own report.

Every value here reaches the database through the real report path (the certificate fingerprint is authenticated, then WorkerService.report runs), never through facts_json
written by hand.  Each reader is then asked: the steering in dispatch, the memory check after the claim, the storage the copy record expects, and the Admin card.  Whether the
machine takes folders at all is stubbed to yes, because this module is about the storage value only.  Neutral names; no network and no live controller.  Without node the
card-words scenario skips.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from forgecommand import directory_grants, folder_snapshot
from forgecommand.dispatch import FOLDER_NEEDS_THIS_MACHINE
from forgecommand.pull_adapter import PullAdapter
from tests.test_px11_r8_retained_release import MACHINE, ReleaseWorld, setUpModule  # noqa: F401
from tests.test_rc_f1_folders_controller import GRANT
from tests.test_rc_s7_machine_words import MachineWordsTests

IN_MEMORY = frozenset({"folder_copy_in_memory"})
ANYWHERE = frozenset({"folder_copy"})
MEMORY_LINE = "New folder copies on this machine are kept in memory."
DISK_LINE = "New folder copies on this machine are kept on disk."


class _Cut(Exception):
    """Raised in place of cutting the copy: reaching it means the memory check let the step through."""


class _Adapter(PullAdapter):
    """The real pull adapter over the test database; only ``receives_folders`` is stubbed."""

    def receives_folders(self, machine_id: str, job_id: str | None = None) -> bool:     # noqa: ARG002
        return True


def folder(require_memory: bool) -> dict:
    return {"grant_id": GRANT, "path": "/srv/shared/reference-data", "mount": f"{directory_grants.MOUNT_ROOT}/1", "name": "reference-data", "remote_ok": True,
            "require_memory": require_memory}


class StoredStorageWorld(ReleaseWorld):
    def setUp(self) -> None:
        super().setUp()
        self.approve()
        self.adapter = _Adapter(self.db, Path(self.controller.settings.runtime_dir))
        patcher = mock.patch.object(self.controller, "machine_adapter", self.adapter, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def steering(self, uses: frozenset[str]) -> str | None:
        """dispatch.needs_this_machine: None when the remote machine may be given the step."""
        return self.controller.needs_this_machine(SimpleNamespace(machine_id=MACHINE), uses=uses, scripts_possible=False, step_kind="example")

    def after_claim(self, require_memory: bool) -> str:
        """folder_snapshot.prepare_remote as dispatch calls it after the claim, with this adapter's storage_of: ``cut`` when it went past the memory check."""
        with mock.patch.object(folder_snapshot, "cut", side_effect=_Cut):
            try:
                folder_snapshot.prepare_remote({"directory_grants": [folder(require_memory)]}, machine_id=MACHINE, machine_name="example-machine",
                                               receives_folders=self.adapter.receives_folders, storage_of=self.adapter.snapshot_storage, recheck=lambda: [],
                                               target=Path(self.controller.settings.runtime_dir) / "staged")
            except _Cut:
                return "cut"
            except directory_grants.DirectoryGrantUnavailable as refused:
                return refused.detail
        return "nothing"

    def expected_storage(self) -> str | None:
        """The storage WorkerService.record_folder_copy writes into the copy record when the caller passes none (the placement path)."""
        with mock.patch.object(folder_snapshot, "record_copy_sent", return_value=True) as record, self.db.transaction() as connection:
            self.worker_service.record_folder_copy(connection, {"job_id": "job-1"}, MACHINE, "2026-01-01T00:00:00Z", "GRANTED")
        return record.call_args.kwargs["storage_expected"]

    def card(self) -> dict:
        return self.overview("alex-phone")[1]["machines"]["machines"][0]


class MemoryReportTests(StoredStorageWorld):
    def test_a_memory_report_makes_the_machine_eligible_for_a_memory_only_step(self) -> None:
        self.report(snapshot_storage="memory")
        self.assertEqual("memory", self.adapter.snapshot_storage(MACHINE))
        self.assertIsNone(self.steering(IN_MEMORY))
        self.assertEqual("cut", self.after_claim(require_memory=True))
        self.assertEqual("memory", self.expected_storage())

    def test_a_disk_report_is_refused_a_memory_only_step_and_allowed_a_plain_one(self) -> None:
        self.report(snapshot_storage="disk")
        self.assertEqual(FOLDER_NEEDS_THIS_MACHINE, self.steering(IN_MEMORY))
        self.assertIn("may only be copied into memory", self.after_claim(require_memory=True))
        self.assertIsNone(self.steering(ANYWHERE))
        self.assertEqual("cut", self.after_claim(require_memory=False))
        self.assertEqual("disk", self.expected_storage())

    def test_a_later_report_without_the_key_removes_the_stored_value(self) -> None:
        self.report(snapshot_storage="memory")
        self.assertIsNone(self.steering(IN_MEMORY))
        self.report()
        facts = json.loads(self.db.query("SELECT facts_json FROM machine_identities WHERE machine_id=?", (MACHINE,))[0]["facts_json"])
        self.assertNotIn("snapshot_storage", facts)
        self.assertIsNone(self.adapter.snapshot_storage(MACHINE))
        self.assertEqual(FOLDER_NEEDS_THIS_MACHINE, self.steering(IN_MEMORY))
        self.assertIn("may only be copied into memory", self.after_claim(require_memory=True))
        self.assertIsNone(self.expected_storage())

    def test_a_machine_that_never_said_is_refused_a_memory_only_step(self) -> None:
        self.report()
        self.assertIsNone(self.adapter.snapshot_storage(MACHINE))
        self.assertEqual(FOLDER_NEEDS_THIS_MACHINE, self.steering(IN_MEMORY))


class CardTests(StoredStorageWorld):
    card_words = MachineWordsTests.card      # (the RC-S7 node harness, without running its own scenarios here)

    def words(self) -> str:
        found = self.card()["folder_copies"]
        return self.card_words("{trust_zone:'managed',reports_skills:true,reports_folders:true,skills_flagged:false,folder_copies:" + json.dumps(found) + "}")

    def test_the_card_data_follows_the_real_report(self) -> None:
        self.report(snapshot_storage="memory", swap_encrypted="yes")
        self.assertEqual(("memory", "yes"), (self.card()["folder_copies"]["snapshot_storage"], self.card()["folder_copies"]["swap_encrypted"]))
        self.report(snapshot_storage="disk")
        self.assertEqual(("disk", "unknown"), (self.card()["folder_copies"]["snapshot_storage"], self.card()["folder_copies"]["swap_encrypted"]))
        self.report()
        self.assertIsNone(self.card()["folder_copies"]["snapshot_storage"])

    def test_the_card_line_shows_from_a_real_report(self) -> None:
        self.report(snapshot_storage="memory", swap_encrypted="yes")
        self.assertIn(MEMORY_LINE + " Swap on this machine is encrypted.", self.words())
        self.report(snapshot_storage="disk")
        self.assertIn(DISK_LINE, self.words())
        self.report()
        text = self.words()
        self.assertNotIn(MEMORY_LINE, text)
        self.assertNotIn(DISK_LINE, text)


del ReleaseWorld, StoredStorageWorld, MachineWordsTests      # (bases only: their own scenarios run in their own modules)
