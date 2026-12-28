"""FC-NOFILE / R4-11 slice R11a (contract N2-N6): internal setup records have readable names with the digest bound inside, and old names are still found.

Every test runs in a scratch folder or scratch HOME with an injected service manager; nothing touches a live controller, a port or a network.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from forgecommand import file_names as fn
from forgecommand import setup_reset, setup_worker_listener
from forgecommand import workstation_setup as ws
from forgecommand.environment_contracts import canonical_json_bytes
from forgecommand.errors import ConfigurationError
from tests import test_setup_reset as base

_OMP, FakeRunner = base._OMP, base.FakeRunner
WHEN = datetime(2026, 11, 11, 14, 5, 9, tzinfo=timezone(timedelta(hours=-5)))
NAME = r"setup-plan_clean_2026-11-11_14-05-09_[0-9a-f]{12}\.json"


def _plan_file(digest: str, inside: str | None = None) -> bytes:
    return canonical_json_bytes({"payload_sha256": inside or digest, "kind": "WorkstationSetupPlan"})


class FindRecordTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.digest = "ab" * 32
        self.fd = os.open(self.dir, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)

    def _find(self) -> bytes | None:
        return ws.saved_plan_bytes(self.fd, self.digest)

    def test_a_record_name_is_readable_and_carries_twelve_digest_characters(self) -> None:
        name = fn.record_name("setup-plan", "clean", self.digest, WHEN)
        self.assertEqual("setup-plan_clean_2026-11-11_14-05-09_" + self.digest[:12] + ".json", name)

    def test_the_readable_name_is_found_by_the_digest_inside(self) -> None:
        (self.dir / fn.record_name("setup-plan", "clean", self.digest, WHEN)).write_bytes(_plan_file(self.digest))
        self.assertEqual(_plan_file(self.digest), self._find())

    def test_n3_the_older_plain_name_is_still_found(self) -> None:
        (self.dir / (self.digest + ".json")).write_bytes(_plan_file(self.digest))
        self.assertEqual(_plan_file(self.digest), self._find())

    def test_n3_nothing_is_not_found_exactly_as_before(self) -> None:
        self.assertIsNone(self._find())

    def test_n3_a_wrong_digest_inside_is_refused_whatever_the_name_says(self) -> None:
        (self.dir / fn.record_name("setup-plan", "clean", self.digest, WHEN)).write_bytes(_plan_file(self.digest, "cd" * 32))
        (self.dir / (self.digest + ".json")).write_bytes(_plan_file(self.digest, "ef" * 32))
        self.assertIsNone(self._find())

    def test_n3_two_matches_fail_closed_and_name_both_files(self) -> None:
        first = fn.record_name("setup-plan", "clean", self.digest, WHEN)
        second = fn.record_name("setup-plan", "repair", self.digest, WHEN + timedelta(seconds=7))
        for name in (first, second):
            (self.dir / name).write_bytes(_plan_file(self.digest))
        with self.assertRaises(fn.FileNameError) as caught:
            self._find()
        self.assertIn(first, str(caught.exception))
        self.assertIn(second, str(caught.exception))

    def test_n3_a_new_and_an_old_name_for_the_same_digest_also_fail_closed(self) -> None:
        (self.dir / fn.record_name("setup-plan", "clean", self.digest, WHEN)).write_bytes(_plan_file(self.digest))
        (self.dir / (self.digest + ".json")).write_bytes(_plan_file(self.digest))
        with self.assertRaises(ConfigurationError):
            self._find()

    def test_n3_a_link_is_refused(self) -> None:
        real = self.dir / "elsewhere.json"
        real.write_bytes(_plan_file(self.digest))
        (self.dir / fn.record_name("setup-plan", "clean", self.digest, WHEN)).symlink_to(real)
        with self.assertRaises(ConfigurationError):
            self._find()

    def test_n3_a_link_at_the_older_plain_name_is_refused_too(self) -> None:
        real = self.dir / "elsewhere.json"
        real.write_bytes(_plan_file(self.digest))
        (self.dir / (self.digest + ".json")).symlink_to(real)
        with self.assertRaises(ConfigurationError):
            self._find()

    def test_a_name_that_only_shares_other_digest_characters_is_not_a_candidate(self) -> None:
        (self.dir / fn.record_name("setup-plan", "clean", "cd" * 32, WHEN)).write_bytes(_plan_file(self.digest))
        self.assertIsNone(self._find())


class PersonPathTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_n1_the_name_is_the_word_and_the_local_time(self) -> None:
        self.assertEqual("forgecommand-backup_2026-11-11_14-05-09", fn.person_name("ForgeCommand Backup", WHEN))
        self.assertEqual("log_2026-11-11_14-05-09.txt", fn.person_name("log", WHEN, "txt"))

    def test_n1_a_taken_name_gets_a_number_and_nothing_is_overwritten(self) -> None:
        first = fn.create_person_path(self.dir, "backup", WHEN)
        first.write_text("keep")
        second = fn.create_person_path(self.dir, "backup", WHEN)
        third = fn.create_person_path(self.dir, "backup", WHEN, folder=True)
        self.assertEqual(["backup_2026-11-11_14-05-09", "backup_2026-11-11_14-05-09_2", "backup_2026-11-11_14-05-09_3"], [p.name for p in (first, second, third)])
        self.assertEqual("keep", first.read_text())
        self.assertTrue(third.is_dir())

    def test_n1_after_99_it_refuses_with_a_plain_sentence(self) -> None:
        for _ in range(99):
            fn.create_person_path(self.dir, "backup", WHEN, "txt")
        with self.assertRaises(fn.FileNameError) as caught:
            fn.create_person_path(self.dir, "backup", WHEN, "txt")
        self.assertIn("99", str(caught.exception))
        self.assertIn("Nothing was overwritten", str(caught.exception))
        self.assertEqual(99, len(list(self.dir.iterdir())))

    def test_a_dangling_link_at_the_name_is_not_followed(self) -> None:
        (self.dir / "backup_2026-11-11_14-05-09.txt").symlink_to(self.dir / "nowhere")
        made = fn.create_person_path(self.dir, "backup", WHEN, "txt")
        self.assertEqual("backup_2026-11-11_14-05-09_2.txt", made.name)
        self.assertFalse((self.dir / "nowhere").exists())


class SetupEvidenceNamesTests(unittest.TestCase):
    setUp = base.SetupResetTests.setUp
    _record_files = base.SetupResetTests._record_files

    def _plan_apply(self, *, moment: datetime | None) -> dict:
        kwargs = {"recorded_at": None} if moment is None else {}
        with mock.patch.object(fn, "current_moment", lambda: moment or WHEN):
            inspection = ws.inspect(ws.deployment_profile(), **_OMP, config_root=ws.xdg_paths(self.env)[0], state_root=self.state, repository_roots=[],
                                    launcher_path=self.roots["launcher"], unit_path=self.roots["unit"], env=self.env, **kwargs)
            planned = ws.plan(inspection, mode="CLEAN")
            self.assertEqual("APPLIED", ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])["status"])
        return planned

    def test_n2_n5_the_new_files_are_readable_and_bind_their_digest_and_moment_inside(self) -> None:
        planned = self._plan_apply(moment=WHEN)
        digest, inspection = planned["payload_sha256"], planned["payload"]["inspection_digest"]
        plans = sorted((self.state / "setup" / "plans").iterdir())
        self.assertEqual(1, len(plans))
        self.assertRegex(plans[0].name, NAME)
        self.assertTrue(plans[0].name.endswith("_" + digest[:12] + ".json"))
        self.assertEqual(digest, json.loads(plans[0].read_text())["payload_sha256"])
        records = self._record_files()
        self.assertEqual(1, len(records))
        self.assertEqual("setup-apply_clean_2026-11-11_14-05-09_" + inspection[:12] + ".json", records[0].name)
        payload = json.loads(records[0].read_text())["payload"]
        self.assertEqual((inspection, "2026-11-11T14:05:09-05:00"), (payload["inspection_digest"], payload["recorded_at"]))     # N5: the moment with its UTC offset
        folders = [p for p in (self.state / "setup" / "journal").iterdir() if p.is_dir()]
        self.assertEqual(1, len(folders))
        self.assertTrue(re.fullmatch(r"setup-journal_events_[0-9-]{10}_[0-9-]{8}_" + digest[:12], folders[0].name))
        first = json.loads(next(iter(sorted(folders[0].glob("00000000-*.json")))).read_text())
        self.assertEqual(digest, first["plan_digest"])                                   # the full digest is in the first event
        self.assertIn("recorded_at", first)
        for outcome in (self.state / "setup" / "journal").glob("*.json"):
            self.assertTrue(outcome.name.startswith("setup-outcome_"))

    def test_n5_a_local_time_that_repeats_keeps_its_own_offset(self) -> None:
        first = WHEN.replace(tzinfo=timezone(timedelta(hours=-4)))
        again = WHEN.replace(tzinfo=timezone(timedelta(hours=-5)))
        self.assertEqual(fn.record_name("a", "b", "ab" * 32, first), fn.record_name("a", "b", "ab" * 32, again))      # equal names ...
        self.assertLess(fn.parse_moment(fn.moment_text(first)), fn.parse_moment(fn.moment_text(again)))              # ... still ordered by what is inside

    def test_a_moment_without_an_offset_is_refused(self) -> None:
        with self.assertRaises(ConfigurationError):
            fn.parse_moment("2026-11-11T14:05:09")

    def test_the_new_plan_is_found_by_reset_and_the_listener(self) -> None:
        planned = self._plan_apply(moment=WHEN)
        mutations = setup_reset._saved_mutations(self.state, planned["payload_sha256"])
        self.assertIsNotNone(mutations)
        self.assertIn(str(self.roots["unit"]), mutations)
        applied = setup_reset._applied_digests(self.state)
        self.assertIn(str(self.roots["unit"]), applied)
        unit_sha = ws._digest(self.roots["unit"].read_bytes())
        found = setup_worker_listener.last_applied_plan(self.state, str(self.roots["unit"]), unit_sha)
        self.assertEqual(planned["payload_sha256"], found["payload_sha256"])

    def test_n4_an_install_with_the_older_names_is_still_recognised_and_acted_on(self) -> None:
        planned = self._plan_apply(moment=None)
        digest = planned["payload"]["inspection_digest"]
        self.assertEqual([planned["payload_sha256"] + ".json"], [p.name for p in (self.state / "setup" / "plans").iterdir()])
        self.assertEqual([digest + ".json"], [p.name for p in self._record_files()])
        folder = next(p for p in (self.state / "setup" / "journal").iterdir() if p.is_dir())
        folder.rename(folder.with_name(planned["payload_sha256"]))                         # what an earlier install left: the journal folder named by the plain digest
        self.assertNotIn("recorded_at", planned["payload"]["inspection"]["payload"])
        self.assertIsNotNone(setup_reset._saved_mutations(self.state, planned["payload_sha256"]))
        self.assertIn(str(self.roots["unit"]), setup_reset._applied_digests(self.state))
        unit_sha = ws._digest(self.roots["unit"].read_bytes())
        self.assertIsNotNone(setup_worker_listener.last_applied_plan(self.state, str(self.roots["unit"]), unit_sha))
        # the plan is still verifiable and applying it again is recognised as already applied; nothing is renamed
        before = sorted(str(p.relative_to(self.state)) for p in self.state.rglob("*"))
        again = ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
        self.assertEqual("ALREADY_APPLIED", again["status"])
        self.assertEqual(before, sorted(str(p.relative_to(self.state)) for p in self.state.rglob("*")))
        # and reset acts on it
        self.assertEqual([], setup_reset.apply(self.env, setup_reset.build_plan(self.env), FakeRunner())["problems"])
        self.assertFalse(self.roots["unit"].exists())
        events = sorted((self.state / "setup" / "journal" / planned["payload_sha256"]).glob("*SUPERSEDED_BY_RESET.json"))
        self.assertEqual(1, len(events))                                                    # the reset appended to the older-named journal


class CorruptEvidenceFailsClosedTests(unittest.TestCase):
    setUp = base.SetupResetTests.setUp

    def _planned(self) -> dict:
        with mock.patch.object(fn, "current_moment", lambda: WHEN):
            inspection = ws.inspect(ws.deployment_profile(), **_OMP, config_root=ws.xdg_paths(self.env)[0], state_root=self.state, repository_roots=[],
                                    launcher_path=self.roots["launcher"], unit_path=self.roots["unit"], env=self.env)
            return ws.plan(inspection, mode="CLEAN")

    def _apply(self, planned: dict) -> dict:
        return ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])

    def _corrupt_plan(self, name: str) -> None:
        plans = self.state / "setup" / "plans"
        plans.mkdir(parents=True, exist_ok=True)
        (plans / name).write_bytes(b"{not json")

    def test_a_corrupt_plan_at_a_new_name_refuses_the_apply(self) -> None:
        planned = self._planned()
        self._corrupt_plan(fn.record_name("setup-plan", "clean", planned["payload_sha256"], WHEN))
        with self.assertRaisesRegex(ConfigurationError, r"Start over \(S\).*run setup again"):
            self._apply(planned)
        self.assertFalse(self.roots["unit"].exists())

    def test_a_corrupt_legacy_plan_refuses_the_apply(self) -> None:
        planned = self._planned()
        self._corrupt_plan(planned["payload_sha256"] + ".json")
        with self.assertRaisesRegex(ConfigurationError, planned["payload_sha256"]):
            self._apply(planned)
        self.assertFalse(self.roots["unit"].exists())

    def test_a_plan_without_its_digest_inside_refuses(self) -> None:
        planned = self._planned()
        plans = self.state / "setup" / "plans"
        plans.mkdir(parents=True)
        (plans / (planned["payload_sha256"] + ".json")).write_bytes(b"{}")
        fd = os.open(plans, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        with self.assertRaises(ConfigurationError):
            ws.saved_plan_bytes(fd, planned["payload_sha256"])

    def test_reset_still_reports_a_corrupt_plan_as_no_plan(self) -> None:
        planned = self._planned()
        self._corrupt_plan(planned["payload_sha256"] + ".json")
        self.assertIsNone(setup_reset._saved_mutations(self.state, planned["payload_sha256"]))

    def test_a_journal_folder_with_a_bad_first_event_is_refused_and_no_second_folder_is_made(self) -> None:
        planned = self._planned()
        digest = planned["payload_sha256"]
        folder = self.state / "setup" / "journal" / fn.record_name("setup-journal", "events", digest, WHEN, "")
        folder.mkdir(parents=True)
        (folder / "00000000-APPLY_STARTED.json").write_bytes(b"garbage")
        with self.assertRaisesRegex(ConfigurationError, r"Start over \(S\)"):
            self._apply(planned)
        self.assertEqual([folder.name], [p.name for p in (self.state / "setup" / "journal").iterdir()])

    def test_a_journal_folder_without_a_first_event_is_refused(self) -> None:
        planned = self._planned()
        folder = self.state / "setup" / "journal" / fn.record_name("setup-journal", "events", planned["payload_sha256"], WHEN, "")
        folder.mkdir(parents=True)
        with self.assertRaises(ConfigurationError):
            self._apply(planned)
        self.assertEqual([folder.name], [p.name for p in (self.state / "setup" / "journal").iterdir()])

    def test_a_link_in_the_applies_folder_refuses_the_earlier_record_check(self) -> None:
        planned = self._planned()
        applies = self.state / "setup" / "applies"
        applies.mkdir(parents=True)
        target = self.state / "elsewhere.json"
        target.write_bytes(b"{}")
        (applies / "setup-apply_clean_2026-11-11_14-05-09_abcdefabcdef.json").symlink_to(target)
        with self.assertRaises(ConfigurationError):
            ws._refuse_earlier_record(planned, planned["payload"]["inspection"]["payload"]["inputs"])

    def test_a_regular_file_that_is_not_an_apply_record_is_skipped(self) -> None:
        planned = self._planned()
        applies = self.state / "setup" / "applies"
        applies.mkdir(parents=True)
        (applies / "note.json").write_bytes(b"not json")
        ws._refuse_earlier_record(planned, planned["payload"]["inspection"]["payload"]["inputs"])


if __name__ == "__main__":
    unittest.main()
