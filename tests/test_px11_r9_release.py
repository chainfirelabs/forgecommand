"""FC-PX-11 PX-R9 B2b, the worker side of the audited release of a RETAINED folder (results/px11-r9-contract.md S2, S3 worker side, S5, S6).

- S5: a durable ``retention_id`` (32 hex, ``os.urandom(16)``) and the folder's st_dev/st_ino are recorded with the RETAINED entry before it is reported (a PX-R8 entry gets
  them at its first load); the command names ``retention_id`` (``retained_at`` alone is the old protocol: refused); before ANY deletion the folder must be a directory, not a
  link, with the recorded identity and retention_id, else refused "this is not the folder that was retained".
- S2: the durable states of one release and the restart rule at each boundary, by fault injection at the six points (``SpaceGuard.fault_hook``): after the intent line,
  after the RELEASING write, after the rename into the quarantine, mid-delete, after the delete before the released write, after the released write before the outcome.
  After each a fresh guard on the same root (the restart) does what the table says, the repeated command gets the ORIGINAL outcome, and nothing outside the target is deleted.
- S3: a command with ``valid_for_seconds`` absent, not an integer or < 1 is refused ("the request had expired") and never executed.
"""

from __future__ import annotations

import json
import os
import shutil
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from forgecommand.worker import space_guard as space_guard_module
from forgecommand.worker import space_guard_reset
from forgecommand.worker.guard_state import (RELEASE_OUTCOMES_KEPT, SLOT_BYTES, StateStore, empty_body, fit_outcomes, valid_retention_id, validate_body)
from forgecommand.worker.runner import WorkerRunner
from forgecommand.worker.space_guard import NOT_THE_FOLDER, OLD_PROTOCOL, QUARANTINE_NAME, QUARANTINE_PREFIX, REQUEST_EXPIRED
from tests.test_px11_r8_worker import QUIET, R8World

PERSON = "operator@admin"


class Killed(SystemExit):
    """The simulated end of the worker process at one boundary (a SystemExit: no ``except Exception`` of the worker catches it, and a thread it ends dies quietly)."""


def answer(guard: Any, command: dict[str, Any]) -> dict[str, Any]:
    return WorkerRunner._release_retained(SimpleNamespace(space_guard=guard), command)      # noqa: SLF001 - the runner's command path without its threads and reports


class ReleaseWorld(R8World):
    def setUp(self) -> None:
        super().setUp()
        self.guards: list[Any] = []
        self.addCleanup(self._close_guards)

    def _close_guards(self) -> None:
        for guard in self.guards:
            quarantine = guard._quarantine      # noqa: SLF001 - the test closes what a "killed" guard left open
            if quarantine is not None:
                quarantine.close()

    def start(self, **kwargs: Any) -> Any:
        """A (re)started worker's guard on the same root, reconciled."""
        _ledger, guard = self.guard_with(**kwargs)
        guard.ensure_reconciled()
        self.guards.append(guard)
        return guard

    def world(self) -> tuple[Any, dict[str, str]]:
        """Two RETAINED folders (a PX-R8 record: no retention_id yet) and a file outside the jobs folders that nothing may delete."""
        self.seed(retained=("job-a", "job-b"))
        (self.root / "job-a" / "work" / "more.txt").write_text("more")
        (self.root / "outside.txt").write_text("keep")
        guard = self.start()
        return guard, {item["job_id"]: item["retention_id"] for item in guard.retained()}

    def command(self, rid: str, **changes: Any) -> dict[str, Any]:
        return {"command_id": 4107, "command": "release-retained-folder", "job_id": "job-a", "retention_id": rid, "valid_for_seconds": 3412, "requested_by": PERSON,
                "reason": "checked by hand"} | changes

    def kill_at(self, guard: Any, point: str, before: Any = None) -> threading.Event:
        """From ``point`` on the guard is dead: it raises ``Killed`` there and at every later boundary."""
        dead = threading.Event()

        def hook(reached: str) -> None:
            if dead.is_set() or reached == point:
                if not dead.is_set() and before is not None:
                    before()
                dead.set()
                raise Killed(point)
        guard.fault_hook = hook
        return dead

    def record(self) -> dict[str, Any]:
        return StateStore(self.path(), helper=False).read(self.root)

    def steps(self, command_id: int = 4107) -> list[tuple[str, bool]]:
        return [(line["step"], line["step"] == "superseded") for line in self.audit() if line.get("command_id") == command_id]

    def assert_outside_untouched(self) -> None:
        self.assertEqual("keep", (self.root / "outside.txt").read_text())
        self.assertTrue((self.root / "job-b" / "work" / "deep" / "data.bin").is_file(), "the other RETAINED folder stays")
        self.assertEqual("retained", self.record()["kept"]["job-b"]["phase"])

    def replacement(self) -> Path:
        """A NEW folder at the released folder's name (same job id, another inode): never deleted by the earlier release."""
        folder = self.root / "job-a"
        folder.mkdir()
        (folder / "new.txt").write_text("new work")
        return folder

    def quarantined(self, rid: str) -> Path:
        return self.root / QUARANTINE_NAME / (QUARANTINE_PREFIX + rid)


# ---- S5: the durable retention identity
class RetentionIdentityTests(ReleaseWorld):
    def test_a_px_r8_entry_gets_a_retention_id_and_its_folder_identity_at_first_load_and_keeps_them(self) -> None:
        guard, rid = self.world()
        entry = self.record()["kept"]["job-a"]
        self.assertTrue(valid_retention_id(entry["retention_id"]))
        self.assertEqual(rid["job-a"], entry["retention_id"], "the reported id is the durable one")
        info = os.lstat(self.root / "job-a")
        self.assertEqual([info.st_dev, info.st_ino], entry["folder"])
        self.assertNotEqual(rid["job-a"], rid["job-b"])
        again = self.start()
        self.assertEqual(rid, {item["job_id"]: item["retention_id"] for item in again.retained()}, "a restart keeps them")
        self.assertEqual({"job_id", "retention_id", "retained_at", "reason", "group", "releasable"}, set((guard.report() or {})["retained"][0]))

    def test_the_reset_records_a_retention_id_and_the_folder_identity(self) -> None:
        self.kept_folder("job-lost")
        self.assertEqual(0, space_guard_reset.reset(self.root, confirm=True, jobs_dir=self.root, scan=lambda _root: [], fixed_parents=lambda: [], **QUIET))
        entry = self.record()["kept"]["job-lost"]
        info = os.lstat(self.root / "job-lost")
        self.assertTrue(valid_retention_id(entry["retention_id"]))
        self.assertEqual([info.st_dev, info.st_ino], entry["folder"])

    def test_a_retention_id_must_be_32_lowercase_hex(self) -> None:
        for bad in ("0F3C9B1E57D24A88B9C1E0A47D6F2B35", "0f3c", 7):
            with self.subTest(bad):
                body = dict(empty_body(), kept={"job-a": {"stopped_at": 1, "phase": "retained", "roots": {}, "retained_at": 1, "reason": "", "retention_id": bad}})
                with self.assertRaises(space_guard_module.StateError):
                    validate_body(body)

    def test_an_old_protocol_command_is_refused_and_nothing_is_deleted(self) -> None:
        guard, _rid = self.world()
        result = answer(guard, {"command_id": 4107, "command": "release-retained-folder", "job_id": "job-a", "retained_at": 1_795_600_000, "requested_by": PERSON})
        self.assertEqual(("refused", OLD_PROTOCOL), (result["outcome"], result["detail"]))
        self.assertTrue((self.root / "job-a").is_dir())
        self.assertEqual([("refused", False)], self.steps())

    def test_a_command_with_another_retention_id_is_refused_as_not_the_folder(self) -> None:
        guard, rid = self.world()
        result = answer(guard, self.command(rid["job-b"]))
        self.assertEqual(("refused", NOT_THE_FOLDER), (result["outcome"], result["detail"]))
        self.assertTrue((self.root / "job-a").is_dir())
        refused = self.audit()[-1]
        self.assertEqual(("refused", NOT_THE_FOLDER, rid["job-b"]), (refused["step"], refused["detail"], refused["retention_id"]))

    def test_a_replaced_folder_or_a_link_at_the_name_is_refused_as_not_the_folder(self) -> None:
        for how in ("replaced", "link"):
            with self.subTest(how):
                guard, rid = self.world()
                shutil.move(str(self.root / "job-a"), str(self.root.parent / f"{self.root.name}-{how}-moved"))
                self.addCleanup(shutil.rmtree, self.root.parent / f"{self.root.name}-{how}-moved", True)
                if how == "replaced":
                    self.replacement()
                else:
                    (self.root / "job-a").symlink_to(self.root / "job-b")
                result = answer(guard, self.command(rid["job-a"], command_id=4100 + len(how)))
                self.assertEqual(("refused", NOT_THE_FOLDER), (result["outcome"], result["detail"]))
                self.assertTrue(os.path.lexists(self.root / "job-a"), "nothing deleted")
                self.assert_outside_untouched()
                (self.root / "job-a").unlink() if how == "link" else shutil.rmtree(self.root / "job-a")

    def test_a_same_second_re_retention_is_never_deleted_by_the_old_retention_id(self) -> None:
        guard, rid = self.world()
        old = rid["job-a"]
        shutil.rmtree(self.root / "job-a")
        self.replacement()      # (the folder came back and the audited reset retained it again, in the same second: same job id, same retained_at)
        body = self.record()
        entry = body["kept"]["job-a"]
        info = os.lstat(self.root / "job-a")
        store = StateStore(self.path(), helper=False)
        store.read(self.root)
        store.write(body | {"kept": body["kept"] | {"job-a": entry | {"retention_id": "1" * 32, "folder": [info.st_dev, info.st_ino]}}})
        guard = self.start()
        self.assertEqual(entry["retained_at"], guard.retained()[0]["retained_at"], "the same retained_at")
        result = answer(guard, self.command(old))
        self.assertEqual(("refused", NOT_THE_FOLDER), (result["outcome"], result["detail"]))
        self.assertEqual("new work", (self.root / "job-a" / "new.txt").read_text(), "the new retention is never deleted by the old id")
        self.assertEqual("released", answer(guard, self.command("1" * 32, command_id=4108))["outcome"], "its own id releases it")
        self.assertFalse((self.root / "job-a").exists())
        self.assert_outside_untouched()

    def test_the_cli_takes_retention_id_instead_of_retained_at(self) -> None:
        guard, rid = self.world()
        self.guards.remove(guard)
        guard._quarantine.close() if guard._quarantine is not None else None      # noqa: SLF001 - the worker is "stopped" for the CLI
        lines: list[str] = []
        self.assertEqual(1, space_guard_reset.release(self.root, "job-a", confirm=True, retention_id=rid["job-b"], jobs_dir=self.root, fixed_parents=lambda: [],
                                                      out=lines.append))
        self.assertIn(NOT_THE_FOLDER, lines[-1])
        self.assertTrue((self.root / "job-a").is_dir())
        self.assertEqual(0, space_guard_reset.release(self.root, "job-a", confirm=True, retention_id=rid["job-a"], jobs_dir=self.root, fixed_parents=lambda: [], **QUIET))
        self.assertFalse((self.root / "job-a").exists())
        self.assertFalse(self.quarantined(rid["job-a"]).exists())
        self.assertEqual(rid["job-a"], self.audit()[-1]["retention_id"])
        import argparse
        parser = argparse.ArgumentParser()
        space_guard_reset.add_release_parser(parser.add_subparsers())
        self.assertEqual("x" * 32, parser.parse_args(["space-guard-release", "--job", "j", "--retention-id", "x" * 32]).retention_id)
        with self.assertRaises(SystemExit), open(os.devnull, "w") as sink, __import__("contextlib").redirect_stderr(sink):
            parser.parse_args(["space-guard-release", "--job", "j", "--retained-at", "1"])
        self.assert_outside_untouched()


# ---- S3 (worker side): the expired request
class ExpiredRequestTests(ReleaseWorld):
    def test_valid_for_seconds_absent_non_integer_or_below_one_is_refused_and_not_executed(self) -> None:
        guard, rid = self.world()
        for number, valid in enumerate(("absent", "60", 0, -5, True, 1.5)):
            with self.subTest(valid=valid):
                command = self.command(rid["job-a"], command_id=5000 + number, valid_for_seconds=valid)
                if valid == "absent":
                    command.pop("valid_for_seconds")
                result = answer(guard, command)
                self.assertEqual(("refused", REQUEST_EXPIRED), (result["outcome"], result["detail"]))
                self.assertTrue((self.root / "job-a").is_dir())
                self.assertNotIn("intent", [step for step, _resumed in self.steps(5000 + number)])
        again = answer(guard, self.command(rid["job-a"], command_id=5000))
        self.assertEqual(("refused", REQUEST_EXPIRED), (again["outcome"], again["detail"]), "the same command_id keeps its decision; a new one needs a new id")
        self.assertTrue((self.root / "job-a").is_dir())
        self.assertEqual("released", answer(guard, self.command(rid["job-a"], command_id=5100, valid_for_seconds=1))["outcome"])


# ---- S2: the six fault-injection points
class RecoveryTests(ReleaseWorld):
    def released_at(self) -> int:
        return next(item["released_at"] for item in reversed(self.record()["released"]) if item.get("command_id") == 4107)

    def finish(self, guard: Any) -> None:
        guard.tick()

    def assert_released_once(self, guard: Any, rid: str) -> None:
        first = answer(guard, self.command(rid))
        self.assertEqual("released", first["outcome"], first)
        self.assertEqual(self.released_at(), first["released_at"], "the ORIGINAL released_at")
        second = answer(guard, self.command(rid))
        self.assertEqual(first, second, "the repeated command returns the original outcome and starts nothing")
        self.assertEqual(1, [step for step, _resumed in self.steps()].count("released"), "one released audit line")
        self.assertEqual({"c": "release-retained-folder", "id": 4107, "o": "released", "j": "job-a", "t": first["released_at"]},
                         next(item for item in self.record()["release_outcomes"] if item["id"] == 4107), "the outcome is durable (compact form)")
        self.assertEqual({}, self.record()["releasing"])
        self.assertNotIn("job-a", self.record()["kept"])
        self.assert_outside_untouched()

    def crash(self, point: str, before: Any = None) -> tuple[Any, str]:
        guard, rid = self.world()
        dead = self.kill_at(guard, point, before)
        try:
            guard.release_retained("job-a", by=f"admin:{PERSON}", via="controller", retention_id=rid["job-a"], command_id=4107, reason="checked", wait=0.0)
        except Killed:
            pass
        self.assertTrue(dead.wait(10), f"the worker reached {point}")
        return guard, rid["job-a"]

    def test_b1_killed_after_the_intent_line(self) -> None:
        _dead, rid = self.crash("intent")
        guard = self.start()
        self.assertTrue((self.root / "job-a" / "work" / "more.txt").is_file(), "nothing was deleted")
        self.assertEqual("retained", self.record()["kept"]["job-a"]["phase"])
        guard.tick()
        self.assertIn("job-a", [item["job_id"] for item in guard.retained()], "a restart does NOT run the release on its own; the folder stays retained and reported")
        self.assertTrue((self.root / "job-a").is_dir())
        before = (self.root / "space-guard-release.log").read_bytes()
        self.assertEqual("released", answer(guard, self.command(rid))["outcome"], "the repeated command runs the release from the start")
        self.assertEqual(["intent", "intent", "superseded", "released"], [step for step, _flag in self.steps()], "a NEW intent line, then one superseded line naming the earlier intent")
        after = (self.root / "space-guard-release.log").read_bytes()
        self.assertTrue(after.startswith(before), "a resumed release leaves every earlier line byte-identical (ruling B2-a)")
        self.assertEqual(1, [line for line in self.audit() if line["step"] == "superseded"][0]["supersedes"], "it names the earlier intent's line number")
        self.assert_released_once(guard, rid)

    def test_b2_killed_after_the_releasing_write(self) -> None:
        _dead, rid = self.crash("releasing")
        self.assertTrue((self.root / "job-a").is_dir(), "not yet moved")
        guard = self.start()
        self.assertIn("still deleting", guard.ledger.reserve("job-new", 1, self.root) or "", "admission stays closed while RELEASING")
        self.assertEqual("accepted", answer(guard, self.command(rid))["outcome"], "accepted until the released entry is durable")
        self.finish(guard)
        self.assertFalse((self.root / "job-a").exists())
        self.assertFalse(self.quarantined(rid).exists())
        self.assert_released_once(guard, rid)

    def test_b2_killed_after_the_rename_into_the_quarantine_never_touches_a_replacement(self) -> None:
        _dead, rid = self.crash("quarantined")
        self.assertTrue(self.quarantined(rid).is_dir(), "renamed into its own quarantine path")
        new = self.replacement()
        guard = self.start()
        self.assertEqual("accepted", answer(guard, self.command(rid))["outcome"])
        self.finish(guard)
        self.assertFalse(self.quarantined(rid).exists(), "the quarantine path is deleted")
        self.assertEqual("new work", (new / "new.txt").read_text(), "the replacement at the original name is never deleted")
        self.assert_released_once(guard, rid)
        self.assertTrue(new.is_dir())

    def test_b2_killed_mid_delete(self) -> None:
        def half() -> None:
            os.unlink(self.quarantined(rid_box[0]) / "work" / "more.txt")      # (a part is gone, the rest is not)
        rid_box: list[str] = []
        guard, rid = self.world()
        rid_box.append(rid["job-a"])
        dead = self.kill_at(guard, "delete", half)
        guard.release_retained("job-a", by=f"admin:{PERSON}", via="controller", retention_id=rid["job-a"], command_id=4107, wait=0.0)
        self.assertTrue(dead.wait(10))
        self.assertTrue((self.quarantined(rid["job-a"]) / "work" / "deep" / "data.bin").is_file(), "partly deleted")
        new = self.replacement()
        restarted = self.start()
        self.assertEqual("accepted", answer(restarted, self.command(rid["job-a"]))["outcome"])
        self.finish(restarted)
        self.assertFalse(self.quarantined(rid["job-a"]).exists())
        self.assertEqual("new work", (new / "new.txt").read_text())
        self.assert_released_once(restarted, rid["job-a"])

    def test_b3_killed_after_the_delete_before_the_released_write(self) -> None:
        _dead, rid = self.crash("deleted")
        self.assertFalse(self.quarantined(rid).exists(), "deleted")
        self.assertIn("job-a", self.record()["releasing"], "the released entry is not durable")
        new = self.replacement()
        guard = self.start()
        self.assertEqual("accepted", answer(guard, self.command(rid))["outcome"])
        self.finish(guard)
        self.assertEqual("new work", (new / "new.txt").read_text(), "the restart deletes nothing; the replacement stays")
        self.assert_released_once(guard, rid)

    def test_b3_a_replacement_with_the_inode_number_used_again_is_never_deleted(self) -> None:
        _dead, rid = self.crash("deleted")
        new = self.replacement()
        info = os.lstat(new)
        body = self.record()      # (the filesystem gave the new folder the deleted folder's inode number: simulated by recording the new identity as the released one)
        self.assertTrue(body["releasing"]["job-a"]["moved"], "the rename was recorded before the delete")
        store = StateStore(self.path(), helper=False)
        store.read(self.root)
        store.write(body | {"releasing": {"job-a": body["releasing"]["job-a"] | {"folder": [info.st_dev, info.st_ino]}}})
        guard = self.start()
        self.finish(guard)
        self.assertEqual("new work", (new / "new.txt").read_text(), "after the recorded rename the original name is never looked at again")
        self.assert_released_once(guard, rid)

    def test_b4_killed_after_the_released_write_before_the_outcome(self) -> None:
        _dead, rid = self.crash("released")
        body = self.record()
        self.assertEqual([], [item for item in body["release_outcomes"] if item["id"] == 4107], "the outcome is not stored yet")
        self.assertEqual(4107, body["released"][-1]["command_id"])
        before = self.released_at()
        guard = self.start()
        self.assertEqual(before, answer(guard, self.command(rid))["released_at"])
        released = [line for line in self.audit() if line.get("command_id") == 4107 and line["step"] == "released"]
        self.assertEqual([True], [line.get("recovered") for line in released], "the missing released line is written once, from the intent, marked recovered")
        self.assertEqual(rid, released[0]["retention_id"])
        self.assert_released_once(guard, rid)

    def test_an_unreconcilable_quarantine_stays_degraded_answers_failed_and_deletes_nothing_more(self) -> None:
        _dead, rid = self.crash("quarantined")
        shutil.move(str(self.quarantined(rid)), str(self.root.parent / f"{self.root.name}-ours"))
        self.addCleanup(shutil.rmtree, self.root.parent / f"{self.root.name}-ours", True)
        self.quarantined(rid).mkdir()
        (self.quarantined(rid) / "other.txt").write_text("not ours")
        guard = self.start()
        self.finish(guard)
        result = answer(guard, self.command(rid))
        self.assertEqual("failed", result["outcome"], result)
        self.assertEqual("not ours", (self.quarantined(rid) / "other.txt").read_text(), "another inode at the quarantine path is never deleted")
        self.assertIn("job-a", self.record()["releasing"])
        self.assertIsNotNone(guard.ledger.reserve("job-new", 1, self.root), "admission stays closed")
        self.assertEqual("keep", (self.root / "outside.txt").read_text())

    def test_a_released_command_in_the_same_process_is_answered_again_without_running(self) -> None:
        guard, rid = self.world()
        first = answer(guard, self.command(rid["job-a"]))
        self.assertEqual("released", first["outcome"])
        guard.fault_hook = lambda point: self.fail(f"nothing runs again ({point})")
        runner = SimpleNamespace(space_guard=guard, _command_lock=threading.Lock(), _command_results={}, _handled_commands={("release-retained-folder", 4107): None})
        runner._answer_repeated_release = lambda command_id: WorkerRunner._answer_repeated_release(runner, command_id)      # noqa: SLF001
        WorkerRunner.handle_commands(runner, [self.command(rid["job-a"])])
        result = runner._command_results[("release-retained-folder", 4107)]      # noqa: SLF001
        self.assertEqual((first["outcome"], first["released_at"], "release-retained-folder"), (result["outcome"], result["released_at"], result["command"]))
        self.assertEqual([("intent", False), ("released", False)], self.steps())


class OutcomeCapacityTests(ReleaseWorld):
    def test_1024_outcomes_fit_the_record_and_the_oldest_go_first(self) -> None:
        outcomes = [{"c": "release-retained-folder", "id": 1_000_000_000 + number, "o": "released", "j": f"job-{number:05d}-retry", "t": 1_795_600_000 + number}
                    for number in range(RELEASE_OUTCOMES_KEPT + 10)]
        body = fit_outcomes(empty_body(), outcomes)
        self.assertEqual(RELEASE_OUTCOMES_KEPT, len(body["release_outcomes"]), "1024 ordinary outcomes fit")
        self.assertEqual(1_000_000_010, body["release_outcomes"][0]["id"])
        self.assertLess(len(json.dumps(body, sort_keys=True)), SLOT_BYTES)
        long = [dict(item, o="refused", d="d" * 190, j="j" * 128) for item in outcomes]
        tight = fit_outcomes(empty_body(), long)
        self.assertLess(len(json.dumps(tight, sort_keys=True)), SLOT_BYTES, "never larger than the slot: fewer, the newest kept")
        self.assertEqual(long[-1]["id"], tight["release_outcomes"][-1]["id"])
        store = StateStore(self.path(), helper=False)
        store.create(empty_body())
        store.read()
        store.write(tight)
        self.assertEqual(tight["release_outcomes"], StateStore(self.path(), helper=False).read()["release_outcomes"])


if __name__ == "__main__":
    import unittest
    unittest.main()
