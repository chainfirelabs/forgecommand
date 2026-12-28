"""FC-M2P2-PX1h-2b-R1a: the repairs of Sol's S1, S5 and S7 (contract rows F3r15, F3r15b, F7r15).

S1  the folder's identity is held from the locked replan through the registry write and re-read right before and right after it;
S5  discovery admission is per location, stuck children leave the active pool for a stuck set capped at eight;
S7  a configuration parse failure shows a category and a line number only, and an origin with a query or fragment is refused without echoing it.

Real temporary folders; discovery runs in its real child process.  The stuck-child tests use the module's fake-reaper seam.  No network, no live controller, no port.
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from forgecommand import model_change as mc
from forgecommand import project_add as pa
from forgecommand import project_discovery as pd
from forgecommand import repo_register as rr
from forgecommand.checkout_layout import syntax_where
from tests import fast_fixtures
from tests import test_project_discovery as tpd
from tests.test_project_add import AddWorld
from tests.test_project_add_init import InitWorld
from tests.test_repo_add_confirm import make_checkout

SENTINEL = "SENTINEL-s3cr3t-9f2c"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# ----------------------------------------------------------------------------------------------- S1
class SwapMixin:
    """Swaps the folder at one chosen point of the confirm (the ``project_add.SWAP_HOOK`` seam): the folder is renamed away and a link, or another folder, is put in its place."""

    def swap_at(self, stage: str, kind: str, folder: Path) -> Any:
        moved = folder.with_name(folder.name + ".moved")
        calls: list[str] = []

        def hook(point: str) -> None:
            calls.append(point)
            if point != stage:
                return
            os.rename(folder, moved)
            if kind == "symlink":
                os.symlink(moved, folder)
            else:
                shutil.copytree(moved, folder, symlinks=True)       # another folder, with the same look and a different identity
        patcher = mock.patch.object(pa, "SWAP_HOOK", hook)
        patcher.start()
        self.addCleanup(patcher.stop)       # type: ignore[attr-defined]
        return calls


class FolderIdentityTests(SwapMixin, AddWorld):
    def snapshot(self) -> dict[str, Any]:
        return {"registry": self.registry_file.read_bytes(), "owners": [tuple(row) for row in self.db.query("SELECT * FROM project_owners")],
                "repos": sorted(row[0] for row in self.db.query("SELECT repository_id FROM repositories"))}

    def assert_not_registered(self, before: dict[str, Any]) -> None:
        self.assertEqual(before, self.snapshot(), "the registry is byte-identical, no owner row, no repositories row")
        self.assertNotIn("example/alpha", self.controller.registry.repositories)
        self.assertEqual(0, len(self.db.query("SELECT 1 FROM project_adds WHERE state='done'")))

    def artifacts(self) -> list[Any]:
        directory = Path(self.controller.settings.runtime_dir) / rr.RECORD_DIRECTORY
        return sorted((item.name, tuple(sorted(child.name for child in item.iterdir()))) for item in directory.iterdir()) if directory.is_dir() else []

    def test_a_swap_at_the_first_before_check_is_refused_with_no_journal_row_and_no_record(self) -> None:
        for kind in ("symlink", "other"):
            with self.subTest(kind=kind):
                folder = make_checkout(self.projects, "swapb-" + kind)
                params = self.params(folder, "example/swapb-" + kind)
                before = self.snapshot()
                records = self.artifacts()
                audits = self.db.query("SELECT COUNT(*) FROM audit_events WHERE event_type NOT LIKE 'INTENT%'")[0][0]
                calls = self.swap_at("before", kind, folder)
                result = self.send(params, "example/swapb-" + kind)
                self.assertIn("refused", result, result)
                self.assertIn("FOLDER_CHANGED", result["refused"])
                self.assertEqual(["before"], calls, "the first check refused: nothing after it ran")
                self.assertEqual(before, self.snapshot())
                self.assertEqual(records, self.artifacts(), "no repo-add record directory and no backup")
                self.assertEqual(audits, self.db.query("SELECT COUNT(*) FROM audit_events WHERE event_type NOT LIKE 'INTENT%'")[0][0], "no registration or add audit row was written")
                self.assertNotIn("example/swapb-" + kind, self.controller.registry.repositories)
                self.assertEqual([], self.db.query("SELECT state FROM project_adds WHERE repository_id=?", ("example/swapb-" + kind,)))

    def test_a_swap_at_the_in_write_before_check_leaves_one_abandoned_row_and_no_record(self) -> None:
        for kind in ("symlink", "other"):
            with self.subTest(kind=kind):
                folder = make_checkout(self.projects, "swapw-" + kind)
                params = self.params(folder, "example/swapw-" + kind)
                before = self.snapshot()
                records = self.artifacts()
                moved = folder.with_name(folder.name + ".moved")
                calls: list[str] = []

                def hook(point: str) -> None:
                    calls.append(point)
                    if point == "before" and calls.count("before") == 2:       # the second "before": the one inside the registry write
                        os.rename(folder, moved)
                        if kind == "symlink":
                            os.symlink(moved, folder)
                        else:
                            shutil.copytree(moved, folder, symlinks=True)
                with mock.patch.object(pa, "SWAP_HOOK", hook):
                    result = self.send(params, "example/swapw-" + kind)
                self.assertIn("FOLDER_CHANGED", result.get("refused", ""), result)
                self.assertEqual(["before", "before"], calls)
                self.assertEqual(before, self.snapshot(), "the registry was never replaced")
                self.assertEqual(records, self.artifacts(), "the new record directory and its backup are removed")
                row = self.db.query("SELECT state,notice FROM project_adds WHERE repository_id=?", ("example/swapw-" + kind,))
                self.assertEqual(["abandoned"], [item[0] for item in row])
                self.assertIn("moved or replaced", row[0][1], "R3 S4: the in-write refusal leaves an Admin notice")
                self.assertIn("The registry was not changed and nothing was registered.", row[0][1])

    def swap_in_write(self, name: str, *, replace_registry: bytes | None = None) -> tuple[Path, dict[str, Any]]:
        """Run a confirm whose second (in-write) before check finds the folder swapped; optionally the registry file is replaced at the same moment."""
        folder = make_checkout(self.projects, name)
        params = self.params(folder, "example/" + name)
        moved = folder.with_name(folder.name + ".moved")
        calls: list[str] = []

        def hook(point: str) -> None:
            calls.append(point)
            if point == "before" and calls.count("before") == 2:
                if replace_registry is not None:
                    self.registry_file.write_bytes(replace_registry)
                os.rename(folder, moved)
                shutil.copytree(moved, folder, symlinks=True)
        with mock.patch.object(pa, "SWAP_HOOK", hook):
            return folder, self.send(params, "example/" + name)

    def record_states(self) -> list[tuple[str, str, tuple[str, ...]]]:
        directory = Path(self.controller.settings.runtime_dir) / rr.RECORD_DIRECTORY
        if not directory.is_dir():
            return []
        return [(item.name, json.loads((item / "record.json").read_text())["state"], tuple(sorted(child.name for child in item.iterdir()))) for item in sorted(directory.iterdir())]

    def test_a_removal_that_fails_keeps_the_record_marked_rolled_back_and_says_so(self) -> None:
        with mock.patch("forgecommand.controller.shutil.rmtree", side_effect=OSError("disk said no")), self.assertLogs("forgecommand.controller", level="WARNING") as logs:
            _folder, result = self.swap_in_write("keepfail")
        self.assertIn("FOLDER_CHANGED", result.get("refused", ""), result)
        states = self.record_states()
        self.assertEqual(1, len(states))
        self.assertEqual("rolled_back", states[0][1])
        self.assertIn("repositories.json.before", states[0][2], "the backup is kept")
        self.assertTrue(any(states[0][0] in line and "kept" in line for line in logs.output), logs.output)

    def test_a_registry_replaced_after_the_backup_was_taken_keeps_the_record_and_its_backup(self) -> None:
        mine = b'{"schema_version": 1, "version": 1, "repositories": {}, "note": "replaced by someone else"}\n'
        with self.assertLogs("forgecommand.controller", level="WARNING"):
            _folder, result = self.swap_in_write("keepswap", replace_registry=mine)
        self.assertIn("FOLDER_CHANGED", result.get("refused", ""), result)
        self.assertEqual(mine, self.registry_file.read_bytes(), "the other writer's file is left alone")
        states = self.record_states()
        self.assertEqual(1, len(states))
        self.assertEqual("rolled_back", states[0][1])
        self.assertIn("repositories.json.before", states[0][2], "the backup of the earlier file is kept")

    def test_a_swap_right_after_the_registry_write_restores_the_registry_and_leaves_a_notice(self) -> None:
        for kind in ("symlink", "other"):
            with self.subTest(kind=kind):
                folder = make_checkout(self.projects, "swapa-" + kind)
                params = self.params(folder, "example/swapa-" + kind)
                before = self.snapshot()
                calls = self.swap_at("after", kind, folder)
                result = self.send(params, "example/swapa-" + kind)
                self.assertIn("refused", result, result)
                self.assertIn("FOLDER_CHANGED", result["refused"])
                self.assertEqual(["before", "before", "after"], calls)
                self.assertEqual(before, self.snapshot(), "the previous registry content is back byte for byte")
                self.assertNotIn("example/swapa-" + kind, self.controller.registry.repositories)
                row = self.db.query("SELECT state,notice FROM project_adds WHERE repository_id=?", ("example/swapa-" + kind,))
                self.assertEqual("abandoned", row[0][0])
                self.assertIn("moved or replaced", row[0][1])
                self.assertEqual(0, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='REPOSITORY_REGISTERED' AND repository_id=?", ("example/swapa-" + kind,))))
                directory = Path(self.controller.settings.runtime_dir) / rr.RECORD_DIRECTORY
                self.assertIn("rolled_back", [json.loads((item / "record.json").read_text())["state"] for item in directory.iterdir()], "the after-check path keeps its record, marked rolled_back")

    def test_a_folder_above_the_held_parent_that_is_swapped_is_seen_too(self) -> None:
        team = self.projects / "team"
        team.mkdir()
        deep = make_checkout(team, "deep")
        params = self.params(deep, "example/deep")
        before = self.snapshot()
        moved = self.projects / "team.moved"

        def hook(point: str) -> None:
            if point == "before":
                os.rename(team, moved)
                shutil.copytree(moved, team, symlinks=True)
        with mock.patch.object(pa, "SWAP_HOOK", hook):
            result = self.send(params, "example/deep")
        self.assertIn("FOLDER_CHANGED", result.get("refused", ""), result)
        self.assertEqual(before, self.snapshot())

    def test_an_unswapped_add_still_checks_at_both_points_and_registers(self) -> None:
        folder = make_checkout(self.projects, "steady")
        calls: list[str] = []
        with mock.patch.object(pa, "SWAP_HOOK", calls.append):
            result = self.send(self.params(folder, "example/steady"), "example/steady")
        self.assertEqual("SUCCEEDED", result.get("outcome"), result)
        self.assertEqual(["before", "before", "after"], calls)
        self.assertIn("example/steady", self.controller.registry.repositories)

    def test_the_held_descriptors_are_closed_after_the_confirm_whatever_the_outcome(self) -> None:
        def open_descriptors() -> int:
            return len(os.listdir("/proc/self/fd"))
        folder = make_checkout(self.projects, "fdcheck")
        params = self.params(folder, "example/fdcheck")
        start = open_descriptors()
        self.swap_at("before", "symlink", folder)
        self.send(params, "example/fdcheck")
        self.assertLessEqual(open_descriptors(), start + 1)


class InitFolderIdentityTests(SwapMixin, InitWorld):
    def test_option_a_still_registers_and_checks_the_set_up_git_at_both_points(self) -> None:
        calls: list[str] = []
        with mock.patch.object(pa, "SWAP_HOOK", calls.append):
            result = self.isend()
        self.assertEqual("SUCCEEDED", result.get("outcome"), result)
        self.assertEqual(["before", "before", "after"], calls)
        self.assertIn("local/fresh", self.controller.registry.repositories)

    def test_a_swap_after_the_registry_write_undoes_the_set_up_and_restores_the_registry(self) -> None:
        params = self.iparams()
        registry = self.registry_file.read_bytes()
        self.swap_at("after", "other", self.folder)
        result = self.isend(params)
        self.assertIn("FOLDER_CHANGED", result.get("refused", ""), result)
        self.assertEqual(registry, self.registry_file.read_bytes())
        self.assertNotIn("local/fresh", self.controller.registry.repositories)
        self.assertEqual([], [tuple(row) for row in self.db.query("SELECT * FROM project_owners WHERE project_id='local/fresh'")])
        row = self.db.query("SELECT state,notice FROM project_adds WHERE source_kind='init'")
        self.assertEqual("abandoned", row[0][0])
        self.assertIn("moved or replaced", row[0][1])
        self.assertFalse((self.folder.with_name("fresh.moved") / ".git").exists(), "the .git ForgeCommand moved in was removed from the folder it was made in")

    def test_a_swap_right_before_the_write_refuses_and_writes_nothing(self) -> None:
        params = self.iparams()
        registry = self.registry_file.read_bytes()
        self.swap_at("before", "symlink", self.folder)
        result = self.isend(params)
        self.assertIn("FOLDER_CHANGED", result.get("refused", ""), result)
        self.assertEqual(registry, self.registry_file.read_bytes())
        self.assertNotIn("local/fresh", self.controller.registry.repositories)


# ----------------------------------------------------------------------------------------------- S5
class AdmissionTests(tpd.World):
    def setUp(self) -> None:
        super().setUp()
        self.hold = threading.Event()
        real = pd._real_wait

        def fake(process, timeout):  # type: ignore[no-untyped-def]
            if not self.hold.is_set() and tpd.BLOCK in process.args[4]:        # only the blocked (killed) children are "stuck"
                time.sleep(min(timeout, 0.02))
                return False
            return real(process, timeout)
        for name, value in (("_wait", fake), ("REAP_GRACE_SECONDS", 0.05), ("REAP_POLL_SECONDS", 0.02)):
            patcher = mock.patch.object(pd, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(self.hold.set)
        self.locations: list[str] = []

    def location(self, name: str) -> str:
        root = self.tmp / name
        root.mkdir()
        self.repo("proj", parent=root)
        self.locations.append(str(root))
        return str(root)

    def until(self, predicate) -> None:  # type: ignore[no-untyped-def]
        end = time.monotonic() + 10
        while not predicate() and time.monotonic() < end:
            time.sleep(0.02)
        self.assertTrue(predicate())

    def get_stuck(self, root: str, count: int) -> None:
        pd._CHILD_PRELUDE = tpd.BLOCK
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            pd.discover(root, ["proj"], deadline=0.2)
        self.assertEqual(pd.TIMEOUT_CODE, caught.exception.code)
        pd._CHILD_PRELUDE = ""
        self.until(lambda: pd.stuck_children() == count)

    def test_one_child_at_a_time_for_a_location_and_two_controller_wide(self) -> None:
        first, second, third = self.location("a"), self.location("b"), self.location("c")
        pd._CHILD_PRELUDE = tpd.BLOCK
        results: list[tuple[str, str]] = []

        def run(root: str) -> None:
            try:
                pd.discover(root, ["proj"], deadline=2.0)
            except mc.ModelChangeRefusal as exc:
                results.append((root, exc.code))
        threads = [threading.Thread(target=run, args=(first,)), threading.Thread(target=run, args=(second,))]
        for thread in threads:
            thread.start()
        self.until(lambda: pd.active_slots() == 2)
        again = self.refused(["proj"], pd.BUSY_CODE, root=first)
        self.assertIn("already being read", again)
        self.assertIn("two at a time", self.refused(["proj"], pd.BUSY_CODE, root=third))
        for thread in threads:
            thread.join(10)
        self.assertEqual(sorted([(first, pd.TIMEOUT_CODE), (second, pd.TIMEOUT_CODE)]), sorted(results))
        self.hold.set()
        self.settle()
        pd._CHILD_PRELUDE = ""
        self.assertTrue(pd.discover(first, ["proj"]).has_git)

    def test_a_retry_right_after_a_timeout_is_busy_and_another_location_still_gets_a_slot(self) -> None:
        first, second = self.location("a"), self.location("b")
        pd._CHILD_PRELUDE = tpd.BLOCK
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            pd.discover(first, ["proj"], deadline=0.2)
        self.assertEqual(pd.TIMEOUT_CODE, caught.exception.code)
        self.assertEqual(1, pd.active_slots(), "the killed child is not reaped yet, so it still holds its location")
        again = self.refused(["proj"], pd.BUSY_CODE, root=first)
        self.assertIn("already being read", again)
        self.assertEqual(1, pd.active_slots(), "no second child was started for that location")
        pd._CHILD_PRELUDE = ""
        self.assertTrue(pd.discover(second, ["proj"]).has_git, "another location still gets the second slot")

    def test_two_stuck_children_from_two_locations_leave_a_third_location_adding(self) -> None:
        first, second, third = self.location("a"), self.location("b"), self.location("c")
        self.get_stuck(first, 1)
        self.get_stuck(second, 2)
        self.assertEqual(0, pd.active_slots(), "stuck children are out of the active pool")
        self.assertEqual(2, pd.active_children(), "but their processes are still alive")
        self.assertEqual(sorted([first, second]), pd.stuck_locations())
        self.assertEqual(2, len(pd.notices()))
        self.assertTrue(pd.discover(third, ["proj"]).has_git, "a third location still adds")
        self.assertIn("not answering", self.refused(["proj"], pd.NOT_ANSWERING_CODE, root=first))
        self.assertIn("not answering", self.refused(["proj"], pd.NOT_ANSWERING_CODE, root=second))
        self.hold.set()
        self.until(lambda: pd.stuck_children() == 0 and pd.stuck_locations() == [])
        self.assertEqual([], pd.notices())
        self.assertTrue(pd.discover(first, ["proj"]).has_git, "reaped: the mark is cleared")

    def test_eight_stuck_children_refuse_every_location_in_words_and_reaping_clears_it(self) -> None:
        roots = [self.location(f"s{number}") for number in range(pd.MAX_STUCK)]
        for number, root in enumerate(roots, start=1):
            self.get_stuck(root, number)
        extra = self.location("ninth")
        text = self.refused(["proj"], pd.PAUSED_CODE, root=extra)
        for root in roots:
            self.assertIn(root, text, "the refusal names the stuck locations")
        self.assertIn("paused", text)
        self.assertEqual(pd.MAX_STUCK + 1, len(pd.notices()), "one notice for each stuck location and one for the full set")
        self.assertIn("every location", pd.notices()[-1])
        self.hold.set()
        self.until(lambda: pd.stuck_children() == 0)
        self.assertEqual([], pd.stuck_locations())
        self.assertEqual([], pd.notices())
        self.assertTrue(pd.discover(extra, ["proj"]).has_git)


# ----------------------------------------------------------------------------------------------- S7
class SentinelWorld(AddWorld):
    """Everything a refusal may leak into, searched for the sentinel: the answer, the digest (no plan is made), the audit and journal rows, the logs and the registry."""

    def setUp(self) -> None:
        super().setUp()
        self.records: list[str] = []

        class Collect(logging.Handler):
            def emit(handler, record: logging.LogRecord) -> None:  # noqa: N805
                self.records.append(record.getMessage())
        self.handler = Collect(level=logging.DEBUG)
        logging.getLogger().addHandler(self.handler)
        self.addCleanup(logging.getLogger().removeHandler, self.handler)

    def assert_no_sentinel(self, answer: Any) -> None:
        self.assertNotIn(SENTINEL, json.dumps(answer, default=str))
        self.assertNotIn(SENTINEL.encode(), self.registry_file.read_bytes())
        for table in ("audit_events", "project_adds", "project_owners", "repositories"):
            self.assertNotIn(SENTINEL, json.dumps([tuple(map(str, row)) for row in self.db.query(f"SELECT * FROM {table}")]), table)     # noqa: S608 - fixed names
        self.assertFalse([line for line in self.records if SENTINEL in line], "logs")

    def set_config(self, name: str, text: str) -> Path:
        folder = make_checkout(self.projects, name)
        with (folder / ".git" / "config").open("a") as handle:
            handle.write(text)
        return folder


class ParseFailureTests(SentinelWorld):
    def test_a_malformed_line_is_reported_by_category_and_line_number_only(self) -> None:
        cases = {"value": f"\tbroken line with {SENTINEL}\n", "header": f"[core {SENTINEL}\n", "quote": f'[remote "x"]\n\turl = "{SENTINEL}\n'}
        for name, text in cases.items():
            with self.subTest(case=name):
                folder = self.set_config("parse-" + name, text)
                before = self.durable()
                with self.assertRaises(ConductorErrorLike) as caught:
                    self.plan(folder, "example/parse-" + name)
                words = str(caught.exception)
                self.assertNotIn(SENTINEL, words)
                self.assertRegex(words, r"on line \d+")
                self.assertNotIn("[core", words)
                answer = self.send(self.params(folder, "example/parse-" + name), "example/parse-" + name)
                self.assertIn("refused", answer)
                self.assertRegex(answer["refused"], r"line \d+|could not be read")
                self.assert_no_sentinel(answer)
                self.assertEqual(before, self.durable())

    def test_the_parser_error_carries_only_a_line_and_a_category(self) -> None:
        from forgecommand.checkout_layout import SYNTAX_CATEGORIES, ConfigSyntax, _parse_config
        with self.assertRaises(ConfigSyntax) as caught:
            _parse_config(f"[core]\n\tname = ok\n\t{SENTINEL} !!\n")
        self.assertEqual(3, caught.exception.line)
        self.assertIn(caught.exception.category, SYNTAX_CATEGORIES)
        self.assertNotIn(SENTINEL, syntax_where(caught.exception))
        self.assertEqual("a line this reader does not understand", syntax_where(ValueError("anything")))


class OriginQueryFragmentTests(SentinelWorld):
    def test_an_origin_with_a_query_or_a_fragment_is_refused_without_echoing_it(self) -> None:
        addresses = {"query": f"https://gitlab.example.test/example/q.git?token={SENTINEL}", "fragment": f"ssh://git@gitlab.example.test/example/f.git#{SENTINEL}",
                     "scpquery": f"git@gitlab.example.test:example/s.git?{SENTINEL}", "plain-then-query": f"https://gitlab.example.test:8443/x/y?a=b&c={SENTINEL}"}
        for name, address in addresses.items():
            with self.subTest(address=name):
                folder = make_checkout(self.projects, "origin-" + name, remote=address.replace("{", "{{").replace("}", "}}"))
                before = self.durable()
                with self.assertRaises(mc.ModelChangeRefusal) as caught:
                    self.plan(folder, "example/origin-" + name)
                self.assertEqual("REMOTE_NOT_ALLOWED", caught.exception.code)
                self.assertNotIn(SENTINEL, str(caught.exception))
                answer = self.send(self.params(folder, "example/origin-" + name), "example/origin-" + name)
                self.assertIn("REMOTE_NOT_ALLOWED", answer.get("refused", ""), answer)
                self.assert_no_sentinel(answer)
                self.assertEqual(before, self.durable(), "no plan, no digest, no audit, no registry write")

    def test_a_pushurl_with_a_query_is_refused_the_same_way(self) -> None:
        folder = self.set_config("pushq", f'[remote "origin"]\n\tpushurl = https://gitlab.example.test/example/p.git?k={SENTINEL}\n')
        with self.assertRaises(mc.ModelChangeRefusal) as caught:
            self.plan(folder, "example/pushq")
        self.assertEqual("REMOTE_NOT_ALLOWED", caught.exception.code)
        self.assertNotIn(SENTINEL, str(caught.exception))
        self.assert_no_sentinel(str(caught.exception))

    def test_a_clean_origin_is_still_added(self) -> None:
        self.assertEqual("SUCCEEDED", self.send().get("outcome"))


ConductorErrorLike = mc.ModelChangeRefusal


if __name__ == "__main__":
    unittest.main()
