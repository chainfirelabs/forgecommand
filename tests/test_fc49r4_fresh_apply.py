"""FC-49r4 (contract D10, D12(a); VM run-4 finding R4-1): a fresh setup after "Remove and start over" records what it wrote.

The setup state root is set aside with the data folder, and apply refuses, before it writes anything, when the apply record path already holds a record for a different plan.
Every test runs in a scratch HOME with an injected service manager.  Nothing touches a live controller, a port or a network.
"""
from __future__ import annotations

import datetime
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import file_names
from forgecommand import setup_reset, setup_worker_listener
from forgecommand import workstation_setup as ws
from forgecommand.errors import ConfigurationError
from tests import test_setup_reset as base

_OMP, FakeRunner = base._OMP, base.FakeRunner
STAMP = datetime.datetime(2026, 11, 10, 20, 35, 41)


class FreshApplyTests(unittest.TestCase):
    setUp = base.SetupResetTests.setUp
    _record_files = base.SetupResetTests._record_files

    def _run(self, python: Path) -> dict:
        """One wizard-style run: inspect, plan CLEAN with ``python`` as the interpreter the launcher names, apply."""
        inspection = ws.inspect(ws.deployment_profile(), **_OMP, config_root=ws.xdg_paths(self.env)[0], state_root=self.state, repository_roots=[],
                                launcher_path=self.roots["launcher"], unit_path=self.roots["unit"], env=self.env)
        with mock.patch.object(sys, "executable", str(python)):       # the plan is checked again from the interpreter at apply time
            planned = ws.plan(inspection, mode="CLEAN")
            done = ws.apply(planned, confirmation=planned["payload_sha256"], confirmation_ids=planned["payload"]["confirmations"])
        self.assertEqual("APPLIED", done["status"])
        return planned

    def _python(self, name: str) -> Path:
        path = self.roots["releases"] / name / "venv/bin/python"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("")
        return path

    def _reset(self, data: str) -> dict:
        with mock.patch.object(setup_reset, "_now", lambda: STAMP):
            return setup_reset.apply(self.env, setup_reset.build_plan(self.env, False, FakeRunner(), data), FakeRunner())

    def _tree(self, root: Path) -> dict[str, bytes]:
        return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}

    def _unit_sha(self) -> str:
        return ws._digest(self.roots["unit"].read_bytes())

    # --- the run-4 sequence
    def test_a_fresh_apply_after_start_over_writes_its_own_record_and_the_listener_finds_the_plan(self) -> None:
        first = self._run(self._python("release-one"))
        self.assertEqual([], self._reset("set_aside")["problems"])
        self.assertFalse(self.state.exists())
        aside = self.state.with_name(file_names.set_aside_word(self.state.name) + "_2026-11-10_20-35-41")
        self.assertTrue((aside / "setup" / "applies").is_dir())             # the run-3 evidence is renamed, not lost
        second = self._run(self._python("release-two"))
        self.assertNotEqual(first["payload_sha256"], second["payload_sha256"])
        records = self._record_files()
        self.assertEqual(1, len(records))
        payload = json.loads(records[0].read_text())["payload"]
        self.assertEqual(second["payload_sha256"], payload["plan_digest"])
        unit = next(a for a in payload["artifacts"] if a["path"] == str(self.roots["unit"]))
        self.assertEqual(self._unit_sha(), unit["applied_sha256"])
        found = setup_worker_listener.last_applied_plan(self.state, str(self.roots["unit"]), self._unit_sha())
        self.assertIsNotNone(found)
        self.assertEqual(second["payload_sha256"], found["payload_sha256"])

    def test_without_the_set_aside_the_second_apply_is_refused_before_it_writes_anything(self) -> None:
        # What run 4 did: the same inputs, so the same inspection digest, a different plan (another program folder), the old record still at its path.
        first = self._run(self._python("release-one"))
        self.assertEqual([], self._reset("set_aside")["problems"])
        aside = self.state.with_name(file_names.set_aside_word(self.state.name) + "_2026-11-10_20-35-41")
        aside.rename(self.state)                                           # put the evidence back: plain reset keeps it in place
        inspection = ws.inspect(ws.deployment_profile(), **_OMP, config_root=ws.xdg_paths(self.env)[0], state_root=self.state, repository_roots=[],
                                launcher_path=self.roots["launcher"], unit_path=self.roots["unit"], env=self.env)
        with mock.patch.object(sys, "executable", str(self._python("release-two"))):
            second = ws.plan(inspection, mode="CLEAN")
        self.assertEqual(ws._facts_digest(first["payload"]["inspection"]), ws._facts_digest(second["payload"]["inspection"]))     # the same facts; the readable names differ by the moment
        evidence, controller = self._tree(self.state), self.roots["controller"].exists()
        with self.assertRaises(ConfigurationError) as caught, mock.patch.object(sys, "executable", str(self._python("release-two"))):
            ws.apply(second, confirmation=second["payload_sha256"], confirmation_ids=second["payload"]["confirmations"])
        text = str(caught.exception)
        self.assertIn(first["payload"]["apply_record_path"], text)                    # the earlier record, under its own readable name
        self.assertIn("nothing was written", text)
        self.assertIn("Start over (S)", text)
        self.assertFalse(self.roots["launcher"].exists() or self.roots["unit"].exists())      # not one managed file was written
        self.assertEqual(controller, self.roots["controller"].exists())
        self.assertEqual(evidence, self._tree(self.state))                  # no plan, no journal event, nothing added to the evidence

    def test_a_record_superseded_by_a_plain_reset_still_refuses_a_different_plan(self) -> None:
        self._run(self._python("release-one"))
        self.assertEqual([], self._reset("keep")["problems"])
        self.assertTrue(any("SUPERSEDED_BY_RESET" in p.name for p in (self.state / "setup" / "journal").rglob("*.json")))
        # reset keeps the configuration, so the inspection differs; set the data aside by hand to get the same inspection digest back
        self.roots["controller"].rename(self.roots["controller"].with_name("controller.hand-aside"))
        inspection = ws.inspect(ws.deployment_profile(), **_OMP, config_root=ws.xdg_paths(self.env)[0], state_root=self.state, repository_roots=[],
                                launcher_path=self.roots["launcher"], unit_path=self.roots["unit"], env=self.env)
        with mock.patch.object(sys, "executable", str(self._python("release-two"))):
            second = ws.plan(inspection, mode="CLEAN")
        with self.assertRaises(ConfigurationError) as caught, mock.patch.object(sys, "executable", str(self._python("release-two"))):
            ws.apply(second, confirmation=second["payload_sha256"], confirmation_ids=second["payload"]["confirmations"])
        self.assertIn("nothing was written", str(caught.exception))
        self.assertFalse(self.roots["launcher"].exists() or self.roots["unit"].exists())

    # --- the state root is set aside like the data folder
    def test_set_aside_renames_the_state_root_whole_and_names_it_in_the_plan(self) -> None:
        self._run(self._python("release-one"))
        plan = setup_reset.build_plan(self.env, False, FakeRunner(), "set_aside")
        entry = next(e for e in plan["entries"] if e.get("folder") == "state")
        info = os.lstat(self.state)
        self.assertEqual((str(self.state), "SET_ASIDE", info.st_dev, info.st_ino), (entry["path"], entry["action"], entry["device"], entry["inode"]))
        self.assertIn(f"{self.state}-removed_", plan["data_kept"])
        self.assertNotIn("evidence " + str(self.state / "setup") + " is kept", plan["data_kept"])
        keep = setup_reset.build_plan(self.env, False, FakeRunner(), "keep")
        self.assertEqual("KEEP", next(e for e in keep["entries"] if e["path"] == str(self.state / "setup"))["action"])
        self.assertNotEqual(keep["digest"], plan["digest"])
        before = self._tree(self.state)
        result = self._reset("set_aside")
        aside = self.state.with_name(file_names.set_aside_word(self.state.name) + "_2026-11-10_20-35-41")
        self.assertEqual([], result["problems"])
        self.assertEqual(str(aside), result["state"]["set_aside_to"])
        self.assertFalse(os.path.lexists(self.state))
        after = self._tree(aside)
        for name, data in before.items():                                   # renamed whole: every evidence file is there, unchanged (reset's own supersede events are added)
            if "SUPERSEDED_BY_RESET" not in name:
                self.assertEqual(data, after[name], name)
        self.assertEqual([], [i for i in result["kept_data"] if i["what"] == "the setup evidence"])

    def test_keep_and_delete_leave_the_state_root_in_place(self) -> None:
        self._run(self._python("release-one"))
        result = self._reset("keep")
        self.assertEqual((None, True), (result["state"]["set_aside_to"], (self.state / "setup").is_dir()))
        self.assertEqual(str(self.state / "setup"), result["kept_data"][-1]["path"])

    def test_a_state_root_swapped_after_the_plan_is_refused_and_nothing_is_renamed(self) -> None:
        self._run(self._python("release-one"))
        plan = setup_reset.build_plan(self.env, False, FakeRunner(), "set_aside")
        moved = self.state.with_name("moved-away")

        def swap(_path: Path) -> None:        # between the data folder's last check and its rename: the state root becomes a different folder
            self.state.rename(moved)
            (self.state / "setup").mkdir(parents=True)

        with mock.patch.object(setup_reset, "_now", lambda: STAMP), mock.patch.object(setup_reset, "_before_data_change", swap):
            result = setup_reset.apply(self.env, plan, FakeRunner())
        self.assertIsNone(result["state"]["set_aside_to"])
        self.assertTrue(any("different folder" in p and str(self.state) in p for p in result["problems"]), result["problems"])
        self.assertTrue((self.state / "setup").is_dir() and moved.is_dir())
        self.assertEqual([], list(self.state.parent.glob(file_names.set_aside_word(self.state.name) + "_*")))

    def test_an_unsafe_state_root_is_kept_with_a_reason_in_the_plan(self) -> None:
        self._run(self._python("release-one"))
        with mock.patch.object(setup_reset, "_state_unsafe", lambda env, roots: "it holds a mount point; kept"):
            plan = setup_reset.build_plan(self.env, False, FakeRunner(), "set_aside")
        entry = next(e for e in plan["entries"] if e["path"] == str(self.state / "setup"))
        self.assertEqual("KEEP", entry["action"])
        self.assertIn("not set aside: it holds a mount point", entry["reason"])
        self.assertFalse(any(e.get("folder") == "state" for e in plan["entries"]))
        self.assertIn("stays where it is", plan["data_kept"])

    def test_the_state_root_checks_refuse_a_link_and_a_home_folder(self) -> None:
        self._run(self._python("release-one"))
        self.assertEqual("", setup_reset._state_unsafe(self.env, self.roots))
        real = self.state.with_name("real-state")
        self.state.rename(real)
        self.state.symlink_to(real)
        self.assertIn("symbolic link", setup_reset._state_unsafe(self.env, self.roots))
        self.state.unlink()
        real.rename(self.state)
        self.assertIn("is, or holds", setup_reset._state_unsafe(self.env, {**self.roots, "state": self.state.parent.parent}))

    def test_an_existing_target_name_is_never_replaced_the_state_root_takes_the_next_number(self) -> None:
        self._run(self._python("release-one"))
        taken = self.state.with_name(file_names.set_aside_word(self.state.name) + "_2026-11-10_20-35-41")
        taken.mkdir()
        with mock.patch.object(setup_reset, "_now", lambda: STAMP):
            result = self._reset("set_aside")
        self.assertEqual([], [p for p in result["problems"] if "setup evidence folder" in p])
        self.assertTrue((taken.with_name(taken.name + "_2") / "setup").is_dir())
        self.assertEqual([], list(taken.iterdir()))


if __name__ == "__main__":
    unittest.main()
