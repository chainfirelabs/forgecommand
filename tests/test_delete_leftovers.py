"""Issue 170: what Delete shows and offers beyond the data folder.

The plan and its digest do not change; the display counts the paths an older setup record names that are already gone in one line, gives size, date and advice for the
folders it keeps without proof, and, after a Delete that worked, asks once about the product's other folders (the setup evidence, the worker state folder, set-aside folders).
Every test runs in a scratch HOME with an injected service manager.
"""
from __future__ import annotations

import os
import unittest
from pathlib import Path
from unittest import mock

from forgecommand import file_names, render, setup_existing, setup_reset
from tests.test_setup_existing import World
from tests.test_setup_reset import FakeRunner

OFFER = "ForgeCommand also made these folders"
ASK = "Type yes to remove all of these"


def _gone_rows(count: int) -> list[dict]:
    return [{"what": "a path an older setup record names outside the default locations (x)", "path": f"/scratch/old-{n}", "action": "KEEP", "sha256": None,
             "reason": setup_reset.RECORDED_ABSENT_REASON, "recorded_elsewhere": True} for n in range(count)]


def _view(result: dict) -> str:
    """The plain-text view of a reset plan or result, through the public renderer."""
    return render.render(("setup", "reset"), result)


class Leftovers(World):
    def make(self) -> dict[str, Path]:
        """The folders a full Delete leaves behind, plus lookalikes that must stay unnamed."""
        self.install()
        (self.state / "setup").mkdir(parents=True, exist_ok=True)
        (self.state / "setup" / "journal.json").write_text("{}")
        worker = Path(self.env["HOME"]) / setup_reset.WORKER_STATE_DEFAULT
        worker.mkdir(parents=True)
        (worker / "worker.json").write_text("{}")
        (worker / "ledger.sqlite3").write_text("x" * 2000)
        controller = self.roots["controller"]
        aside = controller.parent / (file_names.set_aside_word(controller.name) + "_2026-01-01_00-00-00")
        aside.mkdir()
        (aside / "database.sqlite").write_text("old data")
        lookalike = controller.parent / (controller.name + "-notes")        # the product name in it, no marker, no set-aside name
        lookalike.mkdir()
        (lookalike / "keep.txt").write_text("mine")
        loose_worker = worker.parent / "forgecommand-worker-copy"          # a worker-like name without the marker file
        loose_worker.mkdir()
        return {"worker": worker, "aside": aside, "lookalike": lookalike, "loose_worker": loose_worker, "evidence": self.state / "setup"}

    def delete(self, replies: list[str]) -> tuple[int | None, str, list[str]]:
        runner = FakeRunner()
        session, prompts, out = self.session(["d", "delete", *replies], runner=runner)
        code = self.offer(session, runner=runner)
        return code, out.getvalue(), prompts


class OfferTests(Leftovers):
    def test_yes_removes_the_listed_folders_and_only_those(self) -> None:
        folders = self.make()
        code, text, prompts = self.delete(["yes"])
        self.assertEqual(0, code)
        self.assertIn(OFFER, text)
        self.assertTrue(prompts[-1].startswith(ASK))
        for name in ("worker", "aside", "evidence"):
            self.assertFalse(os.path.lexists(folders[name]), name)
            self.assertIn(str(folders[name]), text)
        self.assertTrue(folders["lookalike"].is_dir() and folders["loose_worker"].is_dir())
        self.assertNotIn(str(folders["lookalike"]), text)
        self.assertNotIn(str(folders["loose_worker"]), text)

    def test_any_other_answer_keeps_everything(self) -> None:
        folders = self.make()
        code, text, _prompts = self.delete(["y"])
        self.assertEqual(0, code)
        self.assertIn("so these folders and files were kept", text)
        for name in ("worker", "aside", "evidence"):
            self.assertTrue(folders[name].is_dir(), name)

    def test_no_answer_prints_the_commands_and_removes_nothing(self) -> None:
        folders = self.make()
        code, text, _prompts = self.delete([])
        self.assertEqual(0, code)
        self.assertIn("nothing more was removed", text)
        for name in ("worker", "aside", "evidence"):
            self.assertTrue(folders[name].is_dir(), name)
            self.assertIn(f"rm -rf --one-file-system -- {folders[name]}", text)
        self.assertNotIn("rm -rf --one-file-system -- " + str(folders["lookalike"]), text)

    def test_size_and_date_are_shown_for_each_offered_folder(self) -> None:
        self.make()
        _code, text, _prompts = self.delete(["x"])
        self.assertRegex(text, r"forgecommand-worker  \(the worker state folder .*; 2\.0 KB, newest change \d{4}-\d{2}-\d{2}\)")

    def test_a_worker_folder_without_its_marker_is_neither_offered_nor_named(self) -> None:
        folders = self.make()
        os.unlink(folders["worker"] / "worker.json")
        _code, text, _prompts = self.delete(["yes"])
        self.assertNotIn(str(folders["worker"]), text)
        self.assertTrue(folders["worker"].is_dir())

    def test_nothing_to_offer_asks_nothing(self) -> None:
        self.assertEqual([], setup_existing.leftovers(self.env))        # a machine with no evidence, worker or set-aside folder offers nothing
        session, prompts, out = self.session([])
        setup_existing.offer_leftovers(session, self.env)
        self.assertEqual(([], ""), (prompts, out.getvalue()))

    def _never_asks(self, choice: str) -> None:
        self.make()
        runner = FakeRunner()
        session, prompts, out = self.session([choice, "yes"], runner=runner)
        self.offer(session, runner=runner)
        self.assertNotIn(OFFER, out.getvalue())
        self.assertFalse(any(p.startswith(ASK) for p in prompts))

    def test_keep_never_asks(self) -> None:
        self._never_asks("r")

    def test_start_over_never_asks(self) -> None:
        self._never_asks("s")


class RefusalTests(Leftovers):
    def test_a_link_is_never_followed_or_removed(self) -> None:
        self.install()
        target = self.base / "elsewhere"
        target.mkdir()
        (target / "mine.txt").write_text("mine")
        link = self.base / "link-to-elsewhere"
        link.symlink_to(target)
        why = setup_reset.remove_leftover(link, [self.roots["controller"]])
        self.assertIn("symbolic link", why)
        self.assertTrue((target / "mine.txt").exists() and link.is_symlink())

    def test_another_device_inside_the_folder_stops_it(self) -> None:
        folders = self.make()
        with mock.patch.object(setup_reset, "_other_device", return_value="a mounted disk"):
            why = setup_reset.remove_leftover(folders["aside"], [self.roots["controller"]])
        self.assertIn("another device", why)
        self.assertTrue(folders["aside"].is_dir())

    def test_a_folder_that_holds_the_data_folder_is_never_removed(self) -> None:
        self.install()
        why = setup_reset.remove_leftover(self.roots["controller"].parent, [self.roots["controller"]])
        self.assertIn("never removes", why)
        self.assertTrue(self.roots["controller"].is_dir())

    def test_a_refusal_is_printed_as_a_problem_and_the_rest_still_go(self) -> None:
        folders = self.make()
        real = setup_reset.leftover_refusal

        def refuse_aside(path: Path, protected: list[Path]) -> str:
            return "it is a test refusal" if path == folders["aside"] else real(path, protected)

        with mock.patch.object(setup_reset, "leftover_refusal", refuse_aside):
            _code, text, _prompts = self.delete(["yes"])
        self.assertIn("was kept, because it is a test refusal", text)
        self.assertTrue(folders["aside"].is_dir())
        self.assertFalse(folders["worker"].exists())


class DisplayTests(Leftovers):
    def test_the_digest_does_not_depend_on_the_display(self) -> None:
        self.install()
        first = setup_reset.build_plan(self.env, False, FakeRunner())
        for entry in first["entries"]:
            setup_reset.annotation_lines(entry)
        _view({"entries": first["entries"], "digest": first["digest"]})
        second = setup_reset.build_plan(self.env, False, FakeRunner())
        self.assertEqual(first["digest"], second["digest"])
        self.assertEqual(first["entries"], second["entries"])

    def test_gone_rows_are_one_line_unless_verbose(self) -> None:
        plan = {"entries": _gone_rows(3), "digest": "0" * 64}
        text = _view(plan)
        self.assertIn("3 paths that an older setup record names are already gone", text)
        self.assertNotIn("/scratch/old-0", text)
        self.assertIn("/scratch/old-2", _view({**plan, "verbose": True}))
        self.assertIn("1 path that an older setup record names is already gone", _view({"entries": _gone_rows(1), "digest": "0" * 64}))

    def test_the_result_view_counts_gone_rows_too(self) -> None:
        kept = [{"path": f"/scratch/old-{n}", "reason": setup_reset.RECORDED_ABSENT_REASON} for n in range(2)]
        text = _view({"removed": [], "kept": kept, "problems": []})
        self.assertIn("2 paths that an older setup record names are already gone", text)
        self.assertNotIn("/scratch/old-1", text)

    def test_an_unrecorded_release_folder_and_the_evidence_show_size_date_and_advice(self) -> None:
        self.install()
        stray = self.roots["releases"] / "release-stray"
        (stray / "venv").mkdir(parents=True)
        (stray / "venv" / "file").write_text("y" * 1500)
        (self.state / "setup").mkdir(parents=True, exist_ok=True)
        session, _prompts, out = self.session(["r", "x"])
        self.offer(session)
        text = out.getvalue()
        self.assertRegex(text, r"size:   1\.5 KB, newest change \d{4}-\d{2}-\d{2}")
        self.assertIn("advice: reset cannot prove this is an install folder", text)
        self.assertIn("advice: this is only a record of what setup did", text)

    def test_a_capped_walk_says_at_least(self) -> None:
        self.install()
        folder = self.base / "many"
        folder.mkdir()
        for n in range(5):
            (folder / f"f{n}").write_text("z" * 10)
        with mock.patch.object(setup_reset, "FACTS_CAP", 3):
            self.assertTrue(setup_reset.facts_line(folder).startswith("at least "))
        self.assertFalse(setup_reset.facts_line(folder).startswith("at least "))

    def test_the_plan_command_emits_the_full_list_in_json_and_the_count_in_text(self) -> None:
        from forgecommand import cli
        gone = _gone_rows(2)
        entries = [*gone]
        for json_mode, expected in ((True, "/scratch/old-0"), (False, "2 paths that an older setup record names are already gone")):
            captured: list[dict] = []
            args = mock.Mock(confirm=None, delete_data=False, verbose=False)
            with mock.patch.object(setup_reset, "build_plan", return_value={"entries": entries, "digest": "0" * 64, "data_kept": "kept"}), \
                    mock.patch.object(cli, "json_output", return_value=json_mode), mock.patch.object(cli, "emit", side_effect=captured.append):
                setup_reset.run(args, FakeRunner(), self.env)
            self.assertIn(expected, " ".join(captured[0]["next"]), json_mode)


if __name__ == "__main__":
    unittest.main()
