"""FC-37.13d2b1: the intents ``folder.write`` and ``folder.restore`` (the first file write in SHADOW mode).

* A write: approving alone changes no file; ``folder.write`` then does, with ``DONE``, the audit rows and the events; a new candidate after approval and a folder edited between the digest and the write refuse
  and name the file; nothing is reused, so a plan is made again for every write.
* Refusals for both intents, each leaving the folder as it was and writing no row: outside SHADOW, the emergency stop, another account (an administrator included), an entry removed, a stale digest, an automation
  principal, a reader without the level, a setting that cannot be read.
* Dependencies: a step that waits for one not written, one that failed, one put back (with and without paths left), one approved again after its write, another project's, and one whose result equals its base.
* The restore puts the folder back through the intent; another step's write, a malformed name, a restore with paths left, a failed write and a failed restore (outcome FAILED with a code and the write's name).
* A replay returns the stored result and writes nothing more; a huge report still gives a usable result; the timeline gives a fixed sentence for the six events.
Everything runs in a throwaway tree on a real file system with a real database and real Git; no port, no network, no model.
"""
from __future__ import annotations

import dataclasses
import json
import os
from pathlib import Path
from typing import Any
from unittest import mock

from forgecommand import folder_swap as fs
from forgecommand import folder_write as fw
from forgecommand import timeline
from forgecommand import writable_folders as wf
from forgecommand.intents import IntentError, IntentInvalid
from tests import fast_fixtures
from tests.test_folder_swap import SwapWorld
from tests.test_folder_write_plan import FOLDER, Entry

WRITE_EVENTS = ("FOLDER_WRITE_STARTED", "FOLDER_WRITE_DONE", "FOLDER_WRITE_FAILED", "FOLDER_WRITE_RESTORE_STARTED", "FOLDER_WRITE_RESTORE_DONE", "FOLDER_WRITE_RESTORE_FAILED")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class IntentFolderWorld(SwapWorld):
    """Ana's folder holds ``a.txt`` and ``b.txt``; Ana (an operator) owns the step's project, Bob is another operator, Root an administrator and a robot an automation principal."""

    def setUp(self) -> None:
        self.ana: str | None = None
        super().setUp()
        self.accounts = self.service.accounts
        for name, role in (("Ana", "operator"), ("Bob", "operator"), ("Root", "admin")):
            self.accounts.create(name, role, actor="test")
        self.principals: dict[str, Any] = {}
        for device, name in (("ana-phone", "Ana"), ("bob-phone", "Bob"), ("root-phone", "Root")):
            _, self.principals[device] = self.token_principal(device, "human", "read", "task:review")
            self.accounts.attach(device, name, actor="test")
        _, self.principals["robot"] = self.token_principal("robot", "automation", "read", "task:review")
        _, self.principals["reader"] = self.token_principal("reader-phone", "human", "read")
        self.ana = next(item["account_id"] for item in self.accounts.list() if item["name"] == "Ana")
        self.bind()
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO project_owners(project_id,account_id,assigned_at,assigned_by) VALUES(?,?,?,?)", (FOLDER, self.ana, "2026-11-04T12:00:00Z", "test"))
        self.folders = (wf.WritableFolder(str(self.folder), self.ana),)
        patcher = mock.patch.object(self.service, "_writable_folders", side_effect=lambda: self.folders)
        patcher.start()
        self.addCleanup(patcher.stop)

    def bind(self, repository_id: str = FOLDER, *, inode_shift: int = 0) -> None:
        """The folder is bound to Ana's account (the base world binds it before the accounts exist, so that first call is skipped)."""
        if self.ana is None:
            return
        details = os.stat(self.folder)
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO folder_bindings(repository_id,path,device,inode,account,created_at) VALUES(?,?,?,?,?,?)",
                               (repository_id, str(self.folder), str(details.st_dev), str(details.st_ino + inode_shift), self.ana, "2026-11-04T12:00:00Z"))

    # ---- the scenario: a.txt replaced and c.txt added (the folder holds a.txt and b.txt)
    def one(self, change: dict[str, Entry | None] | None = None) -> str:
        base = self.lay_out({"a.txt": b"alpha old\n", "b.txt": b"bravo\n"})
        self.plan_of(base, change or {"a.txt": ("100644", b"alpha new\n"), "c.txt": ("100644", b"charlie\n")})
        return self.task

    def after(self, previous: dict[str, Entry], change: dict[str, Entry | None]) -> str:
        """A step built on the one before it: its base is the earlier candidate, which the folder holds once that was written."""
        candidate = dict(previous)
        for path, entry in change.items():
            if entry is None:
                del candidate[path]
            else:
                candidate[path] = entry
        self.approved(candidate)
        return self.task

    # ---- the pipeline
    def send(self, intent: str, target: str, params: dict[str, Any] | None = None, who: str = "ana-phone", *, bound: bool = True) -> dict[str, Any]:
        params = params or {}
        principal = self.principals[who]
        kwargs = {"precondition_digest": self.service.precondition_digest(intent, target, params, principal)} if bound else {}
        return self.service.submit(principal, self.envelope(intent, target, params, **kwargs))

    def write(self, target: str, who: str = "ana-phone") -> dict[str, Any]:
        return self.send("folder.write", target, None, who)

    def restore(self, target: str, write_id: str, who: str = "ana-phone") -> dict[str, Any]:
        return self.send("folder.restore", target, {"write_id": write_id}, who)

    def done(self, outcome: dict[str, Any]) -> dict[str, Any]:
        self.assertEqual("SUCCEEDED", outcome["outcome"], outcome)
        return outcome["result"]

    def written(self, target: str) -> str:
        result = self.done(self.write(target))
        self.assertEqual("DONE", result["status"])
        return result["write_id"]

    def refused(self, call: Any, *words: str) -> str:
        """The call is refused (an error before the step, or a ``FAILED`` outcome), the folder is as it was and no new write row exists; returns the plain words."""
        before, rows = self.contents(), self.db.query("SELECT COUNT(*) FROM folder_writes")[0][0]
        try:
            outcome = call()
        except IntentError as error:
            said = str(error)
        else:
            self.assertEqual("FAILED", outcome["outcome"], outcome)
            said = outcome["error"]["message"]
        self.assertEqual(before, self.contents())
        self.assertEqual(rows, self.db.query("SELECT COUNT(*) FROM folder_writes")[0][0])
        for word in words:
            self.assertIn(word, said)
        return said

    def emergency_stop(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO controller_metadata(key,value,updated_at) VALUES('emergency_stop','true','2026-11-05T00:00:00Z') ON CONFLICT(key) DO UPDATE SET value='true'")


class WriteTests(IntentFolderWorld):
    def test_approving_alone_changes_nothing_and_the_write_changes_the_folder_with_its_records(self) -> None:
        task = self.one()
        before = self.contents()
        self.assertEqual({"a.txt": b"alpha old\n", "b.txt": b"bravo\n"}, before)
        result = self.done(self.write(task))
        self.assertEqual({"write_id", "status", "text", "text_cut", "left", "left_more"}, set(result))
        self.assertEqual(("DONE", False, [], 0), (result["status"], result["text_cut"], result["left"], result["left_more"]))
        self.assertEqual(self.candidate_content, self.contents())
        self.assertEqual(["STARTED", "DONE"], self.events())
        self.assertEqual(["FOLDER_WRITE_STARTED", "FOLDER_WRITE_DONE"], self.audits())
        self.assertEqual([(result["write_id"], task)], [tuple(row) for row in self.db.query("SELECT write_id,task_id FROM folder_writes")])
        self.assertEqual(["write-"], [result["write_id"][:6]])

    def test_the_copies_of_a_write_live_in_runtime_dir_and_not_under_root(self) -> None:
        task = self.one()
        result = self.done(self.write(task))
        settings = self.controller.settings
        self.assertTrue((Path(settings.runtime_dir) / "folder-copies" / result["write_id"]).is_dir())
        self.assertFalse((Path(settings.root) / "folder-copies").exists())

    def test_a_new_candidate_after_approval_refuses_and_nothing_is_written(self) -> None:
        task = self.one()
        newer = self.commit({"a.txt": ("100644", b"other\n"), "b.txt": ("100644", b"bravo\n")}, self.base)
        self.attempt_of(task, 2, self.base, newer)
        self.refused(lambda: self.write(task), "approve")
        self.assertEqual([], self.db.query("SELECT * FROM folder_writes"))

    def test_a_plan_is_never_reused_so_a_file_edited_after_the_digest_refuses_and_is_named(self) -> None:
        task = self.one()
        digest = self.service.precondition_digest("folder.write", task, {}, self.principals["ana-phone"])
        (self.folder / "a.txt").write_bytes(b"the person's own edit\n")
        said = self.refused(lambda: self.service.submit(self.principals["ana-phone"], self.envelope("folder.write", task, {}, precondition_digest=digest)), "a.txt")
        self.assertIn("Nothing was written to the folder", said)
        self.assertEqual(b"the person's own edit\n", (self.folder / "a.txt").read_bytes())

    def test_a_replay_with_the_same_key_returns_the_stored_result_and_writes_nothing_more(self) -> None:
        task = self.one()
        envelope = self.envelope("folder.write", task, {}, precondition_digest=self.service.precondition_digest("folder.write", task, {}, self.principals["ana-phone"]))
        first = self.service.submit(self.principals["ana-phone"], envelope)
        after = (self.contents(), self.events(), self.audits(), self.db.query("SELECT COUNT(*) FROM folder_writes")[0][0])
        again = self.service.submit(self.principals["ana-phone"], envelope)
        self.assertTrue(again["idempotent_replay"])
        self.assertEqual(first["result"], again["result"])
        self.assertEqual(after, (self.contents(), self.events(), self.audits(), self.db.query("SELECT COUNT(*) FROM folder_writes")[0][0]))

    def test_a_huge_report_still_gives_a_usable_result_that_is_not_truncated(self) -> None:
        task = self.one()
        report = "x" * 150_000
        with mock.patch.object(fs, "carry_out", return_value=fs.WriteResult("write-" + "a" * 32, "DONE", report)):
            result = self.done(self.write(task))
        self.assertNotIn("truncated", result)
        self.assertEqual((4000, True, "DONE"), (len(result["text"]), result["text_cut"], result["status"]))


class RefusalTests(IntentFolderWorld):
    def both(self) -> tuple[str, str]:
        """A step written once (so a restore has something to name); returns the step and the write."""
        task = self.one()
        return task, self.written(task)

    def calls(self, task: str, write_id: str, who: str = "ana-phone") -> dict[str, Any]:
        return {"folder.write": lambda: self.write(task, who), "folder.restore": lambda: self.restore(task, write_id, who)}

    def test_outside_shadow_mode_a_write_and_a_restore_are_refused(self) -> None:
        task, write_id = self.both()
        self.controller.settings = dataclasses.replace(self.controller.settings, rollout_mode="BRANCH_PUSH")
        for name, call in self.calls(task, write_id).items():
            with self.subTest(name):
                self.refused(call, "SHADOW")

    def test_the_emergency_stop_refuses_both_and_says_to_clear_it(self) -> None:
        task, write_id = self.both()
        self.emergency_stop()
        for name, call in self.calls(task, write_id).items():
            with self.subTest(name):
                self.refused(call, "emergency stop", "Clear the emergency stop")

    def test_another_account_an_administrator_included_is_refused_on_this_entry(self) -> None:
        task, write_id = self.both()
        for who, words in (("bob-phone", "not shared with you"), ("root-phone", "set aside for you")):
            for name, call in self.calls(task, write_id, who).items():
                with self.subTest(who=who, intent=name):
                    said = self.refused(call, words)
                    if who == "root-phone":
                        self.assertIn("Nothing was written to the folder", said)

    def test_an_entry_that_was_removed_refuses_both_with_plain_words(self) -> None:
        task, write_id = self.both()
        self.folders = ()
        for name, call in self.calls(task, write_id).items():
            with self.subTest(name):
                self.refused(call, "cannot receive work in this folder")

    def test_a_setting_that_cannot_be_read_refuses_with_plain_words(self) -> None:
        task, write_id = self.both()
        with mock.patch.object(self.service, "_writable_folders", side_effect=ValueError("broken")):
            for name, call in self.calls(task, write_id).items():
                with self.subTest(name):
                    self.refused(call, "cannot be read", "setup setting list")

    def test_a_stale_digest_refuses_both(self) -> None:
        task = self.one()
        stale_write = self.service.precondition_digest("folder.write", task, {}, self.principals["ana-phone"])
        newer = self.commit({"a.txt": ("100644", b"other\n"), "b.txt": ("100644", b"bravo\n")}, self.base)
        self.attempt_of(task, 2, self.base, newer)
        self.refused(lambda: self.service.submit(self.principals["ana-phone"], self.envelope("folder.write", task, {}, precondition_digest=stale_write)), "changed since")

    def test_a_stale_restore_digest_refuses(self) -> None:
        task, write_id = self.both()
        digest = self.service.precondition_digest("folder.restore", task, {"write_id": write_id}, self.principals["ana-phone"])
        self.done(self.restore(task, write_id))
        self.assertEqual({"a.txt": b"alpha old\n", "b.txt": b"bravo\n"}, self.contents())
        before = self.contents()
        self.refused(lambda: self.service.submit(self.principals["ana-phone"], self.envelope("folder.restore", task, {"write_id": write_id}, precondition_digest=digest)), "changed since")
        self.assertEqual(before, self.contents())

    def test_an_automation_principal_and_a_reader_without_the_level_are_refused(self) -> None:
        task, write_id = self.both()
        for who, words in (("robot", "human"), ("reader", "task:review")):
            for name, call in self.calls(task, write_id, who).items():
                with self.subTest(who=who, intent=name):
                    self.refused(call, words)

    def test_the_digest_is_required_and_a_malformed_write_name_is_invalid(self) -> None:
        task, write_id = self.both()
        with self.assertRaises(IntentInvalid):
            self.service.submit(self.principals["ana-phone"], self.envelope("folder.write", task, {}))
        for bad in ("write-xyz", "", "write-" + "A" * 32, 5, None):
            with self.subTest(bad=bad), self.assertRaisesRegex(IntentInvalid, "write_id"):
                self.service.submit(self.principals["ana-phone"], self.envelope("folder.restore", task, {"write_id": bad}, precondition_digest="0" * 64))
        with self.assertRaises(IntentInvalid):
            self.service.submit(self.principals["ana-phone"], self.envelope("folder.write", task, {"write_id": write_id}, precondition_digest="0" * 64))


class DependencyTests(IntentFolderWorld):
    BASE = {"a.txt": ("100644", b"alpha old\n"), "b.txt": ("100644", b"bravo\n")}

    def chain(self) -> tuple[str, str]:
        """T-first changes a.txt; T-second (built on it) changes b.txt."""
        first = self.one({"a.txt": ("100644", b"alpha new\n")})
        first_candidate = {"a.txt": ("100644", b"alpha new\n"), "b.txt": ("100644", b"bravo\n")}
        self.base = self.db.query("SELECT result_commit_sha FROM attempts WHERE task_id=? ORDER BY attempt_number DESC LIMIT 1", (first,))[0][0]
        second = self.after(first_candidate, {"b.txt": ("100644", b"bravo new\n")})
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO dependencies(task_id,depends_on_task_id) VALUES(?,?)", (second, first))
        return first, second

    def test_a_step_waits_for_a_dependency_that_is_not_written(self) -> None:
        first, second = self.chain()
        said = self.refused(lambda: self.write(second), first, "never written")
        self.assertIn("Write those first", said)

    def test_a_dependency_written_done_lets_the_dependant_write(self) -> None:
        first, second = self.chain()
        self.written(first)
        self.written(second)
        self.assertEqual({"a.txt": b"alpha new\n", "b.txt": b"bravo new\n"}, self.contents())

    def test_a_failed_dependency_is_not_written(self) -> None:
        first, second = self.chain()
        with mock.patch.object(fs, "_fsync_file", side_effect=OSError(5, "disk")):
            self.assertEqual("FAILED", self.write(first)["outcome"])
        self.refused(lambda: self.write(second), first, "failed")

    def test_a_restored_dependency_is_not_written_with_or_without_paths_left(self) -> None:
        first, second = self.chain()
        write_id = self.written(first)
        self.assertEqual("RESTORE_DONE", self.done(self.restore(first, write_id))["status"])
        self.refused(lambda: self.write(second), first, "put back")
        again = self.written(first)
        (self.folder / "a.txt").write_bytes(b"the person's later edit\n")
        left = self.done(self.restore(first, again))
        self.assertTrue(left["left"], left)
        self.refused(lambda: self.write(second), first, "put back")

    def test_an_approval_changed_since_the_write_and_another_repository_are_not_written(self) -> None:
        first, second = self.chain()
        self.written(first)
        newer = self.commit({"a.txt": ("100644", b"alpha other\n"), "b.txt": ("100644", b"bravo\n")}, self.base)
        self.attempt_of(first, 2, self.base, newer)
        self.refused(lambda: self.write(second), first, "no current approval")
        self.to_decision(first)
        self.approve(first)
        self.refused(lambda: self.write(second), first, "approved again")
        with self.db.transaction() as connection:
            connection.execute("UPDATE tasks SET repository_id=? WHERE task_id=?", ("example/forgecommand", first))
        self.refused(lambda: self.write(second), first, "another project")

    def test_a_dependency_whose_result_equals_its_base_counts_as_written(self) -> None:
        base = self.lay_out({"a.txt": b"alpha old\n", "b.txt": b"bravo\n"})
        empty = self.commit(dict(base))      # (the same tree as the base, a different commit)
        self.task = "F1"
        self.controller.add_task(task_id="F1", repository_id=FOLDER, objective="change nothing", risk_class="LOW")
        self.attempt_of("F1", 1, self.base, empty)
        self.to_decision("F1")
        self.approve("F1")
        self.assertEqual([], fw.unwritten_dependencies(self.controller, "F1"))
        self.base = empty
        second = self.after(base, {"b.txt": ("100644", b"bravo new\n")})
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO dependencies(task_id,depends_on_task_id) VALUES(?,?)", (second, "F1"))
        self.assertEqual([], fw.unwritten_dependencies(self.controller, second))
        self.written(second)
        self.assertEqual(b"bravo new\n", (self.folder / "b.txt").read_bytes())

    def empty_chain(self) -> tuple[str, str, str]:
        """A changes a.txt; B changes nothing and builds on A; C changes b.txt and builds on B."""
        first = self.one({"a.txt": ("100644", b"alpha new\n")})
        first_candidate = {"a.txt": ("100644", b"alpha new\n"), "b.txt": ("100644", b"bravo\n")}
        built_on_first = self.db.query("SELECT result_commit_sha FROM attempts WHERE task_id=? ORDER BY attempt_number DESC LIMIT 1", (first,))[0][0]
        empty = self.commit(dict(first_candidate), built_on_first)
        self.controller.add_task(task_id="E1", repository_id=FOLDER, objective="change nothing", risk_class="LOW")
        self.attempt_of("E1", 1, built_on_first, empty)
        self.to_decision("E1")
        self.approve("E1")
        self.base = empty
        third = self.after(first_candidate, {"b.txt": ("100644", b"bravo new\n")})
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO dependencies(task_id,depends_on_task_id) VALUES(?,?)", ("E1", first))
            connection.execute("INSERT INTO dependencies(task_id,depends_on_task_id) VALUES(?,?)", (third, "E1"))
        return first, "E1", third

    def test_an_empty_change_counts_only_when_what_it_builds_on_is_written(self) -> None:
        first, empty, third = self.empty_chain()
        listed = fw.unwritten_dependencies(self.controller, third)
        self.assertEqual([empty], [name for name, _why in listed])
        self.assertIn(f"it changes nothing itself, but it builds on {first}, which is not written", listed[0][1])
        self.refused(lambda: self.write(third), first, "builds on")
        self.written(first)
        self.assertEqual([], fw.unwritten_dependencies(self.controller, third))
        self.written(third)
        self.assertEqual(b"bravo new\n", (self.folder / "b.txt").read_bytes())


class RestoreTests(IntentFolderWorld):
    def test_a_restore_puts_the_folder_back_through_the_intent(self) -> None:
        task = self.one()
        before = self.contents()
        write_id = self.written(task)
        self.assertNotEqual(before, self.contents())
        result = self.done(self.restore(task, write_id))
        self.assertEqual((write_id, "RESTORE_DONE", [], 0, False), (result["write_id"], result["status"], result["left"], result["left_more"], result["text_cut"]))
        self.assertEqual(before, self.contents())
        self.assertEqual(["STARTED", "DONE", "RESTORE_STARTED", "RESTORE_DONE"], self.events())

    def test_a_write_of_another_step_is_refused_and_a_malformed_name_is_invalid(self) -> None:
        task = self.one()
        write_id = self.written(task)
        self.controller.add_task(task_id="OTHER", repository_id=FOLDER, objective="another step", risk_class="LOW")
        self.refused(lambda: self.restore("OTHER", write_id), "no write with that name")
        self.refused(lambda: self.restore(task, "write-" + "0" * 32), "no write with that name")

    def test_a_restore_with_paths_left_succeeds_and_names_them(self) -> None:
        task = self.one()
        write_id = self.written(task)
        (self.folder / "a.txt").write_bytes(b"the person's later edit\n")
        result = self.done(self.restore(task, write_id))
        self.assertEqual("RESTORE_DONE", result["status"])
        self.assertEqual(1, len(result["left"]), result["left"])
        self.assertTrue(result["left"][0].startswith("a.txt"), result["left"])
        self.assertEqual(0, result["left_more"])
        self.assertEqual(b"the person's later edit\n", (self.folder / "a.txt").read_bytes())


class FailureTests(IntentFolderWorld):
    def test_a_failed_write_has_outcome_failed_a_code_and_names_the_write(self) -> None:
        task = self.one()
        with mock.patch.object(fs, "_fsync_file", side_effect=OSError(5, "disk")):
            outcome = self.write(task)
        self.assertEqual("FAILED", outcome["outcome"])
        write_id = self.db.query("SELECT write_id FROM folder_writes")[0][0]
        self.assertEqual("folder_write_failed", outcome["error"]["code"])
        self.assertIn(write_id, outcome["error"]["message"])
        self.assertNotIn("some of the result and not all of it", outcome["error"]["message"])
        self.assertLessEqual(len(outcome["error"]["message"]), 1000)
        self.assertEqual(["STARTED", "FAILED"], self.events())
        self.assertNotIn("result", outcome)

    def test_a_failed_restore_has_outcome_failed_a_code_and_names_the_write(self) -> None:
        task = self.one()
        write_id = self.written(task)
        with mock.patch.object(fs, "_fsync_file", side_effect=OSError(5, "disk")):
            outcome = self.restore(task, write_id)
        self.assertEqual(("FAILED", "folder_restore_failed"), (outcome["outcome"], outcome["error"]["code"]))
        self.assertIn(write_id, outcome["error"]["message"])
        self.assertNotIn("may not yet be as it was before the write", outcome["error"]["message"].split("The start of its report")[0])      # (the report, written by the swap, speaks for itself)
        self.assertEqual(["STARTED", "DONE", "RESTORE_STARTED", "RESTORE_FAILED"], self.events())


class PreconditionRouteTests(IntentFolderWorld):
    def test_the_digest_a_client_reads_for_a_restore_is_accepted_by_submit(self) -> None:
        from urllib.parse import parse_qs

        from forgecommand.service import precondition_params
        task = self.one()
        write_id = self.written(task)
        query = parse_qs(f"type=folder.restore&target={task}&write_id={write_id}", keep_blank_values=True, strict_parsing=True)
        params = precondition_params(query)
        self.assertEqual({"write_id": write_id}, params)
        principal = self.principals["ana-phone"]
        reading = self.service.precondition("folder.restore", task, params, principal=principal)
        done = self.done(self.service.submit(principal, self.envelope("folder.restore", task, {"write_id": write_id}, precondition_digest=reading["precondition_digest"])))
        self.assertEqual("RESTORE_DONE", done["status"])
        for bad in ({"type": ["folder.write"], "write_id": [write_id]}, {"type": ["folder.restore"], "write_id": ["nope"]}):
            with self.assertRaises(IntentInvalid):
                precondition_params(bad)


class WordsTests(IntentFolderWorld):
    def test_the_timeline_gives_a_fixed_sentence_for_all_six_events_with_no_path_in_it(self) -> None:
        task = self.one()
        write_id = self.written(task)
        self.done(self.restore(task, write_id))
        rows = [dict(row) for row in self.db.query("SELECT * FROM audit_events WHERE event_type LIKE 'FOLDER_WRITE_%' ORDER BY audit_id")]
        self.assertEqual(["FOLDER_WRITE_STARTED", "FOLDER_WRITE_DONE", "FOLDER_WRITE_RESTORE_STARTED", "FOLDER_WRITE_RESTORE_DONE"], [row["event_type"] for row in rows])
        for event in WRITE_EVENTS:
            row = {"audit_id": 1, "occurred_at": "", "event_type": event, "task_id": task, "repository_id": FOLDER, "details_json": json.dumps({"path": str(self.folder)})}
            said = timeline.describe(row)
            with self.subTest(event):
                self.assertEqual(timeline._EVENTS[event][1].format(task=f" ({task})"), said["sentence"])
                self.assertIn(f"({task})", said["sentence"])
                self.assertNotIn(str(self.folder), said["sentence"])
                self.assertNotIn(os.sep, said["sentence"])
                self.assertEqual("failure" if event.endswith("FAILED") else "approval", said["kind"])
                hidden = timeline.describe(row, hide_work=True)["sentence"]      # (a reader who may not see the step gets no id)
                self.assertNotIn(task, hidden)
        for row in rows:
            self.assertNotIn(str(self.folder), json.dumps(timeline.describe(row)))


# ====================================================================================================== FC-37.13d2b2: the words an approval of a folder's step shows
class ApprovalWordsTests(IntentFolderWorld):
    SHADOW = ("Approving writes nothing to the folder {where}. Writing the result there is a separate step you choose afterward, and a copy of each file it changes is kept first.")
    OTHER = "Approving writes nothing to the folder {where}, and writing there is available only in SHADOW mode."

    def summary(self, task: str) -> dict[str, Any]:
        from forgecommand import attention
        with self.db.transaction() as connection:
            return attention.approval_summary(connection, self.controller.settings, task)

    def test_both_modes_add_one_sentence_and_none_adds_nothing_for_other_steps(self) -> None:
        from forgecommand import attention
        plain_shadow, rejecting = attention._approving_words("SHADOW")
        plain_other, _ = attention._approving_words("AUTONOMOUS")
        self.assertEqual((plain_shadow, rejecting), attention._approving_words("SHADOW", None))
        self.assertEqual(plain_other, attention._approving_words("AUTONOMOUS", None)[0])
        shadow, rejecting_again = attention._approving_words("SHADOW", "/home/ana/notes")
        self.assertEqual(plain_shadow + " " + self.SHADOW.format(where="/home/ana/notes"), shadow)
        self.assertEqual(plain_other + " " + self.OTHER.format(where="/home/ana/notes"), attention._approving_words("AUTONOMOUS", "/home/ana/notes")[0])
        self.assertEqual(rejecting, rejecting_again)
        self.assertEqual(plain_shadow + " Approving writes nothing to the folder. Writing the result there is a separate step you choose afterward, and a copy of each file it changes is kept first.",
                         attention._approving_words("SHADOW", "")[0])

    def test_the_summary_reads_the_path_for_a_folder_step_and_carries_it_to_the_direction_words(self) -> None:
        from forgecommand import attention
        task = self.one()
        summary = self.summary(task)
        self.assertIn(self.SHADOW.format(where=str(self.folder)), summary["approving"])
        self.assertTrue(attention._approving_with_direction_words(summary).startswith(summary["approving"]))

    def test_a_missing_binding_row_or_a_read_error_says_the_folder_and_still_shows_the_approval(self) -> None:
        from forgecommand import attention
        with self.db.transaction() as connection:
            self.assertEqual("", attention._folder_path(connection, "local/folder-0000000000000000"))
            self.assertIsNone(attention._folder_path(connection, "local/not-a-folder"))
        broken = mock.Mock()
        broken.execute.side_effect = RuntimeError("unreadable")
        self.assertEqual("", attention._folder_path(broken, FOLDER))
        with mock.patch.object(attention, "_folder_path", return_value=""):
            summary = self.summary(self.one())
        self.assertIn("Approving writes nothing to the folder. Writing the result there", summary["approving"])
        self.assertIn("Approving records your decision only.", summary["approving"])

    def test_a_plain_step_has_no_folder_sentence(self) -> None:
        from forgecommand import attention
        with mock.patch.object(attention, "_folder_path", return_value=None):
            summary = self.summary(self.one())
        self.assertNotIn("Approving writes nothing to", summary["approving"])
