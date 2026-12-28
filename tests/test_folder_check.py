"""FC-37.13c2a: the read-only check of a typed folder (``GET /api/v1/folders/check?path=``).

Everything runs over the route as the dashboard sends it, against a throwaway controller, a real database and real Git; no port but the test's own, no network, no model.
* What it says, for a folder with and without Git: counts, the largest files, what is left out, names that look secret, links, and the digest a plan of the same folder reports.
* What it does not do: nothing in the folder changes (bytes, times, ``.git``), nothing is registered, bound or stored, the scratch folder is gone, and no Git hook or configuration of the person's runs.
* Who and how: another person's entry, an administrator, a path not listed, a link in the path, automation, a missing scope, a bad path, a missing or extra option, one check at a time, and the caps.
"""
from __future__ import annotations

import errno
import os
import threading
from pathlib import Path
from unittest import mock
from urllib.parse import quote

from forgecommand import folder_import as fi
from forgecommand import work_plans
from forgecommand.intents import IntentInvalid
from tests import fast_fixtures
from tests.test_dashboard_actions import ACTION_SCOPES
from tests.test_folder_request import FolderWorld, git


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def stamps(folder: Path) -> dict[str, tuple[bytes, int, int]]:
    """Every entry under ``folder`` (the ``.git`` too) with its bytes, mode and modification time in nanoseconds (reading moves an access time and nothing else): a check must leave all of it as it was."""
    found: dict[str, tuple[bytes, int, int]] = {}
    for current, names, files in os.walk(folder):
        for name in [*names, *files]:
            path = Path(current) / name
            details = path.lstat()
            data = b"" if path.is_symlink() or path.is_dir() else path.read_bytes()
            found[str(path.relative_to(folder))] = (data, details.st_mode, details.st_mtime_ns)
    found["."] = (b"", folder.lstat().st_mode, folder.lstat().st_mtime_ns)
    return found


class CheckWorld(FolderWorld):
    def setUp(self) -> None:
        super().setUp()
        status, _h, body = self.get("/api/v1/session", self.tokens_by_name["Ana"])      # (the first request of a visit writes its sign-in row: this one is not the check's)
        self.assertEqual(200, status, body)
        self.scratch = work_plans.plans_root(self.controller.settings) / work_plans.SCRATCH_DIRECTORY

    def check(self, path: Path | str | None = None, who: str = "Ana", query: str | None = None) -> tuple[int, dict]:
        target = query if query is not None else "?path=" + quote(str(path or self.ana_dir), safe="/")
        status, _h, body = self.get("/api/v1/folders/check" + target, self.tokens_by_name[who])
        return status, body

    def checked(self, path: Path | str | None = None) -> dict:
        status, body = self.check(path)
        self.assertEqual(200, status, body)
        return body["check"]

    def plan(self, folder: Path | None = None) -> dict:
        principal = self.tokens.authenticate("Bearer " + self.tokens_by_name["Ana"])
        with_scratch = Path(self.temp.name) / "plan-scratch"
        return fi.plan_import(self.controller, str(folder or self.ana_dir), self.folders, self.service.viewer(principal), created_at="2026-11-04T12:00:00Z", scratch_root=with_scratch)

    def rows(self) -> dict[str, int]:
        tables = [row["name"] for row in self.db.query("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        return {name: self.db.query(f'SELECT COUNT(*) AS n FROM "{name}"')[0]["n"] for name in tables}

    def scratch_names(self) -> list[str]:
        return sorted(item.name for item in self.scratch.iterdir()) if self.scratch.exists() else []

    def fill(self) -> None:
        for number in range(23):
            self.put(self.ana_dir, f"data/f{number:02d}.txt", b"x" * (100 + number))
        self.put(self.ana_dir, "data/tie-b.txt", b"y" * 500)
        self.put(self.ana_dir, "data/tie-a.txt", b"y" * 500)
        self.put(self.ana_dir, "big.bin", b"z" * 4000)


class WithoutGit(CheckWorld):
    def test_it_reports_counts_the_largest_in_order_and_what_is_left_out(self) -> None:
        self.fill()
        self.put(self.ana_dir, ".env", b"SECRET=1\n")
        os.symlink("big.bin", self.ana_dir / "alias")
        result = self.checked()
        sizes = [100 + n for n in range(23)] + [500, 500, 4000]
        self.assertEqual((False, 26, sum(sizes)), (result["git"], result["count"], result["bytes"]))
        self.assertEqual(self.folder_id, result["repository_id"])
        self.assertEqual(str(self.ana_dir), result["path"])
        self.assertEqual(20, len(result["largest"]))
        self.assertEqual([{"name": "big.bin", "size": 4000}, {"name": "data/tie-a.txt", "size": 500}, {"name": "data/tie-b.txt", "size": 500}, {"name": "data/f22.txt", "size": 122}],
                         result["largest"][:4])
        self.assertEqual(sorted((item["size"] for item in result["largest"]), reverse=True), [item["size"] for item in result["largest"]])
        left = {item["name"]: item["reason"] for item in result["left_out"]}
        self.assertEqual({".env", "alias"}, set(left))
        self.assertEqual(0, result["left_out_more"])
        self.assertEqual(([], 0, [], 0), (result["secret_named"], result["secret_named_more"], result["links_named"], result["links_named_more"]))
        self.assertNotIn("head", result)
        self.assertEqual({"repository_id", "path", "git", "first", "count", "bytes", "digest", "largest", "left_out", "left_out_more", "secret_named", "secret_named_more", "links_named",
                          "links_named_more", "words"}, set(result))
        text = " ".join(result["words"])
        self.assertIn("no history", text)
        self.assertIn("Links and special files", text)
        self.assertIn("a help, not a proof", text)
        self.assertIn("Looking changed nothing", text)
        self.assertNotIn("account", " ".join(str(value) for key, value in result.items() if key != "path"))

    def test_the_digest_is_the_plans_and_a_changed_file_changes_it(self) -> None:
        self.fill()
        first = self.checked()
        self.assertEqual(self.plan()["digest"], first["digest"])
        self.assertEqual(first["digest"], self.checked()["digest"])
        self.put(self.ana_dir, "data/f00.txt", b"changed")
        second = self.checked()
        self.assertNotEqual(first["digest"], second["digest"])
        self.assertEqual(self.plan()["digest"], second["digest"])

    def test_it_changes_nothing_and_leaves_no_scratch(self) -> None:
        self.fill()
        before, tables = stamps(self.ana_dir), self.rows()
        self.checked()
        self.assertEqual(before, stamps(self.ana_dir))
        self.assertEqual(tables, self.rows())
        self.assertEqual([], self.scratch_names())
        self.assertFalse(self.managed().exists())
        self.assertNotIn(self.folder_id, self.controller.registry.repositories)
        self.assertEqual([], os.listdir(self.workspace) if self.workspace.exists() else [])
        self.assertEqual([], self.service.requests._all())

    def test_a_failure_leaves_no_scratch_and_says_why_in_plain_words(self) -> None:
        self.fill()
        with mock.patch.object(fi, "_look", side_effect=OSError(errno.ENOSPC, "No space left on device")):
            status, body = self.check()
        self.assertEqual(422, status, body)
        self.assertIn("no space left on the disk", body["message"])
        self.assertEqual([], self.scratch_names())

    def test_over_the_caps_it_refuses_plainly(self) -> None:
        self.fill()
        with mock.patch.object(fi, "MAX_FILES", 5):
            status, body = self.check()
        self.assertEqual(422, status, body)
        self.assertIn("more than 5 files", body["message"])
        self.assertIn("nothing was imported", body["message"])
        self.assertEqual([], self.scratch_names())


class WithGit(CheckWorld):
    def make(self) -> str:
        head = self.make_git_folder()
        self.put(self.ana_dir, ".env", b"SECRET=1\n")
        os.symlink("notes.md", self.ana_dir / "shortcut")
        for number in range(22):
            self.put(self.ana_dir, f"data/g{number:02d}.txt", b"g" * (10 + number))
        git(self.ana_dir, "add", "-A")
        git(self.ana_dir, "commit", "-q", "-m", "second")
        self.assertNotEqual(head, git(self.ana_dir, "rev-parse", "HEAD"))
        return git(self.ana_dir, "rev-parse", "HEAD")

    def test_it_reports_the_commit_and_says_the_history_goes_with_it(self) -> None:
        head = self.make()
        self.put(self.ana_dir, "notes.md", b"# edited, not committed\n")
        self.put(self.ana_dir, "untracked.txt", b"u")
        result = self.checked()
        self.assertEqual((True, head, 26), (result["git"], result["head"], result["count"]))
        self.assertEqual(sum([len(b"# Notes\n"), len(b"one\n"), len(b"SECRET=1\n"), len("notes.md")] + [10 + n for n in range(22)]), result["bytes"])
        self.assertEqual([item["size"] for item in result["largest"]], sorted((item["size"] for item in result["largest"]), reverse=True))
        self.assertEqual(20, len(result["largest"]))
        self.assertEqual({"notes.md", "untracked.txt"}, {item["name"] for item in result["left_out"]})
        self.assertEqual([".env"], [item["name"] for item in result["secret_named"]])
        self.assertEqual(["shortcut"], [item["name"] for item in result["links_named"]])
        text = " ".join(result["words"])
        self.assertIn("whole of HEAD's history", text)
        self.assertIn("not only the files", text)
        self.assertIn("not committed", text)
        self.assertIn("files that Git does not track", text)
        self.assertIn("path text of their target", text)
        self.assertIn("what the links point to is not sent", text)
        self.assertIn("planners and reviewers have no access to files", text)
        self.assertIn("holds no links", text)
        self.assertNotIn("does not look at what they point to", text)
        self.assertIn("a help, not a proof", text)
        self.assertIn("Looking changed nothing", text)
        self.assertNotIn("never followed", text)

    def test_the_digest_is_the_plans_and_a_new_commit_changes_it(self) -> None:
        self.make()
        first = self.checked()
        self.assertEqual(self.plan()["digest"], first["digest"])
        self.put(self.ana_dir, "extra.txt", b"e")
        git(self.ana_dir, "add", "-A")
        git(self.ana_dir, "commit", "-q", "-m", "third")
        second = self.checked()
        self.assertNotEqual(first["digest"], second["digest"])
        self.assertEqual(self.plan()["digest"], second["digest"])

    def test_it_changes_nothing_in_the_repository_or_the_controller(self) -> None:
        self.make()
        before, tables = stamps(self.ana_dir), self.rows()
        self.checked()
        self.assertEqual(before, stamps(self.ana_dir))
        self.assertEqual(tables, self.rows())
        self.assertEqual([], self.scratch_names())
        self.assertFalse(self.managed().exists())
        self.assertNotIn(self.folder_id, self.controller.registry.repositories)

    def test_a_failure_leaves_no_scratch(self) -> None:
        self.make()
        with mock.patch.object(fi, "_git_scan", side_effect=OSError(errno.EIO, "Input/output error")):
            status, body = self.check()
        self.assertEqual(422, status, body)
        self.assertEqual([], self.scratch_names())

    def test_no_hook_or_configuration_of_the_persons_repository_runs(self) -> None:
        self.make()
        marker = Path(self.temp.name) / "marker"
        script = Path(self.temp.name) / "run.sh"
        script.write_text(f"#!/bin/sh\necho ran >> {marker}\nexit 1\n")
        script.chmod(0o755)
        for hook in ("post-checkout", "post-merge", "pre-commit", "reference-transaction", "post-update"):
            (self.ana_dir / ".git" / "hooks" / hook).write_text(f"#!/bin/sh\necho {hook} >> {marker}\n")
            (self.ana_dir / ".git" / "hooks" / hook).chmod(0o755)
        for key in ("core.sshCommand", "core.fsmonitor", "uploadpack.packObjectsHook", "core.hooksPath", "core.pager"):
            git(self.ana_dir, "config", key, str(script))
        self.checked()
        self.assertFalse(marker.exists())


class Refusals(CheckWorld):
    def refused(self, status: int, body: dict, code: int) -> str:
        self.assertEqual(code, status, body)
        self.assertEqual("1.0", body["schema_version"])
        self.assertNotIn("check", body)
        self.assertEqual([], self.scratch_names())
        return body["message"]

    def test_another_persons_entry_and_an_administrator_are_refused_alike(self) -> None:
        self.put(self.bob_dir, "secret.txt", b"b")
        for who, folder in (("Ana", self.bob_dir), ("Root", self.bob_dir), ("Root", self.ana_dir), ("Bob", self.ana_dir)):
            status, body = self.check(folder, who)
            self.assertEqual(422, status, (who, folder, body))
            self.assertNotIn("check", body)
        self.assertEqual([], self.scratch_names())
        status, body = self.check(self.bob_dir, "Bob")
        self.assertEqual(200, status, body)

    def test_a_path_not_listed_and_a_link_in_the_path(self) -> None:
        elsewhere = self.people / "elsewhere"
        elsewhere.mkdir()
        os.symlink(self.ana_dir, self.people / "alias")
        for path in (elsewhere, self.people / "alias", self.ana_dir / ".." / "ana"):
            status, body = self.check(path)
            self.assertNotEqual(200, status, body)
            self.assertNotIn("check", body)
        os.symlink(self.bob_dir, self.ana_dir / "sub")
        status, body = self.check(self.ana_dir / "sub")
        self.assertNotEqual(200, status, body)
        self.assertNotIn("check", body)
        self.assertEqual([], self.scratch_names())

    def test_a_sign_in_that_is_not_a_person_or_lacks_the_scope_is_refused(self) -> None:
        automation, _ = self.token_principal("agent-phone", "automation", *ACTION_SCOPES)
        status, _h, body = self.get("/api/v1/folders/check?path=" + quote(str(self.ana_dir), safe="/"), automation)
        self.assertIn("never an automated sign-in", self.refused(status, body, 403))
        reader, _ = self.token_principal("reader-phone", "human", "read")
        self.accounts_attach("reader-phone")
        status, _h, body = self.get("/api/v1/folders/check?path=" + quote(str(self.ana_dir), safe="/"), reader)
        self.assertIn("work:submit", self.refused(status, body, 403))
        status, _h, body = self.get("/api/v1/folders/check?path=" + quote(str(self.ana_dir), safe="/"), "")
        self.assertEqual(401, status, body)

    def accounts_attach(self, device: str) -> None:
        self.service.accounts.attach(device, "Ana", actor="test")

    def test_a_bad_path_a_missing_option_and_an_extra_option_are_refused(self) -> None:
        for query in ("?path=ana", "?path=%2Fsrv%2Fx%0Ay", "?path="):
            status, body = self.check(query=query)
            self.assertIn("absolute path", self.refused(status, body, 400), query)
        principal = self.tokens.authenticate("Bearer " + self.tokens_by_name["Ana"])
        with self.assertRaises(IntentInvalid) as raised:
            self.service.folder_check(principal, {"path": "/" + "a" * 4096})
        self.assertIn("at most 4096 characters", str(raised.exception))
        status, body = self.check(query="")
        self.assertIn("?path=", self.refused(status, body, 400))
        status, body = self.check(query="?path=" + quote(str(self.ana_dir), safe="/") + "&other=1")
        self.assertEqual(400, status, body)
        status, body = self.check(query="?other=1")
        self.assertEqual(400, status, body)
        status, body = self.check(query="?path=/a&path=/b")
        self.assertEqual(400, status, body)

    def test_nothing_is_stored_by_a_refusal_or_an_answer(self) -> None:
        self.put(self.ana_dir, "a.txt", b"a")
        tables = self.rows()
        self.check()
        self.check(self.bob_dir)
        self.check(query="?path=ana")
        self.assertEqual(tables, self.rows())


class OneAtATime(CheckWorld):
    def test_a_second_caller_is_told_to_try_again_and_the_first_is_unharmed(self) -> None:
        self.put(self.ana_dir, "a.txt", b"a")
        entered, release = threading.Event(), threading.Event()
        real = fi.check_folder

        def slow(*args: object, **kwargs: object) -> dict:
            entered.set()
            self.assertTrue(release.wait(30))
            return real(*args, **kwargs)  # type: ignore[arg-type]

        answers: list[tuple[int, dict]] = []
        with mock.patch.object(fi, "check_folder", slow):
            first = threading.Thread(target=lambda: answers.append(self.check()))
            first.start()
            self.assertTrue(entered.wait(30))
            status, body = self.check()
            release.set()
            first.join(30)
        self.assertEqual(503, status, body)
        self.assertEqual("unavailable", body["error"])
        self.assertIn("Another folder check is running", body["message"])
        self.assertEqual(1, len(answers))
        self.assertEqual(200, answers[0][0], answers[0][1])
        self.assertEqual(1, answers[0][1]["check"]["count"])
        status, body = self.check()      # and the next one, once the first has finished, is answered
        self.assertEqual(200, status, body)


class Sweep(CheckWorld):
    def test_the_plan_sweep_removes_an_old_check_folder_and_keeps_a_fresh_one(self) -> None:
        self.scratch.mkdir(parents=True, exist_ok=True)
        for private in (self.scratch.parent, self.scratch):
            private.chmod(0o700)
        old, fresh, other = self.scratch / "folder-check-old", self.scratch / "folder-check-new", self.scratch / "wp-0123456789abcdef"
        for folder in (old, fresh, other):
            folder.mkdir()
        os.utime(old, (1, 1))
        self.service.work_plans.sweep()
        self.assertEqual(["folder-check-new"], self.scratch_names())
        os.utime(fresh, (1, 1))
        self.service.work_plans.sweep()
        self.assertEqual([], self.scratch_names())


class OnlyWhatIsNeeded(CheckWorld):
    def test_the_result_names_no_device_inode_or_account(self) -> None:
        self.fill()
        text = repr(self.checked())
        for word in ("device", "inode", self.ana, "st_dev"):
            self.assertNotIn(word, text)
