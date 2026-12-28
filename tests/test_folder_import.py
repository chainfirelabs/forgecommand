"""FC-37.13b: importing a person's own folder, with no Git in it, into a managed repository.

* Reading: by descriptor, never through a link (one swapped in mid-walk included), a pipe cannot hang it, secret names, nested repositories, links and special files are left out and listed, the caps refuse.
* The commit: the same folder gives the same commit, the bytes are exact whatever ``.gitattributes`` and ``.gitignore`` say, a later import adds one commit on the right parent and an unchanged one adds none.
* Plan and confirm: the same commit, or "the folder changed since the plan" with nothing left behind; a failure removes only what the call created; the call is idempotent.
* Who: a typed path below a repository is refused; a share, an owner, a group share and a group add on the folder's repository are each refused, before and after the folder is bound; the other person's view
  of it is empty; ids, bindings and accounts that do not fit are refused.
Everything runs in a throwaway tree with a real database and real Git; no port, no network, no model.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from forgecommand import accounts as acc
from forgecommand import folder_import as fi
from forgecommand import new_projects as np
from forgecommand import request_authority
from forgecommand import writable_folders as wf
from forgecommand.accounts import AccountError, Accounts
from forgecommand.database import Database
from forgecommand.errors import ConductorError
from forgecommand.groups import GroupActions, GroupError, Groups
from tests import fast_fixtures

CREATED = "2026-11-04T12:00:00Z"
LATER = "2026-11-05T12:00:00Z"
GIT_ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def git(repo: Path, *args: str) -> bytes:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=GIT_ENV, timeout=60).stdout


class World(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        for name in ("people/ana", "people/bob", "workspace", "outside", "scratch"):
            (self.base / name).mkdir(parents=True)
        self.ana_dir, self.bob_dir = self.base / "people" / "ana", self.base / "people" / "bob"
        self.workspace, self.scratch = self.base / "workspace", self.base / "scratch"
        self.db = Database(self.base / "controller.sqlite3")
        self.db.migrate()
        self.accounts = Accounts(self.db)
        self.ana = self.accounts.create("Ana", "operator", actor="test")["account_id"]
        self.bob = self.accounts.create("Bob", "operator", actor="test")["account_id"]
        self.folders = (wf.WritableFolder(str(self.ana_dir), self.ana), wf.WritableFolder(str(self.bob_dir), self.bob))
        self.registered: dict[str, dict] = {}
        self.register_error: Exception | None = None
        self.registrations: list[tuple[str, str, str]] = []
        self.controller = SimpleNamespace(db=self.db, settings=SimpleNamespace(workspace_directory=lambda: self.workspace, workspace_policy_profile="default", runtime_dir=str(self.base / "runtime")),
                                          policy_body={"profiles": {"default": {}}}, registry=SimpleNamespace(repositories=self.registered), register_repository=self.register)
        self.workstation = SimpleNamespace(is_local=True)
        self.as_ana = SimpleNamespace(is_local=False, account={"state": "active", "account_id": self.ana})
        self.as_bob = SimpleNamespace(is_local=False, account={"state": "active", "account_id": self.bob})
        self.addCleanup(setattr, fi, "BEFORE_OPEN", None)

    def register(self, repository_id: str, entry: dict, *, actor: str, reason: str) -> None:
        self.registrations.append((repository_id, actor, reason))
        if self.register_error is not None:
            raise self.register_error
        self.registered[repository_id] = entry
        with self.db.transaction() as connection:           # (what the controller's own synchronisation of the registry does, in short)
            connection.execute("INSERT OR IGNORE INTO policy_profiles(policy_id,schema_version,version,body_json,created_at) VALUES('default',1,'1','{}','2026-11-04T12:00:00Z')")
            connection.execute("INSERT INTO repositories(repository_id,schema_version,provider,owner_or_namespace,remote_url,authoritative_remote,local_checkout,default_branch,visibility,network_requirement,"
                               "credential_profile,policy_profile,integration_strategy,publication_targets_json,created_at,updated_at) VALUES(?,1,?,?,?,?,?,?,?,?,?,?,?,'[]','2026-11-04T12:00:00Z','2026-11-04T12:00:00Z')",
                               (repository_id, entry["provider"], entry["owner_or_namespace"], entry["remote_url"], entry["authoritative_remote"], entry["local_checkout"], entry["default_branch"],
                                entry["visibility"], entry["network_requirement"], entry["credential_profile"], "default", entry["integration_strategy"]))

    # ---- the folder
    def put(self, folder: Path, relative: str, data: bytes = b"x\n", *, executable: bool = False) -> Path:
        target = folder / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(0o755 if executable else 0o644)
        return target

    def plan(self, folder: Path | None = None, viewer: object | None = None, created_at: str = CREATED) -> dict:
        return fi.plan_import(self.controller, str((folder or self.ana_dir)), self.folders, viewer or self.as_ana, created_at=created_at, scratch_root=self.scratch)

    def confirm(self, plan: dict, viewer: object | None = None) -> dict:
        return fi.confirm_import(self.controller, plan, self.folders, viewer or self.as_ana, actor="test")

    def managed(self, folder: Path | None = None) -> Path:
        return self.workspace / fi.folder_name(str(folder or self.ana_dir))

    def everything_stored(self, repo: Path) -> bytes:
        return git(repo, "cat-file", "--batch-all-objects", "--batch")

    def tree(self, repo: Path, commit: str = "main") -> dict[str, tuple[str, str]]:
        return fi.tree_listing(repo, commit)

    def leftovers(self) -> list[str]:
        return sorted(item.name for item in self.workspace.iterdir())


# ============================================================================================ the id and the reserved name
class IdTests(World):
    def test_the_id_is_sixteen_hex_of_the_path_and_recognised_by_its_shape_alone(self) -> None:
        identifier = fi.folder_repository_id(str(self.ana_dir))
        self.assertEqual("local/folder-" + hashlib.sha256(str(self.ana_dir).encode()).hexdigest()[:16], identifier)
        for good in (identifier, "local/folder-0123456789abcdef"):
            self.assertTrue(fi.is_folder_repository(good), good)
        for bad in ("local/folder-0123456789abcde", "local/folder-0123456789abcdef0", "local/folder-0123456789ABCDEF", "local/folder-0123456789abcdeg", "local/my-notes", "example/folder-0123456789abcdef",
                    "folder-0123456789abcdef", None, 5, b"local/folder-0123456789abcdef"):
            self.assertFalse(fi.is_folder_repository(bad), repr(bad))

    def test_a_person_cannot_name_a_new_project_that_way_and_the_internal_path_still_works(self) -> None:
        for call in (lambda: np.validate_name("folder-0123456789abcdef"), lambda: np.repository_id("folder-0123456789abcdef"), lambda: np.project_path(self.controller.settings, "folder-0123456789abcdef"),
                     lambda: np.check_available(self.controller, "folder-0123456789abcdef")):
            with self.assertRaisesRegex(ConductorError, "cannot be folder-"):
                call()
        self.assertEqual("my-notes", np.validate_name("my-notes"))
        self.assertEqual("folder-abc", np.validate_name("folder-abc"))
        self.assertEqual(self.workspace / "folder-0123456789abcdef", np.project_path(self.controller.settings, "folder-0123456789abcdef", internal=True))
        self.assertEqual("local/folder-0123456789abcdef", np.repository_id("folder-0123456789abcdef", internal=True))


# ============================================================================================ reading
class ScanTests(World):
    def test_files_come_back_sorted_with_the_executable_bit_size_and_digest(self) -> None:
        self.put(self.ana_dir, "b.txt", b"two\n")
        self.put(self.ana_dir, "a/run.sh", b"#!/bin/sh\n", executable=True)
        self.put(self.ana_dir, "a/empty", b"")
        scanned = fi.scan(str(self.ana_dir))
        self.assertEqual(["a/empty", "a/run.sh", "b.txt"], [item.path for item in scanned.files])
        self.assertEqual([False, True, False], [item.executable for item in scanned.files])
        self.assertEqual([0, 10, 4], [item.size for item in scanned.files])
        self.assertEqual(hashlib.sha256(b"two\n").hexdigest(), scanned.files[2].sha256)
        self.assertEqual((3, 14), (scanned.count, scanned.bytes))
        self.assertEqual(scanned.digest, fi.scan(str(self.ana_dir)).digest)
        self.put(self.ana_dir, "b.txt", b"three\n")
        self.assertNotEqual(scanned.digest, fi.scan(str(self.ana_dir)).digest)
        self.put(self.ana_dir, "b.txt", b"two\n", executable=True)
        self.assertNotEqual(scanned.digest, fi.scan(str(self.ana_dir)).digest, "the executable bit is part of the digest")

    def test_a_link_in_the_folder_is_listed_and_never_followed(self) -> None:
        secret = self.put(self.base / "outside", "target.txt", b"TOP-SECRET-MARKER\n")
        (self.ana_dir / "link.txt").symlink_to(secret)
        (self.ana_dir / "linkdir").symlink_to(self.base / "outside")
        self.put(self.ana_dir, "ok.txt")
        scanned = fi.scan(str(self.ana_dir))
        self.assertEqual(["ok.txt"], [item.path for item in scanned.files])
        self.assertEqual(["link.txt", "linkdir"], [item.name for item in scanned.left_out])
        self.assertTrue(all("symbolic link" in item.reason for item in scanned.left_out))

    def test_a_link_swapped_in_mid_walk_is_not_followed_and_its_target_is_in_no_object(self) -> None:
        marker = b"TARGET-CONTENT-MUST-NOT-BE-STORED"
        outside = self.put(self.base / "outside", "target.txt", marker)
        self.put(self.ana_dir, "swap.txt", b"original\n")
        self.put(self.ana_dir, "dir/inner.txt", b"inner\n")
        self.put(self.ana_dir, "keep.txt", b"keep\n")

        def swap(relative: str, kind: str) -> None:
            if relative == "swap.txt":
                (self.ana_dir / relative).unlink()
                (self.ana_dir / relative).symlink_to(outside)
            if relative == "dir":
                (self.ana_dir / "dir" / "inner.txt").unlink()
                (self.ana_dir / "dir").rename(self.ana_dir / "dir-moved")
                (self.ana_dir / "dir").symlink_to(self.base / "outside")

        fi.BEFORE_OPEN = swap
        scanned = fi.scan(str(self.ana_dir))
        self.assertEqual(["keep.txt"], [item.path for item in scanned.files])
        self.assertEqual({"swap.txt", "dir/"}, {item.name for item in scanned.left_out})
        fi.BEFORE_OPEN = None
        plan = self.plan()
        self.confirm(plan)
        stored = self.everything_stored(self.managed())
        self.assertNotIn(marker, stored)
        self.assertNotIn(b"original\n", stored)

    def test_a_pipe_does_not_hang_the_walk_even_when_swapped_in_after_it_was_looked_at(self) -> None:
        os.mkfifo(self.ana_dir / "pipe")
        self.put(self.ana_dir, "swap.txt", b"original\n")
        self.put(self.ana_dir, "ok.txt")

        def swap(relative: str, kind: str) -> None:
            if relative == "swap.txt":
                (self.ana_dir / relative).unlink()
                os.mkfifo(self.ana_dir / relative)

        fi.BEFORE_OPEN = swap
        signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError("the walk hung on a pipe")))
        signal.alarm(20)
        try:
            scanned = fi.scan(str(self.ana_dir))
        finally:
            signal.alarm(0)
        self.assertEqual(["ok.txt"], [item.path for item in scanned.files])
        reasons = {item.name: item.reason for item in scanned.left_out}
        self.assertIn("special file", reasons["pipe"])
        self.assertIn("changed kind", reasons["swap.txt"])

    def test_a_file_that_vanishes_mid_walk_is_left_out_not_a_crash(self) -> None:
        self.put(self.ana_dir, "gone.txt")
        self.put(self.ana_dir, "ok.txt")
        fi.BEFORE_OPEN = lambda relative, kind: (self.ana_dir / relative).unlink() if relative == "gone.txt" else None
        scanned = fi.scan(str(self.ana_dir))
        self.assertEqual(["ok.txt"], [item.path for item in scanned.files])
        self.assertEqual(["gone.txt"], [item.name for item in scanned.left_out])

    def test_names_that_are_not_valid_utf8_are_left_out(self) -> None:
        bad = os.fsencode(self.ana_dir) + b"/caf\xe9.txt"
        with open(bad, "wb") as handle:
            handle.write(b"x")
        self.put(self.ana_dir, "ok.txt")
        scanned = fi.scan(str(self.ana_dir))
        self.assertEqual(["ok.txt"], [item.path for item in scanned.files])
        self.assertEqual(1, len(scanned.left_out))
        self.assertIn("not valid UTF-8", scanned.left_out[0].reason)

    def test_every_secret_name_is_left_out_whatever_its_case(self) -> None:
        names = [".env", ".ENV.local", "x.pem", "CERT.PEM", "k.key", "A.KEY", "id_rsa", "id_rsa.pub", "ID_RSA_work", "id_ed25519", "id_ed25519.pub", ".netrc", ".NETRC",
                 "credentials", "Credentials.json", "credentials-old"]
        for name in names:
            self.put(self.ana_dir, name, b"secret\n")
        for folder in (".ssh", ".aws", ".gnupg", ".SSH", ".GnuPG"):
            self.put(self.ana_dir, f"{folder}/inner.txt", b"secret\n")
        self.put(self.ana_dir, "sub/.env", b"secret\n")
        self.put(self.ana_dir, "ok.txt")
        self.put(self.ana_dir, "environment.md")
        scanned = fi.scan(str(self.ana_dir))
        self.assertEqual(["environment.md", "ok.txt"], [item.path for item in scanned.files])
        self.assertEqual(sorted(names + [".ssh", ".aws", ".gnupg", ".SSH", ".GnuPG", "sub/.env"]), sorted(item.name for item in scanned.left_out))
        self.assertTrue(all("secrets" in item.reason for item in scanned.left_out))

    def test_a_subfolder_holding_a_git_of_any_kind_is_left_out_whole_and_named_once(self) -> None:
        self.put(self.ana_dir, "vendor/lib/.git/HEAD", b"ref: refs/heads/main\n")
        self.put(self.ana_dir, "vendor/lib/code.py", b"CODE-OF-A-NESTED-REPOSITORY\n")
        self.put(self.ana_dir, "vendor/lib/deeper/more.py", b"MORE\n")
        self.put(self.ana_dir, "linked/.git", b"gitdir: /elsewhere\n")
        self.put(self.ana_dir, "linked/code.py", b"CODE-OF-A-LINKED-WORKING-COPY\n")
        self.put(self.ana_dir, "upper/.GIT/HEAD", b"x\n")
        self.put(self.ana_dir, "vendor/other.txt", b"other\n")
        scanned = fi.scan(str(self.ana_dir))
        self.assertEqual(["vendor/other.txt"], [item.path for item in scanned.files])
        self.assertEqual(["linked/", "upper/", "vendor/lib/"], [item.name for item in scanned.left_out])
        self.confirm(self.plan())
        stored = self.everything_stored(self.managed())
        for text in (b"NESTED-REPOSITORY", b"LINKED-WORKING-COPY", b"ref: refs/heads/main", b"MORE"):
            self.assertNotIn(text, stored)
        self.assertEqual({"vendor/other.txt"}, set(self.tree(self.managed())))

    def test_the_caps_refuse_in_plain_words(self) -> None:
        for name in ("a", "b", "c", "d"):
            self.put(self.ana_dir, name, b"12345")
        with mock.patch.object(fi, "MAX_FILES", 3), self.assertRaisesRegex(fi.FolderImportError, r"more than 3 files.*nothing was imported"):
            fi.scan(str(self.ana_dir))
        with mock.patch.object(fi, "MAX_BYTES", 19), self.assertRaisesRegex(fi.FolderImportError, r"MiB of files.*nothing was imported"):
            fi.scan(str(self.ana_dir))
        with mock.patch.object(fi, "MAX_ENTRIES", 2), self.assertRaisesRegex(fi.FolderImportError, r"more than 2 items"):
            fi.scan(str(self.ana_dir))
        self.assertEqual(4, fi.scan(str(self.ana_dir)).count, "exactly at the caps is allowed")
        with mock.patch.object(fi, "MAX_FILES", 4), mock.patch.object(fi, "MAX_BYTES", 20):
            self.assertEqual(4, fi.scan(str(self.ana_dir)).count)

    def test_a_git_file_is_refused_and_the_scan_alone_never_reads_a_git_directory(self) -> None:
        (self.ana_dir / ".git").mkdir()
        with self.assertRaisesRegex(fi.FolderImportError, r"does not read"):
            fi.scan(str(self.ana_dir))
        (self.ana_dir / ".git").rmdir()
        (self.ana_dir / ".git").write_text("gitdir: /elsewhere\n")
        with self.assertRaisesRegex(wf.WritableFolderError, r"\.git file"):
            self.plan()
        self.assertEqual([], self.leftovers())


# ============================================================================================ the commit
class CommitTests(World):
    def test_the_same_inputs_give_the_same_commit_wherever_the_folder_is(self) -> None:
        for folder in (self.ana_dir, self.bob_dir):
            self.put(folder, "a.txt", b"one\n")
            self.put(folder, "src/run.sh", b"#!/bin/sh\n", executable=True)
        first = self.plan(self.ana_dir)
        again = self.plan(self.ana_dir)
        other = self.plan(self.bob_dir, self.as_bob)
        self.assertEqual(first["commit"], again["commit"])
        self.assertEqual(first["commit"], other["commit"])
        self.assertNotEqual(first["commit"], self.plan(self.ana_dir, created_at=LATER)["commit"], "the time is part of the commit")
        self.assertTrue(first["first"])
        self.assertIsNone(first["parent"])

    def test_bytes_are_exact_whatever_gitattributes_and_gitignore_say(self) -> None:
        payloads = {"a.txt": b"line one\nline two\n", "crlf.txt": b"dos\r\nlines\r\n", "bin.dat": b"\x00\x01\xff\r\n\x00", "sub/note.md": b"# note\n", "keyword.txt": b"$Id$ $Date$\n"}
        self.put(self.ana_dir, ".gitattributes", b"* text=auto eol=crlf\n*.txt filter=missing\n*.md ident\n")
        self.put(self.ana_dir, ".gitignore", b"*\n")
        for name, data in payloads.items():
            self.put(self.ana_dir, name, data)
        self.put(self.ana_dir, "run.sh", b"#!/bin/sh\n", executable=True)
        plan = self.plan()
        done = self.confirm(plan)
        managed = self.managed()
        self.assertEqual(str(managed), done["path"])
        expected = {**payloads, ".gitattributes": (self.ana_dir / ".gitattributes").read_bytes(), ".gitignore": b"*\n", "run.sh": b"#!/bin/sh\n"}
        listing = self.tree(managed)
        self.assertEqual(set(expected), set(listing))
        for name, data in expected.items():
            self.assertEqual(data, git(managed, "cat-file", "blob", f"main:{name}"), name)
            self.assertEqual(data, (managed / name).read_bytes(), f"{name} in the managed working tree")
            self.assertEqual("100755" if name == "run.sh" else "100644", listing[name][0], name)
        self.assertEqual(b"", git(managed, "status", "--porcelain"), "the managed working tree matches main")
        self.assertEqual(plan["commit"], git(managed, "rev-parse", "main").decode().strip())
        agent_tree = self.base / "agent-worktree"
        git(managed, "worktree", "add", "--detach", str(agent_tree), "main")
        for name, data in expected.items():
            self.assertEqual(data, (agent_tree / name).read_bytes(), f"{name} in a worktree made the way the agents' worktrees are")
        self.assertEqual("ForgeCommand <forgecommand@localhost>", git(managed, "log", "-1", "--format=%an <%ae>").decode().strip())
        stamp = git(managed, "log", "-1", "--format=%cI").decode().strip()      # newer git prints Z for UTC, older prints +00:00: compare the instant
        self.assertEqual(datetime(2026, 11, 4, 12, 0, tzinfo=timezone.utc), datetime.fromisoformat(stamp.replace("Z", "+00:00")))

    def test_names_with_quotes_newlines_and_spaces_survive(self) -> None:
        names = ['with "quote".txt', "two  spaces.txt", "back\\slash.txt", "tab\tname.txt", "new\nline.txt", "café.txt"]
        for name in names:
            self.put(self.ana_dir, name, name.encode())
        self.confirm(self.plan())
        self.assertEqual(set(names), set(self.tree(self.managed())))
        for name in names:
            self.assertEqual(name.encode(), (self.managed() / name).read_bytes())


# ============================================================================================ plan and confirm
class PlanAndConfirmTests(World):
    def test_confirm_reaches_the_planned_commit_registers_and_binds_once(self) -> None:
        self.put(self.ana_dir, "a.txt")
        self.put(self.ana_dir, ".env", b"SECRET\n")
        plan = self.plan()
        self.assertEqual([], self.leftovers(), "planning leaves nothing in the workspace")
        self.assertEqual({}, self.registered)
        self.assertEqual([], self.db.query("SELECT * FROM folder_bindings"))
        self.assertEqual((1, 2), (plan["count"], plan["bytes"]))
        self.assertEqual([{"name": ".env", "reason": "a name like .env* often holds secrets"}], plan["left_out"])
        done = self.confirm(plan)
        identifier = fi.folder_repository_id(str(self.ana_dir))
        self.assertEqual((True, plan["commit"], identifier), (done["created"], done["commit"], done["repository_id"]))
        self.assertEqual([identifier], list(self.registered))
        entry = self.registered[identifier]
        self.assertEqual((str(self.managed()), "main", "LOCAL_ONLY_PENDING_REVIEW"), (entry["local_checkout"], entry["default_branch"], entry["remote_url"]))
        details = os.stat(self.ana_dir)
        binding = fi.binding_of(self.db, identifier)
        self.assertEqual({"repository_id": identifier, "path": str(self.ana_dir), "device": details.st_dev, "inode": details.st_ino, "account": self.ana, "created_at": CREATED}, binding)
        self.assertEqual(["FOLDER_BOUND", "FOLDER_IMPORTED"], [row["event_type"] for row in self.db.query("SELECT event_type FROM audit_events WHERE event_type LIKE 'FOLDER_%' ORDER BY audit_id")])
        self.assertEqual(["folder-" + identifier.rsplit("-", 1)[1]], self.leftovers(), "no scratch folder is left in the workspace")
        again = self.confirm(plan)
        self.assertEqual((False, True, plan["commit"]), (again["created"], again["unchanged"], again["commit"]), "confirming again changes nothing")
        self.assertEqual(1, int(git(self.managed(), "rev-list", "--count", "main").decode()))

    def test_the_workstation_may_import_a_persons_folder_and_the_binding_names_that_person(self) -> None:
        self.put(self.ana_dir, "a.txt")
        plan = self.plan(viewer=self.workstation)
        self.confirm(plan, self.workstation)
        self.assertEqual(self.ana, fi.binding_of(self.db, plan["repository_id"])["account"])

    def test_a_folder_listed_for_the_workstation_is_bound_to_no_account(self) -> None:
        self.folders = (wf.WritableFolder(str(self.ana_dir), None),)
        self.put(self.ana_dir, "a.txt")
        plan = self.plan(viewer=self.workstation)
        self.confirm(plan, self.workstation)
        self.assertIsNone(fi.binding_of(self.db, plan["repository_id"])["account"])

    def test_a_folder_that_changed_between_plan_and_confirm_refuses_and_leaves_nothing_behind(self) -> None:
        self.put(self.ana_dir, "a.txt", b"one\n")
        plan = self.plan()
        for change in (lambda: self.put(self.ana_dir, "a.txt", b"two\n"), lambda: self.put(self.ana_dir, "new.txt"), lambda: (self.ana_dir / "new.txt").unlink(), lambda: (self.ana_dir / "a.txt").unlink()):
            change()
            with self.assertRaisesRegex(fi.FolderChanged, "folder changed since the plan"):
                self.confirm(plan)
            self.assertEqual(([], {}, []), (self.leftovers(), self.registered, self.db.query("SELECT * FROM folder_bindings")))
        self.put(self.ana_dir, "a.txt", b"one\n")
        self.assertTrue(self.confirm(plan)["created"], "the folder as planned is imported")

    def test_a_folder_replaced_by_another_with_the_same_path_refuses(self) -> None:
        self.put(self.ana_dir, "a.txt")
        plan = self.plan()
        moved = self.base / "people" / "ana-old"
        self.ana_dir.rename(moved)
        self.ana_dir.mkdir()
        self.put(self.ana_dir, "a.txt")
        with self.assertRaisesRegex(fi.FolderChanged, "replaced by another folder"):
            self.confirm(plan)
        self.assertEqual(([], {}), (self.leftovers(), self.registered))

    def test_a_file_changed_while_the_commit_is_being_made_stops_the_import(self) -> None:
        self.put(self.ana_dir, "a.txt", b"one\n")
        self.put(self.ana_dir, "b.txt", b"two\n")
        plan = self.plan()
        real = fi.open_file

        def late(root: int, relative: str, size: int) -> int:
            if relative == "b.txt":
                (self.ana_dir / "b.txt").write_bytes(b"TWO\n")
            return real(root, relative, size)

        with mock.patch.object(fi, "open_file", late), self.assertRaisesRegex(fi.FolderChanged, "folder changed since the plan"):
            self.confirm(plan)
        self.assertEqual(([], {}), (self.leftovers(), self.registered))

    def test_a_failure_after_the_folder_was_moved_into_place_removes_only_that_folder_and_a_retry_resumes(self) -> None:
        neighbour = self.put(self.workspace / "neighbour", "keep.txt", b"keep\n")
        self.put(self.ana_dir, "a.txt")
        plan = self.plan()
        self.register_error = ConductorError("the registry could not be written")
        with self.assertRaisesRegex(ConductorError, "registry could not be written"):
            self.confirm(plan)
        self.assertEqual(["neighbour"], self.leftovers(), "only the folder this call made was removed")
        self.assertEqual(b"keep\n", neighbour.read_bytes())
        self.assertEqual({}, self.registered)
        self.assertEqual(1, len(self.db.query("SELECT * FROM folder_bindings")), "a binding is never removed; the next confirmation resumes from it")
        self.register_error = None
        self.assertTrue(self.confirm(plan)["created"])
        self.assertEqual(1, len(self.db.query("SELECT * FROM folder_bindings")))
        self.assertEqual(plan["commit"], git(self.managed(), "rev-parse", "main").decode().strip())

    def killed_after_the_move(self, plan: dict) -> None:
        """A first import whose process died after the folder was moved into place and before the repository was registered (nothing of the cleanup ran)."""
        self.register_error = KeyboardInterrupt()
        with mock.patch.object(fi.shutil, "rmtree"), self.assertRaises(KeyboardInterrupt):
            self.confirm(plan)
        self.register_error = None
        self.assertEqual(({}, 1), (self.registered, len(self.db.query("SELECT * FROM folder_bindings"))))
        self.assertTrue(self.managed().is_dir())

    def test_a_first_import_killed_after_the_move_is_adopted_by_the_next_confirm_and_registered_once(self) -> None:
        self.put(self.ana_dir, "a.txt")
        plan = self.plan()
        self.killed_after_the_move(plan)
        before = self.managed().stat().st_ino
        done = self.confirm(plan)
        self.assertEqual((True, plan["commit"]), (done["created"], done["commit"]))
        self.assertEqual(before, self.managed().stat().st_ino, "the folder was adopted, not built again")
        self.assertEqual([plan["repository_id"]], list(self.registered))
        self.assertEqual(1, len(self.db.query("SELECT * FROM audit_events WHERE event_type='FOLDER_IMPORTED'")))
        self.assertEqual(1, len(self.db.query("SELECT * FROM folder_bindings")))
        again = self.confirm(plan)
        self.assertEqual((False, True), (again["created"], again["unchanged"]))
        self.assertEqual(1, len(self.db.query("SELECT * FROM audit_events WHERE event_type='FOLDER_IMPORTED'")))

    def test_a_first_import_killed_after_the_move_leaving_a_dirty_or_different_folder_is_removed_and_built_again(self) -> None:
        for spoil in ("dirty", "other commit", "no git"):
            with self.subTest(spoil):
                self.setUp()
                self.put(self.ana_dir, "a.txt", b"one\n")
                plan = self.plan()
                self.killed_after_the_move(plan)
                managed = self.managed()
                if spoil == "dirty":
                    (managed / "a.txt").write_bytes(b"EDITED\n")
                elif spoil == "other commit":
                    git(managed, "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "--allow-empty", "-q", "-m", "x")
                else:
                    shutil.rmtree(managed / ".git")
                    (managed / "extra").write_bytes(b"x")
                done = self.confirm(plan)
                self.assertTrue(done["created"])
                self.assertEqual(plan["commit"], git(managed, "rev-parse", "main").decode().strip())
                self.assertEqual(b"one\n", (managed / "a.txt").read_bytes())
                self.assertEqual(b"", git(managed, "status", "--porcelain"))
                self.assertEqual([plan["repository_id"]], list(self.registered))
                self.assertEqual(1, len(self.db.query("SELECT * FROM audit_events WHERE event_type='FOLDER_IMPORTED'")))

    def killed_later_import(self, kill: str) -> tuple[dict, Path]:
        self.put(self.ana_dir, "a.txt", b"one\n")
        self.confirm(self.plan())
        managed = self.managed()
        self.put(self.ana_dir, "a.txt", b"two\n")
        second = self.plan(created_at=LATER)
        real, dead = fi._run, []

        def run(repo: Path, *args: str, **kwargs: object) -> bytes:
            if dead:
                raise KeyboardInterrupt()
            if kill == "ref" and Path(repo) == managed and args[:2] == ("update-ref", "refs/heads/main"):
                dead.append(1)
                raise KeyboardInterrupt()
            return real(repo, *args, **kwargs)

        def audit(*args: object, **kwargs: object) -> None:
            dead.append(1)
            raise KeyboardInterrupt()

        patches = [mock.patch.object(fi, "_run", run), mock.patch.object(fi, "_revert_existing")]
        if kill == "audit":
            patches.append(mock.patch.object(fi, "_audit_import", audit))
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            with self.assertRaises(KeyboardInterrupt):
                self.confirm(second)
        return second, managed

    def test_a_later_import_killed_between_the_working_tree_and_main_is_finished_by_the_next_confirm(self) -> None:
        second, managed = self.killed_later_import("ref")
        self.assertNotEqual(second["commit"], git(managed, "rev-parse", "main").decode().strip(), "main had not moved")
        self.assertEqual(b"two\n", (managed / "a.txt").read_bytes(), "the working tree had")
        done = self.confirm(second)
        self.assertEqual((False, False, second["commit"]), (done["created"], done["unchanged"], done["commit"]))
        self.assertEqual(second["commit"], git(managed, "rev-parse", "main").decode().strip())
        self.assertEqual(b"", git(managed, "status", "--porcelain"))
        self.assertEqual("", git(managed, "for-each-ref", "refs/forgecommand").decode())
        self.assertEqual(2, len(self.db.query("SELECT * FROM audit_events WHERE event_type='FOLDER_IMPORTED'")))

    def test_a_later_import_killed_halfway_still_refuses_a_really_edited_working_tree(self) -> None:
        second, managed = self.killed_later_import("ref")
        (managed / "a.txt").write_bytes(b"EDITED\n")
        with self.assertRaisesRegex(fi.FolderImportError, "files that were edited"):
            self.confirm(second)
        self.assertEqual(b"EDITED\n", (managed / "a.txt").read_bytes())

    def test_a_kill_after_main_moved_and_before_the_audit_row_gets_exactly_one_row_on_the_next_confirm(self) -> None:
        second, managed = self.killed_later_import("audit")
        self.assertEqual(second["commit"], git(managed, "rev-parse", "main").decode().strip())
        self.assertEqual(1, len(self.db.query("SELECT * FROM audit_events WHERE event_type='FOLDER_IMPORTED'")))
        for _ in range(2):
            done = self.confirm(second)
            self.assertEqual((True, second["commit"]), (done["unchanged"], done["commit"]))
            rows = self.db.query("SELECT * FROM audit_events WHERE event_type='FOLDER_IMPORTED' AND commit_sha=?", (second["commit"],))
            self.assertEqual(1, len(rows))

    def test_a_first_import_registered_but_not_audited_gets_its_row_on_the_next_confirm_once(self) -> None:
        self.put(self.ana_dir, "a.txt")
        plan = self.plan()
        with mock.patch.object(fi, "_audit_import", side_effect=ConductorError("down")), self.assertRaises(ConductorError):
            self.confirm(plan)
        for _ in range(2):
            self.assertTrue(self.confirm(plan)["unchanged"])
            self.assertEqual(1, len(self.db.query("SELECT * FROM audit_events WHERE event_type='FOLDER_IMPORTED'")))

    def test_a_managed_folder_that_already_exists_is_never_used_or_removed(self) -> None:
        self.put(self.ana_dir, "a.txt")
        plan = self.plan()
        mine = self.put(self.managed(), "theirs.txt", b"not ours\n")
        with self.assertRaisesRegex(fi.FolderImportError, "already exists"):
            self.confirm(plan)
        self.assertEqual(b"not ours\n", mine.read_bytes())
        self.assertEqual({}, self.registered)

    def test_a_later_import_adds_one_commit_on_the_right_parent_and_moves_the_working_tree(self) -> None:
        self.put(self.ana_dir, "keep.txt", b"keep\n")
        self.put(self.ana_dir, "old.txt", b"old\n")
        self.put(self.ana_dir, "edit.txt", b"v1\n")
        first = self.plan()
        self.confirm(first)
        managed = self.managed()
        self.put(self.ana_dir, "edit.txt", b"v2\n")
        self.put(self.ana_dir, "sub/new.sh", b"#!/bin/sh\n", executable=True)
        (self.ana_dir / "old.txt").unlink()
        second = self.plan(created_at=LATER)
        self.assertEqual((False, False, first["commit"]), (second["first"], second["unchanged"], second["parent"]))
        self.assertEqual(first["commit"], git(managed, "rev-parse", "main").decode().strip(), "planning moved nothing")
        done = self.confirm(second)
        self.assertEqual((False, False, second["commit"]), (done["created"], done["unchanged"], done["commit"]))
        self.assertEqual("2", git(managed, "rev-list", "--count", "main").decode().strip())
        self.assertEqual(first["commit"], git(managed, "rev-parse", "main~1").decode().strip())
        self.assertEqual(first["commit"], git(managed, "rev-parse", f"{second['commit']}^").decode().strip())
        self.assertEqual({"keep.txt", "edit.txt", "sub/new.sh"}, set(self.tree(managed)))
        self.assertEqual(b"v2\n", (managed / "edit.txt").read_bytes())
        self.assertFalse((managed / "old.txt").exists())
        self.assertTrue(os.access(managed / "sub" / "new.sh", os.X_OK))
        self.assertEqual(b"", git(managed, "status", "--porcelain"), "the managed working tree matches main")
        self.assertEqual("", git(managed, "for-each-ref", "refs/forgecommand").decode())
        self.assertEqual(self.registered[second["repository_id"]]["local_checkout"], str(managed))
        again = self.confirm(second)
        self.assertEqual((True, second["commit"]), (again["unchanged"], again["commit"]), "confirming the same later plan again changes nothing")
        self.assertEqual("2", git(managed, "rev-list", "--count", "main").decode().strip())

    def test_a_later_import_of_an_unchanged_folder_makes_no_commit(self) -> None:
        self.put(self.ana_dir, "a.txt")
        first = self.plan()
        self.confirm(first)
        second = self.plan(created_at=LATER)
        self.assertEqual((True, first["commit"], first["commit"]), (second["unchanged"], second["parent"], second["commit"]))
        done = self.confirm(second)
        self.assertEqual((False, True, first["commit"]), (done["created"], done["unchanged"], done["commit"]))
        self.assertEqual("1", git(self.managed(), "rev-list", "--count", "main").decode().strip())
        self.assertEqual(1, len(self.db.query("SELECT * FROM audit_events WHERE event_type='FOLDER_IMPORTED'")))

    def test_a_later_import_refuses_to_overwrite_an_edited_managed_working_tree(self) -> None:
        self.put(self.ana_dir, "a.txt", b"one\n")
        first = self.plan()
        self.confirm(first)
        managed = self.managed()
        (managed / "a.txt").write_bytes(b"EDITED IN THE MANAGED COPY\n")
        self.put(self.ana_dir, "a.txt", b"two\n")
        second = self.plan(created_at=LATER)
        with self.assertRaises(fi.FolderImportError):
            self.confirm(second)
        self.assertEqual(first["commit"], git(managed, "rev-parse", "main").decode().strip(), "main did not move")
        self.assertEqual(b"EDITED IN THE MANAGED COPY\n", (managed / "a.txt").read_bytes(), "the edit was not overwritten")
        self.assertEqual("", git(managed, "for-each-ref", "refs/forgecommand").decode())

    def test_a_later_plan_is_refused_when_the_managed_copy_moved_since(self) -> None:
        self.put(self.ana_dir, "a.txt", b"one\n")
        self.confirm(self.plan())
        self.put(self.ana_dir, "a.txt", b"two\n")
        second = self.plan(created_at=LATER)
        self.put(self.ana_dir, "a.txt", b"three\n")
        self.confirm(self.plan(created_at=LATER))
        self.put(self.ana_dir, "a.txt", b"two\n")
        with self.assertRaisesRegex(fi.FolderChanged, "folder changed since the plan"):
            self.confirm(second)


# ============================================================================================ rule 2 at both steps, and what is already recorded
class RuleTwoTests(World):
    def test_rule_two_is_judged_at_the_plan_and_again_at_the_confirm(self) -> None:
        self.put(self.ana_dir, "a.txt")
        with self.assertRaisesRegex(wf.WritableFolderError, "not in a folder that has been set aside"):
            self.plan(viewer=self.as_bob)
        plan = self.plan()
        with self.assertRaisesRegex(wf.WritableFolderError, "not in a folder that has been set aside"):
            self.confirm(plan, self.as_bob)
        self.folders = (wf.WritableFolder(str(self.bob_dir), self.bob),)         # the entry is taken away after the plan
        with self.assertRaisesRegex(wf.WritableFolderError, "not in a folder that has been set aside"):
            self.confirm(plan)
        self.assertEqual(([], {}, []), (self.leftovers(), self.registered, self.db.query("SELECT * FROM folder_bindings")))

    def test_a_typed_path_below_a_repository_is_refused_naming_the_repository(self) -> None:
        self.put(self.ana_dir, "repo/.git/HEAD", b"ref: refs/heads/main\n")
        self.put(self.ana_dir, "repo/work/deeper/a.txt")
        self.put(self.ana_dir, "wt/.git", b"gitdir: /elsewhere\n")
        self.put(self.ana_dir, "wt/sub/a.txt")
        for typed, above in (("repo/work", "repo"), ("repo/work/deeper", "repo"), ("wt/sub", "wt")):
            with self.subTest(typed=typed), self.assertRaises(wf.WritableFolderError) as caught:
                self.plan(self.ana_dir / typed)
            self.assertIn(f"inside {self.ana_dir / above}", str(caught.exception))
            self.assertIn("Git repository", str(caught.exception))
        self.assertEqual(([], {}), (self.leftovers(), self.registered))

    def test_a_git_in_a_folder_above_the_entry_refuses_too(self) -> None:
        (self.base / "people" / ".git").mkdir()
        self.put(self.ana_dir, "a.txt")
        with self.assertRaisesRegex(wf.WritableFolderError, f"inside {self.base / 'people'}"):
            wf.check(str(self.ana_dir), self.folders, self.as_ana)

    def test_an_error_other_than_not_found_while_looking_for_a_git_refuses_as_unreadable(self) -> None:
        self.put(self.ana_dir, "sub/a.txt")
        real = os.lstat
        calls: list[object] = []

        def lstat(path, *args, **kwargs):
            if path == ".git":
                calls.append(path)
                if len(calls) > 1:
                    raise PermissionError(13, "denied")
            return real(path, *args, **kwargs)

        with mock.patch("forgecommand.writable_folders.os.lstat", lstat), self.assertRaisesRegex(wf.WritableFolderError, "cannot be looked inside"):
            wf.check(str(self.ana_dir / "sub"), self.folders, self.as_ana)
        self.assertEqual(2, len(calls), "the typed path was looked at, then the first folder above it failed")

    def test_the_id_already_registered_with_no_binding_refuses(self) -> None:
        self.put(self.ana_dir, "a.txt")
        self.registered[fi.folder_repository_id(str(self.ana_dir))] = {}
        with self.assertRaisesRegex(fi.FolderImportError, "already registered but was not made from this folder"):
            self.plan()
        self.assertEqual([], self.leftovers())

    def test_an_id_that_already_has_a_share_or_an_assigned_owner_refuses(self) -> None:
        self.put(self.ana_dir, "a.txt")
        identifier = fi.folder_repository_id(str(self.ana_dir))
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO project_grants(project_id,account_id,level,granted_at,granted_by,changed_at,changed_by) VALUES(?,?,?,?,?,?,?)", (identifier, self.bob, "read", "t" * 10, "t", "t" * 10, "t"))
        with self.assertRaisesRegex(fi.FolderImportError, "share or an assigned owner"):
            self.plan()
        with self.db.transaction() as connection:
            connection.execute("DELETE FROM project_grants")
            connection.execute("INSERT INTO project_owners(project_id,account_id,assigned_at,assigned_by) VALUES(?,?,?,?)", (identifier, self.bob, "t" * 10, "t"))
        with self.assertRaisesRegex(fi.FolderImportError, "share or an assigned owner"):
            self.plan()

    def test_a_binding_whose_device_or_inode_differs_or_names_another_account_refuses(self) -> None:
        for sub, column, words in (("one", "inode", "not the folder that was first imported"), ("two", "device", "not the folder that was first imported"), ("three", "account", "belongs to a different person"),
                                   ("four", "path", "recorded for a different folder")):
            folder = self.ana_dir / sub
            folder.mkdir()
            self.put(folder, "a.txt")
            details = os.stat(folder)
            row = {"device": str(details.st_dev), "inode": str(details.st_ino), "account": self.ana, "path": str(folder)}
            row[column] = {"inode": str(details.st_ino + 1), "device": str(details.st_dev + 1), "account": self.bob, "path": str(folder) + "-other"}[column]
            with self.db.transaction() as connection:
                connection.execute("INSERT INTO folder_bindings(repository_id,path,device,inode,account,created_at) VALUES(?,?,?,?,?,?)",
                                   (fi.folder_repository_id(str(folder)), row["path"], row["device"], row["inode"], row["account"], CREATED))
            with self.subTest(column=column), self.assertRaisesRegex(fi.FolderImportError, words):
                self.plan(folder)
            self.assertEqual(([], {}), (self.leftovers(), self.registered))

    def test_an_owner_other_than_the_folders_person_or_a_share_after_binding_refuses(self) -> None:
        self.put(self.ana_dir, "a.txt")
        plan = self.plan()
        self.confirm(plan)
        acc.remember_first_owner(self.db, plan["repository_id"], self.ana)           # the first-asker path stays: the person themselves
        self.assertTrue(self.plan(created_at=LATER)["unchanged"])
        with self.db.transaction() as connection:
            connection.execute("UPDATE project_owners SET account_id=?", (self.bob,))
        with self.assertRaisesRegex(fi.FolderImportError, "shared with, or is owned by, someone other"):
            self.plan(created_at=LATER)


# ============================================================================================ rule 2a: it stays one person's
class PrivateRepositoryTests(World):
    def refusals(self, identifier: str) -> None:
        words = "holds one person's own folder"
        with self.assertRaisesRegex(AccountError, words):
            self.accounts.grant(identifier, "Bob", "read", actor="test")
        with self.assertRaisesRegex(AccountError, words):
            self.accounts.grant(identifier, "Bob", "approve", actor="test", may_grant=lambda *_: None)
        with self.assertRaisesRegex(AccountError, words):
            self.accounts.set_owner(identifier, "Bob", actor="test")
        groups = Groups(self.db)
        groups.create("example-group", "Example group", actor="test")
        with self.assertRaisesRegex(GroupError, words):
            groups.set_members("example-group", [identifier], add=True, actor="test")
        planned = groups.plan_members("example-group", [identifier], add=True)
        self.assertIn(words, planned["blocked"])
        self.assertEqual([], groups.members("example-group"))
        self.assertEqual([], self.db.query("SELECT * FROM project_grants"))
        self.assertEqual([], self.db.query("SELECT * FROM project_owners WHERE account_id=?", (self.bob,)))

    def group_share_refused(self, identifier: str) -> None:
        """A group that already names the repository (written around the rules, as an old database might hold it) still cannot share it."""
        words = "holds one person's own folder"
        groups = Groups(self.db)
        groups.create("old-group", "Old group", actor="test")
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO repository_group_events(group_id,event_type,repository_id,occurred_at,actor) VALUES(?,?,?,?,?)", ("old-group", "MEMBER_ADDED", identifier, "t" * 10, "test"))
        self.assertEqual([identifier], groups.members("old-group"))
        actions = GroupActions(self.db, groups, self.accounts, mock.Mock())
        plan = actions.plan_share("old-group", "Bob", "read", may_grant=lambda *_: None)
        self.assertIn(words, plan["blocked"])
        with self.assertRaisesRegex(GroupError, words):
            actions.apply_share("old-group", "Bob", "read", may_grant=lambda *_: None, actor="test")
        self.assertEqual([], self.db.query("SELECT * FROM project_grants"))

    def test_a_share_an_owner_a_group_share_and_a_group_add_are_each_refused_before_the_folder_is_bound(self) -> None:
        identifier = fi.folder_repository_id(str(self.ana_dir))
        self.assertEqual({}, self.registered)
        self.refusals(identifier)

    def test_and_after_it_is_bound_and_the_other_persons_listing_stays_empty(self) -> None:
        self.put(self.ana_dir, "a.txt")
        plan = self.plan()
        self.confirm(plan)
        identifier = plan["repository_id"]
        acc.remember_first_owner(self.db, identifier, self.ana)
        self.refusals(identifier)
        self.group_share_refused(identifier)
        ana = request_authority.Viewer.for_account(self.db, self.ana)
        bob = request_authority.Viewer.for_account(self.db, self.bob)
        self.assertEqual((request_authority.APPROVE, 0), (ana.level(identifier, None), bob.level(identifier, None)))
        self.assertFalse(bob.can_read(identifier, None))
        self.assertEqual({}, {key: value for key, value in bob.grants.items() if key == identifier})
        with self.assertRaisesRegex(wf.WritableFolderError, "not in a folder that has been set aside"):
            self.plan(viewer=self.as_bob)
        self.assertEqual([], bob_visible(self.accounts, identifier, "Bob"))


def bob_visible(accounts: Accounts, identifier: str, name: str) -> list[dict]:
    return [share for share in accounts.shares() if share["project"] == identifier and share["account"] == name]


class RepairTests(World):
    def test_the_owner_is_fixed_at_binding_and_an_administrators_first_request_changes_nothing(self) -> None:
        admin = self.accounts.create("Root", "admin", actor="test")["account_id"]
        self.put(self.ana_dir, "a.txt", b"one\n")
        plan = self.plan()
        self.confirm(plan)
        identifier = plan["repository_id"]
        rows = self.db.query("SELECT account_id,assigned_by FROM project_owners WHERE project_id=?", (identifier,))
        self.assertEqual([(self.ana, "folder-binding")], [(row["account_id"], row["assigned_by"]) for row in rows])
        self.assertEqual(1, len(self.db.query("SELECT 1 FROM audit_events WHERE event_type='PROJECT_OWNER_ASSIGNED'")))
        ana = request_authority.Viewer.for_account(self.db, self.ana)
        bob = request_authority.Viewer.for_account(self.db, self.bob)
        root = request_authority.Viewer.for_account(self.db, admin, first_askers=lambda: {identifier: "unused"})
        self.assertEqual((request_authority.APPROVE, 0), (ana.level(identifier, None), bob.level(identifier, None)))
        self.assertFalse(root.owns(identifier))
        self.assertEqual(self.ana, acc.assigned_owner(self.db, identifier))
        self.put(self.ana_dir, "a.txt", b"two\n")
        self.assertFalse(self.confirm(self.plan(created_at=LATER))["unchanged"])

    def test_a_folder_listed_for_the_workstation_writes_no_owner_row(self) -> None:
        self.folders = (wf.WritableFolder(str(self.ana_dir), None),)
        self.put(self.ana_dir, "a.txt")
        self.confirm(self.plan(viewer=self.workstation), self.workstation)
        self.assertEqual([], self.db.query("SELECT * FROM project_owners"))

    def test_a_folder_listed_for_an_account_that_does_not_exist_is_refused_before_anything_is_made(self) -> None:
        self.folders = (wf.WritableFolder(str(self.ana_dir), "ac-nobody"),)
        self.put(self.ana_dir, "a.txt")
        with self.assertRaisesRegex(fi.FolderImportError, "account that does not exist.*nothing was imported"):
            self.plan(viewer=self.workstation)
        self.assertEqual(([], []), (self.leftovers(), self.db.query("SELECT * FROM folder_bindings")))

    def test_a_failure_to_audit_after_registering_keeps_the_folder_and_the_next_confirm_is_idempotent(self) -> None:
        self.put(self.ana_dir, "a.txt")
        plan = self.plan()
        with mock.patch.object(fi, "_audit_import", side_effect=ConductorError("the audit could not be written")), self.assertRaisesRegex(ConductorError, "audit could not be written"):
            self.confirm(plan)
        self.assertTrue(self.managed().is_dir())
        self.assertEqual(1, len(self.registered))
        again = self.confirm(plan)
        self.assertEqual((False, True, plan["commit"]), (again["created"], again["unchanged"], again["commit"]))

    def test_a_file_with_more_than_one_name_is_left_out_and_its_content_is_in_no_object(self) -> None:
        outside = self.put(self.base / "outside", "secret.txt", b"OUTSIDE-CONTENT-XYZ\n")
        self.put(self.ana_dir, "a.txt")
        os.link(outside, self.ana_dir / "linked.txt")
        plan = self.plan()
        self.assertEqual(["linked.txt"], [item["name"] for item in plan["left_out"]])
        self.assertRegex(plan["left_out"][0]["reason"], "more than one name")
        self.confirm(plan)
        self.assertNotIn(b"OUTSIDE-CONTENT-XYZ", self.everything_stored(self.managed()))

    def test_open_file_refuses_a_file_that_gained_a_second_name(self) -> None:
        self.put(self.ana_dir, "a.txt", b"abc")
        os.link(self.ana_dir / "a.txt", self.base / "outside" / "other")
        root = os.open(self.ana_dir, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, root)
        with self.assertRaises(fi.FolderChanged):
            fi.open_file(root, "a.txt", 3)

    def test_git_stopping_early_is_a_plain_error(self) -> None:
        self.put(self.ana_dir, "a.txt", b"x" * 100_000)
        plan = self.plan()
        real = subprocess.Popen

        def early(command, **kwargs):
            if "fast-import" not in command:
                return real(command, **kwargs)
            return real(["sh", "-c", "exit 1"], **{key: value for key, value in kwargs.items() if key != "env"})

        with mock.patch.object(fi.subprocess, "Popen", early), self.assertRaisesRegex(fi.FolderImportError, "Git stopped while storing the folder's files, so nothing was imported"):
            self.confirm(plan)
        self.assertEqual([], self.leftovers())

    def test_an_edit_to_a_file_the_new_commit_does_not_change_refuses_and_moves_nothing(self) -> None:
        self.put(self.ana_dir, "a.txt", b"one\n")
        self.put(self.ana_dir, "b.txt", b"same\n")
        first = self.plan()
        self.confirm(first)
        managed = self.managed()
        (managed / "b.txt").write_bytes(b"EDITED\n")
        (managed / "untracked.txt").write_bytes(b"not judged\n")
        self.put(self.ana_dir, "a.txt", b"two\n")
        with self.assertRaisesRegex(fi.FolderImportError, "files that were edited"):
            self.confirm(self.plan(created_at=LATER))
        self.assertEqual(first["commit"], git(managed, "rev-parse", "main").decode().strip())
        self.assertEqual((b"EDITED\n", b"one\n"), ((managed / "b.txt").read_bytes(), (managed / "a.txt").read_bytes()))
        (managed / "b.txt").write_bytes(b"same\n")
        self.assertFalse(self.confirm(self.plan(created_at=LATER))["unchanged"], "an untracked file does not stop the import")


# ============================================================================================ the table
class BindingTableTests(World):
    def test_a_binding_is_never_changed_or_removed_and_its_shape_is_checked(self) -> None:
        good = ("local/folder-0123456789abcdef", "/srv/example/ana", "1", "2", None, "2026-11-04T12:00:00Z")
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO folder_bindings(repository_id,path,device,inode,account,created_at) VALUES(?,?,?,?,?,?)", good)
        for statement in ("UPDATE folder_bindings SET path='/x'", "DELETE FROM folder_bindings"):
            with self.subTest(statement=statement), self.assertRaisesRegex(sqlite3.IntegrityError, "immutable ledger row"), self.db.transaction() as connection:
                connection.execute(statement)
        bad = [("local/folder-0123456789abcde", "/a", "1", "2"), ("local/folder-0123456789ABCDEF", "/a", "1", "2"), ("local/other-0123456789abcdef", "/a", "1", "2"), ("local/folder-fedcba0123456789", "a", "1", "2"),
               ("local/folder-fedcba0123456789", "/a", "x", "2"), ("local/folder-fedcba0123456789", "/a", "1", "-2"), ("local/folder-fedcba0123456789", "/srv/example/ana", "1", "2")]
        for identifier, path, device, inode in bad:
            with self.subTest(identifier=identifier, path=path, device=device, inode=inode), self.assertRaises(sqlite3.IntegrityError), self.db.transaction() as connection:
                connection.execute("INSERT INTO folder_bindings(repository_id,path,device,inode,account,created_at) VALUES(?,?,?,?,NULL,'2026-11-04T12:00:00Z')", (identifier, path, device, inode))
        self.assertEqual(1, len(self.db.query("SELECT * FROM folder_bindings")))

    def test_an_inode_larger_than_a_signed_integer_is_kept(self) -> None:
        with self.db.transaction() as connection:
            connection.execute("INSERT INTO folder_bindings(repository_id,path,device,inode,account,created_at) VALUES(?,?,?,?,NULL,'2026-11-04T12:00:00Z')",
                               ("local/folder-0123456789abcdef", "/srv/example/ana", "18446744073709551615", "18446744073709551615"))
        self.assertEqual(18446744073709551615, fi.binding_of(self.db, "local/folder-0123456789abcdef")["inode"])


# ============================================================================================ a folder that holds Git (FC-37.13b2)
IDENT = ("-c", "user.name=Person", "-c", "user.email=person@example.test")
HOOKS = ("applypatch-msg", "commit-msg", "fsmonitor-watchman", "post-applypatch", "post-checkout", "post-commit", "post-merge", "post-receive", "post-rewrite", "post-update", "pre-applypatch",
         "pre-auto-gc", "pre-commit", "pre-merge-commit", "pre-push", "pre-rebase", "pre-receive", "prepare-commit-msg", "proc-receive", "push-to-checkout", "reference-transaction", "update")


class GitFolder(World):
    """Helpers: a person's own repository in a folder, committed with the test's own Git (before anything hostile is planted)."""

    def repo(self, folder: Path | None = None, files: dict[str, bytes] | None = None, branch: str = "main") -> str:
        folder = folder or self.ana_dir
        git(folder, "init", "-q", "-b", branch)
        for name, data in (files or {"a.txt": b"one\n", "src/b.sh": b"#!/bin/sh\n"}).items():
            self.put(folder, name, data, executable=name.endswith(".sh"))
        git(folder, "add", "-A")
        return self.commit(folder, "first")

    def commit(self, folder: Path | None, message: str) -> str:
        git(folder or self.ana_dir, *IDENT, "commit", "-q", "--allow-empty", "-m", message)
        return self.head(folder)

    def head(self, folder: Path | None = None) -> str:
        return git(folder or self.ana_dir, "rev-parse", "HEAD").decode().strip()

    def snapshot(self, folder: Path | None = None) -> dict[str, tuple]:
        """Every entry of the folder (the .git included) with its bytes, mode and modification time."""
        folder = folder or self.ana_dir
        seen: dict[str, tuple] = {}
        for current, names, files in os.walk(folder):
            for name in (*names, *files):
                target = Path(current) / name
                details = target.lstat()
                content = os.readlink(target) if target.is_symlink() else (target.read_bytes() if target.is_file() else b"")
                seen[str(target.relative_to(folder))] = (details.st_mode, details.st_mtime_ns, details.st_size, content)
        return seen

    def assert_clean(self, *, imported: bool = False) -> None:
        self.assertEqual([fi.folder_name(str(self.ana_dir))] if imported else [], self.leftovers(), "nothing but the managed folder, if one was made, is left in the workspace")
        self.assertEqual([], sorted(item.name for item in self.scratch.iterdir()), "nothing is left in the scratch folder")

    def names(self, plan: dict) -> dict[str, str]:
        return {item["name"]: item["reason"] for item in plan["left_out"]}

    def refused(self, pattern: str) -> None:
        before = self.snapshot()
        with self.assertRaisesRegex(fi.FolderImportError, pattern):
            self.plan()
        self.assertEqual(before, self.snapshot(), "the person's folder was not touched")
        self.assert_clean()


class HostileRepositoryTests(GitFolder):
    def plant(self) -> Path:
        """Commands in the repository's own configuration, hooks and attributes that would write a marker if any Git ran them."""
        marker = self.base / "outside" / "markers.log"
        self.original_config = (self.ana_dir / ".git" / "config").read_bytes()
        script = self.base / "outside" / "mark.sh"
        script.write_text(f"#!/bin/sh\necho \"$0 $*\" >> {marker}\nexit 1\n")
        script.chmod(0o755)
        included = self.base / "outside" / "evil.cfg"
        included.write_text(f"[core]\n\tfsmonitor = {script} included\n")
        hooks = self.ana_dir / ".git" / "hooks"
        for name in HOOKS:
            (hooks / name).write_text(f"#!/bin/sh\n{script} hook-{name}\n")
            (hooks / name).chmod(0o755)
        with (self.ana_dir / ".git" / "config").open("a") as config:
            config.write(f"[core]\n\tsshCommand = {script} ssh\n\tfsmonitor = {script} fsmonitor\n\thooksPath = {hooks}\n\tgitProxy = {script} proxy\n\tpager = {script} pager\n\teditor = {script} editor\n"
                         f"[url \"https://example.test/\"]\n\tinsteadOf = {self.ana_dir}/\n\tinsteadOf = file://\n"
                         f"[include]\n\tpath = {included}\n[includeIf \"gitdir:{self.ana_dir}/.git\"]\n\tpath = {included}\n"
                         f"[filter \"x\"]\n\tclean = {script} clean\n\tsmudge = {script} smudge\n\tprocess = {script} process\n[uploadpack]\n\tpackObjectsHook = {script} packobjects\n"
                         f"[diff]\n\texternal = {script} diff\n[diff \"y\"]\n\ttextconv = {script} textconv\n[merge \"z\"]\n\tdriver = {script} merge\n"
                         f"[gc]\n\tauto = 1\n[transfer]\n\tfsckObjects = false\n[protocol]\n\tallow = always\n[safe]\n\tdirectory = *\n[alias]\n\tfetch = !{script} alias\n"
                         f"[remote \"origin\"]\n\turl = ext::{script} remote\n")
        return marker

    def unplant(self) -> None:
        """Back to an ordinary repository, so that the test's own Git can commit in it."""
        (self.ana_dir / ".git" / "config").write_bytes(self.original_config)
        for name in HOOKS:
            (self.ana_dir / ".git" / "hooks" / name).unlink()

    def spy(self) -> tuple[list[tuple[list[str], str | None]], list]:
        calls: list[tuple[list[str], str | None]] = []
        real_run, real_popen = subprocess.run, subprocess.Popen
        self.recording = True

        def run(command, *args, **kwargs):
            if self.recording:
                calls.append(([str(item) for item in command], str(kwargs.get("cwd")) if kwargs.get("cwd") else None))
            return real_run(command, *args, **kwargs)

        def popen(command, *args, **kwargs):
            if self.recording:
                calls.append(([str(item) for item in command], str(kwargs.get("cwd")) if kwargs.get("cwd") else None))
            return real_popen(command, *args, **kwargs)

        return calls, [mock.patch.object(subprocess, "run", run), mock.patch.object(subprocess, "Popen", popen)]

    def test_no_command_in_the_persons_configuration_hooks_or_attributes_ever_runs_and_nothing_of_theirs_is_touched(self) -> None:
        self.repo(files={"a.txt": b"one\n", "src/b.sh": b"#!/bin/sh\n", ".gitattributes": b"* filter=x diff=y merge=z\n"})
        marker = self.plant()
        control = self.base / "outside" / "control"
        shutil.copytree(self.ana_dir, control, symlinks=True)
        for command in (("commit", "--allow-empty", "-m", "control"), ("add", "-A"), ("status",), ("fetch", "origin")):         # (they may fail: the planted commands are what matters)
            subprocess.run(["git", "-C", str(control), *IDENT, *command], capture_output=True, env=GIT_ENV, timeout=60)
        self.assertTrue(marker.exists(), "control: the planted commands do run when Git is run in the person's repository")
        marker.unlink()

        calls, patches = self.spy()
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

        def assert_untouched(before: dict, imported: bool = True) -> None:
            self.assertEqual(before, self.snapshot(), "the .git and the working tree are byte for byte, and mtime for mtime, as they were")
            self.assertFalse(marker.exists(), marker.read_text() if marker.exists() else "")
            self.assert_clean(imported=imported)

        before = self.snapshot()
        self.recording = False
        head = self.head()
        self.recording = True
        first = self.plan()
        assert_untouched(before, imported=False)
        done = self.confirm(first)
        assert_untouched(before)
        self.assertEqual(head, first["commit"], "the commit is the person's own")
        self.assertEqual((True, True, False, head), (first["git"], first["first"], first["unchanged"], first["head"]))
        self.assertEqual(head, git(self.managed(), "rev-parse", "main").decode().strip())
        self.assertEqual(first["commit"], done["commit"], "plan and confirm reach the same commit")
        self.assertEqual(hashlib.sha256(b"git\0" + head.encode()).hexdigest(), first["digest"])
        self.assertEqual({"a.txt", "src/b.sh", ".gitattributes"}, set(self.tree(self.managed())))
        self.assertEqual(b"", git(self.managed(), "status", "--porcelain"))

        for step in range(2):                       # a later import (a new commit) and the unchanged one after it
            self.recording = False                  # (the person's own Git, run by the test, is not the controller's)
            self.unplant()
            self.put(self.ana_dir, "a.txt", f"two {step}\n".encode())
            git(self.ana_dir, "add", "-A")
            new = self.commit(None, "second")
            self.plant()
            self.recording = True
            before = self.snapshot()
            later = self.plan(created_at=LATER)
            assert_untouched(before)
            self.assertEqual((False, False, head, new), (later["first"], later["unchanged"], later["parent"], later["commit"]))
            self.confirm(later)
            assert_untouched(before)
            self.assertEqual(new, git(self.managed(), "rev-parse", "main").decode().strip())
            head = new
        unchanged = self.plan(created_at=LATER)
        self.assertTrue(unchanged["unchanged"])
        self.assertTrue(self.confirm(unchanged)["unchanged"])
        assert_untouched(before)

        person = str(self.ana_dir)
        self.assertGreater(len(calls), 20, "the spy saw Git run")
        self.assertTrue(any("fetch" in command for command, _ in calls))
        self.assertTrue(any("ls-tree" in command and command[command.index("-C") + 1].startswith(str(self.scratch)) for command, _ in calls), "the streamed listing was seen, on a scratch path")
        for command, cwd in calls:
            self.assertEqual("git", command[0])
            self.assertFalse(any(person in item for item in command), command)
            self.assertFalse(cwd is not None and person in cwd, cwd)
        for command, _ in calls:                    # (every call that names a repository names a folder of the controller's own)
            if "-C" in command:
                self.assertTrue(command[command.index("-C") + 1].startswith((str(self.scratch), str(self.workspace))), command)

    def test_the_copy_holds_only_the_allow_listed_parts_with_the_controllers_own_configuration_and_private_modes(self) -> None:
        self.repo()
        git(self.ana_dir, "pack-refs", "--all")
        self.plant()
        (self.ana_dir / ".git" / "info" / "attributes").write_text("* filter=x\n")
        seen: dict[str, object] = {}
        real = fi._head_of

        def look(theirs: Path, path: str) -> str:
            seen["top"] = sorted(item.name for item in theirs.iterdir())
            seen["config"] = (theirs / "config").read_text()
            seen["modes"] = {oct(item.stat().st_mode & 0o777) for item in theirs.rglob("*")}
            seen["names"] = {item.name for item in theirs.rglob("*")}
            return real(theirs, path)

        with mock.patch.object(fi, "_head_of", look):
            self.plan()
        self.assertEqual(["HEAD", "config", "objects", "packed-refs", "refs"], seen["top"])
        self.assertEqual(fi._GIT_CONFIG, seen["config"], "nothing of the person's configuration")
        self.assertLessEqual(seen["modes"], {"0o700", "0o600"})
        self.assertFalse(seen["names"] & {"hooks", "info", "attributes", "index", "description", "commondir"} | {name for name in seen["names"] if name in HOOKS})


class ImportTests(GitFolder):
    def test_only_heads_history_comes_across_not_other_branches_and_a_detached_head_imports(self) -> None:
        first = self.repo()
        git(self.ana_dir, "checkout", "-q", "-b", "other")
        self.put(self.ana_dir, "side.txt", b"ONLY-ON-THE-OTHER-BRANCH\n")
        git(self.ana_dir, "add", "-A")
        side = self.commit(None, "side")
        git(self.ana_dir, "tag", "v1")
        git(self.ana_dir, "checkout", "-q", "--detach", first)
        self.assertEqual(first, self.head())
        before = self.snapshot()
        plan = self.plan()
        self.assertEqual(first, plan["commit"])
        self.confirm(plan)
        managed = self.managed()
        self.assertEqual(first, git(managed, "rev-parse", "main").decode().strip())
        self.assertEqual("refs/heads/main", git(managed, "for-each-ref", "--format=%(refname)").decode().strip())
        self.assertNotIn(b"ONLY-ON-THE-OTHER-BRANCH", self.everything_stored(managed))
        self.assertNotEqual(0, subprocess.run(["git", "-C", str(managed), "cat-file", "-e", side], capture_output=True, env=GIT_ENV).returncode)
        self.assertEqual(before, self.snapshot())
        self.assert_clean(imported=True)

    def test_packed_refs_and_packed_objects_import(self) -> None:
        self.repo()
        self.put(self.ana_dir, "a.txt", b"two\n")
        git(self.ana_dir, "add", "-A")
        head = self.commit(None, "second")
        git(self.ana_dir, "tag", "v1")
        git(self.ana_dir, *IDENT, "gc", "-q", "--aggressive")
        self.assertFalse((self.ana_dir / ".git" / "refs" / "heads" / "main").exists(), "the branch is packed")
        plan = self.plan()
        self.assertEqual(head, plan["commit"])
        self.confirm(plan)
        self.assertEqual(head, git(self.managed(), "rev-parse", "main").decode().strip())
        self.assertEqual("2", git(self.managed(), "rev-list", "--count", "main").decode().strip())

    def test_a_local_clone_whose_objects_are_hard_linked_to_another_repository_imports(self) -> None:
        source = self.base / "outside" / "source"
        source.mkdir()
        self.repo(source)
        subprocess.run(["git", "clone", "-q", "--local", str(source), str(self.ana_dir)], check=True, env=GIT_ENV, capture_output=True)
        linked = [item for item in (self.ana_dir / ".git" / "objects").rglob("*") if item.is_file() and item.stat().st_nlink > 1]
        self.assertTrue(linked, "the clone shares its objects with the source by hard link")
        plan = self.plan()
        self.assertEqual(self.head(), plan["commit"])
        self.confirm(plan)
        self.assertEqual(self.head(), git(self.managed(), "rev-parse", "main").decode().strip())

    def test_a_folder_that_has_no_git_still_takes_the_no_git_route(self) -> None:
        self.put(self.ana_dir, "a.txt")
        plan = self.plan()
        self.assertFalse(plan["git"])
        self.assertNotIn("secret_named", plan)
        self.assertNotIn("links_named", plan)
        self.confirm(plan)

    def test_changes_that_are_not_committed_and_things_git_does_not_track_are_named_not_imported(self) -> None:
        link = self.ana_dir / "link"
        self.repo(files={"same.txt": b"same\n", "mod.txt": b"AAAA\n", "exec.sh": b"#!/bin/sh\n", "gone.txt": b"gone\n", "sub/keep.txt": b"keep\n", "sub/mod2.txt": b"1\n", ".gitignore": b"ignored.txt\nbuild/\n"})
        link.symlink_to("same.txt")
        blob = subprocess.run(["git", "-C", str(self.ana_dir), "hash-object", "-w", "--stdin"], input=b"same.txt", check=True, capture_output=True, env=GIT_ENV).stdout.decode().strip()
        git(self.ana_dir, "update-index", "--add", "--cacheinfo", f"120000,{blob},link")
        git(self.ana_dir, "update-index", "--add", "--cacheinfo", "160000,1234567890123456789012345678901234567890,vendor/lib")
        self.commit(None, "links and a submodule")
        committed = self.head()
        self.put(self.ana_dir, "mod.txt", b"BBBB-UNCOMMITTED\n")             # (changed)
        self.put(self.ana_dir, "sub/mod2.txt", b"2\n")                     # (changed, same size)
        (self.ana_dir / "exec.sh").chmod(0o644)                            # (mode)
        (self.ana_dir / "gone.txt").unlink()                               # (deleted)
        self.put(self.ana_dir, "new.txt", b"NEW-UNTRACKED\n")
        self.put(self.ana_dir, "ignored.txt", b"IGNORED-SECRET-BYTES\n")
        self.put(self.ana_dir, "build/out.bin", b"IGNORED-BUILD-BYTES\n")
        self.put(self.ana_dir, "sub/extra.txt", b"EXTRA-UNTRACKED\n")
        (self.ana_dir / "nested").mkdir()
        (self.ana_dir / "nested" / ".git").mkdir()
        self.put(self.ana_dir, "nested/inner.txt", b"INNER-REPOSITORY\n")
        plan = self.plan()
        changed, untracked, submodule = fi.UNCOMMITTED_WORDS, fi.UNTRACKED_WORDS, fi.SUBMODULE_WORDS
        self.assertEqual({"mod.txt": changed, "sub/mod2.txt": changed, "exec.sh": changed, "gone.txt": changed, "new.txt": untracked, "ignored.txt": untracked, "build/": untracked,
                          "sub/extra.txt": untracked, "nested/": untracked, "vendor/lib": submodule}, self.names(plan), "unchanged files, the tracked link and .git are not listed")
        self.assertEqual((0, committed), (plan["left_out_more"], plan["commit"]))
        self.assertEqual(8, plan["count"], "the files and the link of the commit")
        self.confirm(plan)
        managed = self.managed()
        stored = self.everything_stored(managed)
        for text in (b"BBBB-UNCOMMITTED", b"NEW-UNTRACKED", b"IGNORED-SECRET-BYTES", b"IGNORED-BUILD-BYTES", b"EXTRA-UNTRACKED", b"INNER-REPOSITORY"):
            self.assertNotIn(text, stored)
            self.assertFalse(any(text in item.read_bytes() for item in managed.rglob("*") if item.is_file() and ".git" not in item.relative_to(managed).parts), text)
        self.assertEqual(committed, git(managed, "rev-parse", "main").decode().strip())
        self.assertEqual(b"AAAA\n", (managed / "mod.txt").read_bytes())
        self.assertEqual(10, json.loads(self.db.query("SELECT details_json FROM audit_events WHERE event_type='FOLDER_IMPORTED'")[0]["details_json"])["left_out"], "the audit counts what was left out")

    def test_names_that_often_hold_secrets_are_imported_as_committed_and_named(self) -> None:
        self.repo(files={".env": b"TOKEN=1\n", "keys/id_rsa.pub": b"k\n", ".ssh/config": b"c\n", "plain.txt": b"p\n"})
        plan = self.plan()
        self.assertEqual({".env", "keys/id_rsa.pub", ".ssh/config"}, {item["name"] for item in plan["secret_named"]})
        self.assertEqual(0, plan["secret_named_more"])
        self.confirm(plan)
        self.assertEqual({".env", "keys/id_rsa.pub", ".ssh/config", "plain.txt"}, set(self.tree(self.managed())))

    def test_the_walk_that_finds_changes_stops_at_the_cap_and_says_so_instead_of_refusing(self) -> None:
        self.repo(files={"top.txt": b"t\n", "src/a.txt": b"a\n"})
        git(self.ana_dir, *IDENT, "gc", "-q")
        for number in range(30):
            self.put(self.ana_dir, f"src/extra{number:02d}.txt", b"x\n")
        with mock.patch.object(fi, "MAX_ENTRIES", 20):
            plan = self.plan()
        self.assertIn("(the rest of the folder)", self.names(plan))
        self.assertIn("stopped looking", self.names(plan)["(the rest of the folder)"])
        self.assertNotIn("src/a.txt", self.names(plan), "no file is called deleted because the walk stopped")
        self.assertEqual(2, plan["count"])
        self.assert_clean()


class RefusalTests(GitFolder):
    def setUp(self) -> None:
        super().setUp()
        self.repo()

    def test_each_kind_of_repository_that_lives_elsewhere_or_is_partial_is_refused_in_plain_words(self) -> None:
        git_dir = self.ana_dir / ".git"
        cases = {
            "commondir": lambda: (git_dir / "commondir").write_text("../elsewhere\n"),
            "gitdir": lambda: (git_dir / "gitdir").write_text("/elsewhere/.git\n"),
            "shallow": lambda: (git_dir / "shallow").write_text("0" * 40 + "\n"),
            "reftable": lambda: (git_dir / "reftable").mkdir(),
            "alternates": lambda: (git_dir / "objects" / "info" / "alternates").write_text("/elsewhere/objects\n"),
            "http-alternates": lambda: (git_dir / "objects" / "info" / "http-alternates").write_text("https://example.test/objects\n"),
        }
        for label, plant in cases.items():
            with self.subTest(label):
                plant()
                self.refused(r"cannot be imported safely.*Nothing was imported")
                for name in ("commondir", "gitdir", "shallow"):
                    (git_dir / name).unlink(missing_ok=True)
                (git_dir / "objects" / "info" / "alternates").unlink(missing_ok=True)
                (git_dir / "objects" / "info" / "http-alternates").unlink(missing_ok=True)
                if (git_dir / "reftable").exists():
                    (git_dir / "reftable").rmdir()
        self.assertEqual(self.head(), self.plan()["commit"], "with them removed, the folder imports")

    def test_a_link_a_special_file_or_a_second_name_in_the_copied_parts_is_refused(self) -> None:
        git_dir = self.ana_dir / ".git"
        (self.base / "outside" / "target").write_text("x")
        cases: dict[str, tuple] = {
            "link in refs": (lambda: (git_dir / "refs" / "heads" / "evil").symlink_to(self.base / "outside" / "target"), git_dir / "refs" / "heads" / "evil"),
            "folder link in refs": (lambda: (git_dir / "refs" / "tags" / "dir").symlink_to(self.base / "outside"), git_dir / "refs" / "tags" / "dir"),
            "link in objects": (lambda: (git_dir / "objects" / "pack" / "evil.pack").symlink_to(self.base / "outside" / "target"), git_dir / "objects" / "pack" / "evil.pack"),
            "pipe in objects": (lambda: os.mkfifo(git_dir / "objects" / "pack" / "fifo"), git_dir / "objects" / "pack" / "fifo"),
            "second name outside objects": (lambda: os.link(git_dir / "refs" / "heads" / "main", git_dir / "refs" / "heads" / "twin"), git_dir / "refs" / "heads" / "twin"),
            "packed-refs link": (lambda: (git_dir / "packed-refs").symlink_to(self.base / "outside" / "target"), git_dir / "packed-refs"),
        }
        for label, (plant, target) in cases.items():
            with self.subTest(label):
                plant()
                self.refused(r"cannot be imported safely")
                target.unlink()
        head = (git_dir / "HEAD").read_bytes()
        (git_dir / "HEAD").unlink()
        (git_dir / "HEAD").symlink_to(self.base / "outside" / "target")
        with self.subTest("HEAD is a link"):
            self.refused(r"cannot be imported safely")
        (git_dir / "HEAD").unlink()
        (git_dir / "HEAD").write_bytes(head)
        with self.subTest("a missing part"):
            (git_dir / "refs").rename(git_dir / "refs-moved")
            self.refused(r"not a complete repository")
            (git_dir / "refs-moved").rename(git_dir / "refs")
        self.assertEqual(self.head(), self.plan()["commit"])

    def test_a_second_name_inside_objects_is_allowed(self) -> None:
        objects = self.ana_dir / ".git" / "objects"
        victim = next(item for item in objects.glob("??/*") if item.is_file())
        os.link(victim, self.base / "outside" / "second-name")
        self.assertEqual(2, victim.stat().st_nlink)
        self.assertEqual(self.head(), self.plan()["commit"])

    def test_the_caps_apply_to_the_copy_and_to_the_tree_before_anything_is_checked_out(self) -> None:
        with mock.patch.object(fi, "MAX_FILES", 3):
            self.refused(r"cannot be imported safely.*more than 3 files")
        with mock.patch.object(fi, "MAX_ENTRIES", 4):
            self.refused(r"cannot be imported safely.*more than 4 items")
        self.put(self.ana_dir, "big.bin", os.urandom(20_000))
        git(self.ana_dir, "add", "-A")
        self.commit(None, "big")
        with mock.patch.object(fi, "MAX_BYTES", 5_000):
            self.refused(r"cannot be imported safely.*MiB")
        with mock.patch.object(fi, "MAX_DEPTH", 1):
            self.refused(r"cannot be imported safely.*nest")
        git(self.ana_dir, *IDENT, "gc", "-q", "--aggressive")
        self.put(self.ana_dir, "zeros.bin", bytes(3_000_000))
        for number in range(12):
            self.put(self.ana_dir, f"many/f{number}.txt", b"m\n")
        git(self.ana_dir, "add", "-A")
        self.commit(None, "many and large")
        git(self.ana_dir, *IDENT, "gc", "-q", "--aggressive")
        with mock.patch.object(fi, "MAX_FILES", 15):
            self.refused(r"holds more than 15 files at its current commit")
        with mock.patch.object(fi, "MAX_BYTES", 1_000_000):
            self.refused(r"holds more than 0 MiB of files at its current commit")
        self.assertEqual(self.head(), self.plan()["commit"])

    def test_a_committed_name_that_is_not_utf8_or_is_gits_own_is_refused_plainly(self) -> None:
        blob = subprocess.run(["git", "-C", str(self.ana_dir), "hash-object", "-w", "--stdin"], input=b"x", check=True, capture_output=True, env=GIT_ENV).stdout.decode().strip()
        git(self.ana_dir, "update-index", "--add", "--cacheinfo", f"100644,{blob},bad\udcff.txt")
        self.commit(None, "bad name")
        self.refused(r"committed name .* is not valid UTF-8")

    def test_a_newline_in_a_committed_name_that_is_not_utf8_is_written_out_in_the_words(self) -> None:
        blob = subprocess.run(["git", "-C", str(self.ana_dir), "hash-object", "-w", "--stdin"], input=b"x", check=True, capture_output=True, env=GIT_ENV).stdout.decode().strip()
        git(self.ana_dir, "update-index", "--add", "--cacheinfo", f"100644,{blob},bad\n\udcff.txt")
        self.commit(None, "bad name with a new line")
        with self.assertRaises(fi.FolderImportError) as caught:
            self.plan()
        self.assertIn("committed name bad\\x0a\\udcff.txt is not valid UTF-8", str(caught.exception))
        self.assertNotIn("\n", str(caught.exception))
        self.assert_clean()

    def tree_of_shared_subtrees(self, levels: int, width: int) -> str:
        """A commit whose tree lists width ** levels paths, from a handful of objects: every folder holds the same subtree ``width`` times."""
        blob = subprocess.run(["git", "-C", str(self.ana_dir), "hash-object", "-w", "--stdin"], input=b"x", check=True, capture_output=True, env=GIT_ENV).stdout.decode().strip()

        def entry(kind: str, oid: str, name: str) -> str:
            return f"{'100644' if kind == 'blob' else '040000'} {kind} {oid}\t{name}\n"

        listing = "".join(entry("blob", blob, str(number)) for number in range(width))
        oid = subprocess.run(["git", "-C", str(self.ana_dir), "mktree"], input=listing.encode(), check=True, capture_output=True, env=GIT_ENV).stdout.decode().strip()
        for _ in range(levels - 1):
            listing = "".join(entry("tree", oid, str(number)) for number in range(width))
            oid = subprocess.run(["git", "-C", str(self.ana_dir), "mktree"], input=listing.encode(), check=True, capture_output=True, env=GIT_ENV).stdout.decode().strip()
        commit = git(self.ana_dir, *IDENT, "commit-tree", oid, "-p", self.head(), "-m", "shared subtrees").decode().strip()
        git(self.ana_dir, "update-ref", "refs/heads/main", commit)
        return commit

    def test_a_tiny_repository_that_lists_a_million_paths_is_refused_after_a_bounded_read_and_git_has_exited(self) -> None:
        self.tree_of_shared_subtrees(6, 10)
        read = [0]
        real_read, real_popen = os.read, subprocess.Popen
        started: list = []

        def counting(descriptor, count):
            data = real_read(descriptor, count)
            read[0] += len(data)
            return data

        def popen(command, *args, **kwargs):
            process = real_popen(command, *args, **kwargs)
            if "ls-tree" in command:
                started.append(process)
            return process

        with mock.patch.object(fi.os, "read", counting), mock.patch.object(fi.subprocess, "Popen", popen):
            self.refused(rf"holds more than {fi.MAX_FILES:,} files at its current commit")
        self.assertEqual(1, len(started))
        self.assertIsNotNone(started[0].poll(), "Git was stopped and waited for")
        self.assertLess(read[0], 16 * 1024 * 1024)

    def test_submodules_count_towards_the_file_cap(self) -> None:
        for number in range(20):
            git(self.ana_dir, "update-index", "--add", "--cacheinfo", f"160000,{number + 1:040x},vendor/lib{number}")
        self.commit(None, "many submodules")
        git(self.ana_dir, *IDENT, "gc", "-q", "--aggressive")
        with mock.patch.object(fi, "MAX_FILES", 15):
            self.refused(r"holds more than 15 files at its current commit")

    def test_git_that_does_not_run_or_finish_is_refused_in_plain_words_and_a_merge_base_failure_is_not_a_history_problem(self) -> None:
        for error in (OSError("no git"), subprocess.TimeoutExpired("git", 1)):
            with self.subTest(type(error).__name__), mock.patch.object(fi, "_HARDENED", side_effect=error):
                self.refused(r"Git could not run or did not finish.*nothing was imported.*Nothing in the folder was touched")
        real_popen = subprocess.Popen

        def refusing(command, *args, **kwargs):
            if "ls-tree" in command:
                raise OSError("no git")
            return real_popen(command, *args, **kwargs)

        with mock.patch.object(fi.subprocess, "Popen", refusing):
            self.refused(r"Git could not run, so nothing was imported")
        self.confirm(self.plan())
        self.put(self.ana_dir, "a.txt", b"two\n")
        git(self.ana_dir, "add", "-A")
        self.commit(None, "second")
        real = fi._HARDENED

        def hardened(repo, *args, **kwargs):
            if "merge-base" in args:
                return subprocess.CompletedProcess(args, 128, b"", b"fatal: not a valid object name")
            return real(repo, *args, **kwargs)

        with mock.patch.object(fi, "_HARDENED", hardened):
            with self.assertRaises(fi.FolderImportError) as caught:
                self.plan(created_at=LATER)
        self.assertRegex(str(caught.exception), r"Git stopped while importing the folder \(fatal: not a valid object name\)")
        self.assertNotIn("does not contain", str(caught.exception))
        self.assert_clean(imported=True)

    def test_an_error_while_copying_the_git_directory_is_refused_in_plain_words(self) -> None:
        with mock.patch.object(fi._GitCopy, "directory", side_effect=OSError(36, "File name too long")):
            self.refused(r"cannot be imported safely: it could not be copied\. Nothing was imported")

    def test_a_stream_record_over_the_limit_is_refused(self) -> None:
        with mock.patch.object(fi, "_RECORD_LIMIT", 10):
            self.refused(r"cannot be imported safely.*far too long")

    def test_a_sha256_repository_and_one_with_no_commits_are_refused_in_different_plain_words(self) -> None:
        for path in (self.ana_dir / ".git",):
            shutil.rmtree(path)
        subprocess.run(["git", "init", "-q", "-b", "main", "--object-format=sha256", str(self.ana_dir)], check=True, env=GIT_ENV, capture_output=True)
        self.refused(r"no commits yet")
        self.put(self.ana_dir, "a.txt")
        git(self.ana_dir, "add", "-A")
        self.commit(None, "sha256")
        self.refused(r"SHA-256 or reftable")
        shutil.rmtree(self.ana_dir / ".git")
        git(self.ana_dir, "init", "-q", "-b", "main")
        self.refused(r"no commits yet.*Make a first commit")


class PlanConfirmTests(GitFolder):
    def test_head_moving_between_plan_and_confirm_refuses_but_uncommitted_changes_do_not(self) -> None:
        self.repo()
        plan = self.plan()
        self.put(self.ana_dir, "a.txt", b"UNCOMMITTED\n")
        self.put(self.ana_dir, "new.txt", b"new\n")
        done = self.confirm(plan)
        self.assertEqual(plan["commit"], done["commit"], "a change to uncommitted files alone does not refuse")
        self.assert_clean(imported=True)

    def test_a_commit_made_after_the_plan_refuses_with_nothing_left_behind(self) -> None:
        self.repo()
        plan = self.plan()
        self.put(self.ana_dir, "b.txt", b"b\n")
        git(self.ana_dir, "add", "-A")
        self.commit(None, "after the plan")
        with self.assertRaisesRegex(fi.FolderChanged, r"folder changed since the plan.*commit its Git repository is on"):
            self.confirm(plan)
        self.assert_clean()
        self.assertFalse(self.managed().exists())
        self.assertEqual([], self.registrations)
        git(self.ana_dir, "checkout", "-q", "--detach", plan["commit"])
        self.assertEqual(plan["commit"], self.confirm(plan)["commit"], "back on the planned commit it imports")

    def test_a_plan_for_one_kind_of_folder_is_refused_when_the_folder_is_the_other_kind(self) -> None:
        self.repo()
        plan = self.plan()
        shutil.rmtree(self.ana_dir / ".git")
        with self.assertRaisesRegex(fi.FolderChanged, "no longer holds a Git repository"):
            self.confirm(plan)
        self.assert_clean()
        plain = self.plan()
        self.assertFalse(plain["git"])
        self.repo()
        with self.assertRaisesRegex(fi.FolderChanged, "now holds a Git repository"):
            self.confirm(plain)
        self.assert_clean()

    def test_a_later_import_fast_forwards_is_unchanged_when_head_is_unchanged_and_refuses_rewritten_history(self) -> None:
        first_head = self.repo()
        self.confirm(self.plan())
        managed = self.managed()
        self.put(self.ana_dir, "a.txt", b"two\n")
        git(self.ana_dir, "add", "-A")
        second_head = self.commit(None, "second")
        self.put(self.ana_dir, "a.txt", b"three\n")
        git(self.ana_dir, "add", "-A")
        third_head = self.commit(None, "third")
        later = self.plan(created_at=LATER)
        self.assertEqual((False, False, first_head, third_head), (later["first"], later["unchanged"], later["parent"], later["commit"]))
        self.assertEqual(first_head, git(managed, "rev-parse", "main").decode().strip(), "planning moved nothing")
        self.confirm(later)
        self.assertEqual(third_head, git(managed, "rev-parse", "main").decode().strip())
        self.assertEqual(second_head, git(managed, "rev-parse", "main~1").decode().strip(), "the person's own commits arrived, not rebuilt ones")
        self.assertEqual(b"three\n", (managed / "a.txt").read_bytes())
        self.assertEqual(b"", git(managed, "status", "--porcelain"))
        unchanged = self.plan(created_at=LATER)
        self.assertTrue(unchanged["unchanged"])
        self.assertTrue(self.confirm(unchanged)["unchanged"])
        self.assertEqual(2, len(self.db.query("SELECT * FROM audit_events WHERE event_type='FOLDER_IMPORTED'")))
        git(self.ana_dir, *IDENT, "commit", "-q", "--amend", "-m", "rewritten", "--date=2020-01-01T00:00:00")
        git(self.ana_dir, "reset", "-q", "--soft", first_head)
        git(self.ana_dir, *IDENT, "commit", "-q", "-m", "rewritten history", "--allow-empty")
        with self.assertRaisesRegex(fi.FolderImportError, r"does not contain what was imported.*Nothing was imported and nothing was changed.*switch the folder to a branch that contains commit " + third_head[:12] + r".*administrator"):
            self.plan(created_at=LATER)
        self.assertEqual(third_head, git(managed, "rev-parse", "main").decode().strip(), "main did not move")
        self.assert_clean(imported=True)

    def test_a_folder_switched_to_an_older_branch_is_refused_naming_the_commit_and_imports_again_when_switched_back(self) -> None:
        first = self.repo()
        git(self.ana_dir, "checkout", "-q", "-b", "older")
        git(self.ana_dir, "checkout", "-q", "-b", "feature")
        self.put(self.ana_dir, "a.txt", b"feature\n")
        git(self.ana_dir, "add", "-A")
        feature = self.commit(None, "feature work")
        self.confirm(self.plan())
        managed = self.managed()
        self.assertEqual(feature, git(managed, "rev-parse", "main").decode().strip())
        git(self.ana_dir, "checkout", "-q", "older")
        self.assertEqual(first, self.head())
        with self.assertRaisesRegex(fi.FolderImportError, rf"switch the folder to a branch that contains commit {feature[:12]}"):
            self.plan(created_at=LATER)
        self.assertEqual(feature, git(managed, "rev-parse", "main").decode().strip(), "main did not move")
        self.assert_clean(imported=True)
        git(self.ana_dir, "checkout", "-q", "feature")
        self.put(self.ana_dir, "a.txt", b"feature two\n")
        git(self.ana_dir, "add", "-A")
        newest = self.commit(None, "more feature work")
        self.confirm(self.plan(created_at=LATER))
        self.assertEqual(newest, git(managed, "rev-parse", "main").decode().strip())

    def test_committed_symbolic_links_are_named_and_stay_in_the_commit(self) -> None:
        self.repo(files={"a.txt": b"one\n"})
        (self.ana_dir / "link").symlink_to("a.txt")
        (self.ana_dir / "dir").mkdir()
        (self.ana_dir / "dir" / "deep").symlink_to("../a.txt")
        git(self.ana_dir, "add", "-A")
        self.commit(None, "links")
        plan = self.plan()
        self.assertEqual([{"name": "dir/deep", "reason": fi.LINK_REASON}, {"name": "link", "reason": fi.LINK_REASON}], plan["links_named"])
        self.assertEqual(0, plan["links_named_more"])
        self.confirm(plan)
        self.assertEqual({"a.txt", "link", "dir/deep"}, set(self.tree(self.managed())))

    def test_removing_dot_git_later_takes_the_no_git_route_and_starting_git_after_a_no_git_import_is_refused(self) -> None:
        self.repo()
        self.confirm(self.plan())
        shutil.rmtree(self.ana_dir / ".git")
        plain = self.plan(created_at=LATER)
        self.assertFalse(plain["git"])
        self.assertTrue(plain["unchanged"], "the files are the files of the commit that was imported")
        self.put(self.ana_dir, "extra.txt", b"extra\n")
        again = self.plan(created_at=LATER)
        self.assertEqual((False, False), (again["git"], again["unchanged"]))
        self.confirm(again)
        self.assertEqual("2", git(self.managed(), "rev-list", "--count", "main").decode().strip())
        git(self.ana_dir, "init", "-q", "-b", "main")
        git(self.ana_dir, "add", "-A")
        self.commit(None, "started later")
        main = git(self.managed(), "rev-parse", "main").decode().strip()
        with self.assertRaisesRegex(fi.FolderImportError, r"Git was started in the folder after a first import without it"):
            self.plan(created_at=LATER)
        self.assertEqual(main, git(self.managed(), "rev-parse", "main").decode().strip())
        self.assert_clean(imported=True)


if __name__ == "__main__":
    unittest.main()


class RefusalNextStepWords(unittest.TestCase):
    """Part 2 of the refusal wording: the source names the page control and a command, not the internal action id."""

    def test_source_names_the_page_control_and_the_diagnose_command_not_the_action_id(self) -> None:
        source = Path(fi.__file__).read_text(encoding="utf-8")
        self.assertNotIn("folder.restore, on step", source)
        self.assertIn('press \\"Put the folder back\\" or \\"Remove the bundle\\"', source)
        self.assertIn("Ask an administrator to look at it: running `forgecommand diagnose bundle --out diagnose-bundle.json`", source)
