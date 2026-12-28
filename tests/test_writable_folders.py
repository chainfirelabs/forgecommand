"""FC-37.13a: the administrator-set list of writable folders.

* The loader (``controller.json`` key ``writable_folders``): absent and empty mean none; every refusal names the key and the entry; the folder rules of the readable roots apply, plus no name starting with a dot
  and no overlap.
* The check (rule 2): an entry or below it, the entry names this account, the workstation may use any entry, an administrator is not exempt, no link, no dot name, a ``.git`` file refused and a ``.git`` directory
  allowed, and a path under another person's entry gets the words of a path under no entry.
* The read facts: an administrator and the workstation see every entry, a person only their own; unreadable is never guessed.
Nothing is written anywhere and no request changes.
"""
from __future__ import annotations

import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from forgecommand import capability_registry as registry
from forgecommand import config as config_module
from forgecommand.errors import ConfigurationError
from forgecommand.writable_folders import MAX_FOLDERS, WritableFolder, WritableFolderError, check, for_account, load
from tests import fast_fixtures
from tests.admin_world import AdminWorld

ANA, BOB = "ac-0123456789abcdef", "ac-fedcba9876543210"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Tree(unittest.TestCase):
    """A throwaway tree: ``ana`` (with ``sub``, a plain project and a Git repository), ``ana2``, ``bob``, ``elsewhere``, and the roots the loader protects."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        for name in ("ana/sub/deeper", "ana/plain", "ana/repo/.git", "ana2", "bob/work", "elsewhere", "controller", "workspace", "home", "dotted/.hidden"):
            (self.base / name).mkdir(parents=True)
        self.ana, self.ana2, self.bob = (str(self.base / name) for name in ("ana", "ana2", "bob"))

    def protected(self) -> list[tuple[str, str, bool]]:
        return [("the controller root", str(self.base / "controller"), True), ("the workspace root", str(self.base / "workspace"), True), ("the home folder", str(self.base / "home"), False)]

    def entries(self, value: object) -> tuple[WritableFolder, ...]:
        return load(value, protected=self.protected())

    def refused(self, value: object, *words: str) -> str:
        with self.assertRaises(WritableFolderError) as caught:
            self.entries(value)
        message = str(caught.exception)
        for word in ("writable_folders", *words):
            self.assertIn(word, message)
        return message


# ============================================================================================ the loader
class LoaderTests(Tree):
    def test_absent_and_empty_mean_none(self) -> None:
        self.assertEqual((), self.entries(None))
        self.assertEqual((), self.entries([]))

    def test_good_entries_are_kept_as_written_one_person_each_and_null_means_the_workstation(self) -> None:
        found = self.entries([{"path": self.ana, "account": ANA}, {"path": self.bob, "account": None}, {"path": self.ana2, "account": BOB}])
        self.assertEqual((WritableFolder(self.ana, ANA), WritableFolder(self.bob, None), WritableFolder(self.ana2, BOB)), found)
        self.assertEqual({"path": self.bob, "account": None}, found[1].to_fact())

    def test_a_sibling_with_a_shared_prefix_is_not_an_overlap(self) -> None:
        self.assertEqual(2, len(self.entries([{"path": self.ana, "account": ANA}, {"path": self.ana2, "account": BOB}])))

    def test_the_value_must_be_a_list_of_entries(self) -> None:
        self.refused({"path": self.ana, "account": ANA}, "must be a list")
        self.refused("ana", "must be a list")
        for bad in (self.ana, 5, None, ["path"]):
            self.refused([{"path": self.ana, "account": ANA}, bad], "writable_folders[1]", "must be an entry")

    def test_too_many_entries_stop_the_start(self) -> None:
        self.refused([{"path": self.ana, "account": ANA}] * (MAX_FOLDERS + 1), f"more than {MAX_FOLDERS}")

    def test_unknown_keys_and_missing_keys_are_refused_naming_the_entry(self) -> None:
        self.refused([{"path": self.ana, "account": ANA, "mode": "rw"}], "writable_folders[0]", "mode", "not a setting")
        self.refused([{"path": self.ana, "account": ANA, "Account": ANA}], "writable_folders[0]", "Account")
        self.refused([{"path": self.ana}], "writable_folders[0]", 'both "path" and "account"')
        self.refused([{"account": ANA}], "writable_folders[0]", 'both "path" and "account"')

    def test_an_account_must_be_text_or_null(self) -> None:
        for bad in (5, True, False, [], {}, "", "   ", "a" * 200, "bad\nid"):
            with self.subTest(account=bad):
                self.refused([{"path": self.ana, "account": bad}], "writable_folders[0]", "account")

    def test_a_path_must_be_a_plain_absolute_string(self) -> None:
        for bad in (None, 5, ["/srv/example/ana"], "", "  ", "ana", "~/ana", "/srv//example", self.ana + "/", self.ana + "/../ana", self.ana + "/./sub"):
            with self.subTest(path=bad):
                self.refused([{"path": bad, "account": ANA}], "writable_folders[0]")

    def test_the_filesystem_root_and_system_folders_are_refused(self) -> None:
        self.refused([{"path": "/", "account": ANA}], "filesystem root")
        for system in ("/etc", "/usr/share", "/var", "/proc"):
            with self.subTest(system=system):
                self.refused([{"path": system, "account": ANA}], "system directory")

    def test_the_controller_root_the_workspace_root_and_their_neighbours_are_refused_and_the_home_folder_only_as_itself_or_a_parent(self) -> None:
        self.refused([{"path": str(self.base / "controller"), "account": ANA}], "the controller root")
        self.refused([{"path": str(self.base / "controller" / "x"), "account": ANA}], "the controller root")
        self.refused([{"path": str(self.base / "workspace"), "account": ANA}], "the workspace root")
        (self.base / "workspace" / "inside").mkdir()
        self.refused([{"path": str(self.base / "workspace" / "inside"), "account": ANA}], "the workspace root")
        self.refused([{"path": str(self.base), "account": ANA}], "above or below", "the controller root")      # (a parent of a protected root)
        self.refused([{"path": str(self.base / "home"), "account": ANA}], "the home folder")
        (self.base / "home" / "ana").mkdir()
        self.assertEqual(1, len(self.entries([{"path": str(self.base / "home" / "ana"), "account": ANA}])))      # (below the home folder is allowed, as for the readable roots)

    def test_a_link_anywhere_in_the_path_is_refused(self) -> None:
        (self.base / "link").symlink_to(self.base / "ana")
        (self.base / "ana" / "inner").symlink_to(self.base / "ana" / "sub")
        self.refused([{"path": str(self.base / "link"), "account": ANA}], "writable_folders[0]", "symbolic link")
        self.refused([{"path": str(self.base / "link" / "sub"), "account": ANA}], "symbolic link")
        self.refused([{"path": str(self.base / "ana" / "inner"), "account": ANA}], "symbolic link")

    def test_a_name_that_starts_with_a_dot_is_refused_even_when_the_folder_exists(self) -> None:
        self.refused([{"path": str(self.base / "dotted" / ".hidden"), "account": ANA}], "writable_folders[0]", "starts with a dot (.hidden)")
        (self.base / ".top").mkdir()
        self.refused([{"path": str(self.base / ".top"), "account": ANA}], "starts with a dot (.top)")
        self.refused([{"path": str(self.base / "ana" / ".git"), "account": ANA}], "starts with a dot (.git)")

    def test_a_missing_directory_and_a_file_are_refused(self) -> None:
        self.refused([{"path": str(self.base / "nowhere"), "account": ANA}], "writable_folders[0]", "does not exist")
        (self.base / "afile").write_text("x", encoding="utf-8")
        self.refused([{"path": str(self.base / "afile"), "account": ANA}], "not a directory")

    def test_overlapping_entries_stop_the_start_whatever_their_order_or_account(self) -> None:
        below = str(self.base / "ana" / "sub")
        self.refused([{"path": self.ana, "account": ANA}, {"path": below, "account": BOB}], "writable_folders[1]", "above or below", self.ana)
        self.refused([{"path": below, "account": BOB}, {"path": self.ana, "account": ANA}], "writable_folders[1]", "above or below", below)
        self.refused([{"path": self.ana, "account": ANA}, {"path": self.ana, "account": ANA}], "writable_folders[1]", "listed twice")
        self.refused([{"path": self.ana, "account": ANA}, {"path": self.ana, "account": BOB}], "writable_folders[1]", "listed twice")
        self.refused([{"path": self.ana, "account": ANA}, {"path": self.bob, "account": BOB}, {"path": below, "account": None}], "writable_folders[2]", "above or below")

    def test_the_messages_say_what_to_do(self) -> None:
        message = self.refused([{"path": self.ana, "account": 5}])
        self.assertIn("forgecommand setup setting repair", message)

    def test_the_start_reads_the_key_and_turns_a_refusal_into_a_configuration_error(self) -> None:
        root = self.base / "controller"
        self.assertEqual((), config_module._writable_folders(root, None, None))
        self.assertEqual((), config_module._writable_folders(root, None, []))
        self.assertEqual((WritableFolder(self.ana, ANA),), config_module._writable_folders(root, None, [{"path": self.ana, "account": ANA}]))
        with self.assertRaises(ConfigurationError) as caught:
            config_module._writable_folders(root, None, [{"path": str(root / "inside"), "account": ANA}])
        self.assertIn("writable_folders[0]", str(caught.exception))
        with self.assertRaises(ConfigurationError) as caught:
            config_module._writable_folders(root, self.base / "workspace", [{"path": "/", "account": None}])
        self.assertIn("filesystem root", str(caught.exception))

    def test_the_controller_has_no_writable_folder_unless_the_file_names_one(self) -> None:
        self.assertEqual((), config_module.Settings.__dataclass_fields__["writable_folders"].default)


# ============================================================================================ the check
class CheckTests(Tree):
    def setUp(self) -> None:
        super().setUp()
        self.folders = self.entries([{"path": self.ana, "account": ANA}, {"path": self.bob, "account": BOB}, {"path": str(self.base / "elsewhere"), "account": None}])

    @staticmethod
    def person(account_id: str, role: str = "operator", state: str = "active") -> SimpleNamespace:
        return SimpleNamespace(is_local=False, account={"account_id": account_id, "role": role, "state": state})

    workstation = SimpleNamespace(is_local=True, account=None)

    def refused(self, path: object, viewer: object, *words: str) -> str:
        with self.assertRaises(WritableFolderError) as caught:
            check(path, self.folders, viewer)
        message = str(caught.exception)
        for word in words:
            self.assertIn(word, message)
        self.assertIn("Nothing was requested.", message)
        return message

    def test_the_entry_itself_and_a_folder_below_it_pass_with_the_identity_that_was_opened(self) -> None:
        for path in (self.ana, str(self.base / "ana" / "sub"), str(self.base / "ana" / "sub" / "deeper")):
            with self.subTest(path=path):
                entry, found = check(path, self.folders, self.person(ANA))
                self.assertEqual(WritableFolder(self.ana, ANA), entry)
                details = os.stat(path)
                self.assertEqual((path, self.ana, details.st_dev, details.st_ino), (found.path, found.root, found.dev, found.ino))

    def test_another_persons_entry_is_refused_and_so_is_one_beside_it(self) -> None:
        self.refused(self.bob, self.person(ANA), "not in a folder that has been set aside for you")
        self.refused(str(self.base / "bob" / "work"), self.person(ANA), "not in a folder")
        self.refused(self.ana, self.person(BOB), "not in a folder")

    def test_an_administrator_is_not_exempt(self) -> None:
        admin = self.person("ac-aaaaaaaaaaaaaaaa", role="admin")
        for path in (self.ana, self.bob, str(self.base / "bob" / "work"), str(self.base / "elsewhere")):
            with self.subTest(path=path):
                self.refused(path, admin, "not in a folder")
        entry, _found = check(self.bob, self.folders, self.person(BOB, role="admin"))      # (their own entry is theirs, as for anyone)
        self.assertEqual(BOB, entry.account)

    def test_the_workstation_may_use_any_entry(self) -> None:
        for path, owner in ((self.ana, ANA), (str(self.base / "bob" / "work"), BOB), (str(self.base / "elsewhere"), None)):
            with self.subTest(path=path):
                entry, _found = check(path, self.folders, self.workstation)
                self.assertEqual(owner, entry.account)
        self.refused(str(self.base / "ana2"), self.workstation, "not in a folder")      # (but only the folders on the list)

    def test_an_entry_for_the_workstation_only_is_refused_to_every_account(self) -> None:
        self.refused(str(self.base / "elsewhere"), self.person(ANA), "not in a folder")
        self.refused(str(self.base / "elsewhere"), self.person(ANA, role="admin"), "not in a folder")

    def test_a_person_without_an_account_and_a_disabled_account_use_nothing(self) -> None:
        self.refused(self.ana, SimpleNamespace(is_local=False, account=None), "not in a folder")
        self.refused(self.ana, SimpleNamespace(is_local=False, account={"account_id": ANA, "role": "operator", "state": "disabled"}), "cannot use this folder right now")

    def test_a_sibling_with_a_shared_prefix_is_not_inside_the_entry(self) -> None:
        self.refused(self.ana2, self.person(ANA), "not in a folder")
        self.assertEqual(self.ana2, str(self.base / "ana2"))

    def test_a_link_in_the_typed_path_is_refused(self) -> None:
        (self.base / "ana" / "linked").symlink_to(self.base / "ana" / "sub")
        (self.base / "ana" / "toother").symlink_to(self.base / "bob")
        self.refused(str(self.base / "ana" / "linked"), self.person(ANA), "symbolic link")
        self.refused(str(self.base / "ana" / "linked" / "deeper"), self.person(ANA), "symbolic link")
        self.refused(str(self.base / "ana" / "toother" / "work"), self.person(ANA), "symbolic link")

    def test_a_link_swapped_in_for_the_entry_refuses_every_path_under_it(self) -> None:
        moved = self.base / "ana-real"
        os.rename(self.ana, moved)
        (self.base / "ana").symlink_to(moved)
        self.refused(str(self.base / "ana" / "sub"), self.person(ANA), "symbolic link")

    def test_a_name_that_starts_with_a_dot_is_refused_anywhere_in_the_typed_path(self) -> None:
        (self.base / "ana" / ".config" / "x").mkdir(parents=True)
        self.refused(str(self.base / "ana" / ".config"), self.person(ANA), "starts with a dot (.config)")
        self.refused(str(self.base / "ana" / ".config" / "x"), self.person(ANA), "starts with a dot (.config)")
        self.refused(str(self.base / "ana" / "repo" / ".git"), self.person(ANA), "starts with a dot (.git)")
        self.refused(str(self.base / "ana" / ".config"), self.workstation, "starts with a dot")

    def test_a_git_file_at_the_typed_path_is_refused_and_a_git_directory_is_allowed(self) -> None:
        (self.base / "ana" / "worktree").mkdir()
        (self.base / "ana" / "worktree" / ".git").write_text("gitdir: /srv/example/elsewhere/.git/worktrees/w\n", encoding="utf-8")
        self.refused(str(self.base / "ana" / "worktree"), self.person(ANA), ".git file", "linked working copy")
        (self.base / "ana" / "linkgit").mkdir()
        (self.base / "ana" / "linkgit" / ".git").symlink_to(self.base / "ana" / "repo" / ".git")
        self.refused(str(self.base / "ana" / "linkgit"), self.person(ANA), ".git file")
        entry, _found = check(str(self.base / "ana" / "repo"), self.folders, self.person(ANA))      # (a .git directory: the later Git route's business)
        self.assertEqual(ANA, entry.account)
        check(str(self.base / "ana" / "plain"), self.folders, self.person(ANA))                       # (no .git at all)

    def test_a_folder_the_controller_cannot_look_inside_is_refused_in_plain_words(self) -> None:
        with mock.patch("forgecommand.writable_folders.os.lstat", side_effect=PermissionError(13, "Permission denied")):
            self.refused(str(self.base / "ana" / "plain"), self.person(ANA), "cannot be looked inside", "permissions")

    def test_the_entry_itself_may_hold_a_git_file_only_if_it_is_not_one(self) -> None:
        (self.base / "ana" / ".git").write_text("gitdir: x\n", encoding="utf-8")
        self.refused(self.ana, self.person(ANA), ".git file")

    def test_a_path_that_is_not_plain_or_is_missing_or_is_a_file_is_refused_with_its_own_words(self) -> None:
        for bad in (None, 5, "ana", self.ana + "/", self.ana + "/../ana", self.ana + "//sub"):
            with self.subTest(path=bad), self.assertRaises(WritableFolderError):
                check(bad, self.folders, self.person(ANA))
        self.refused(str(self.base / "ana" / "missing"), self.person(ANA), "does not exist")
        (self.base / "ana" / "afile").write_text("x", encoding="utf-8")
        self.refused(str(self.base / "ana" / "afile"), self.person(ANA), "not a directory")

    def test_a_path_under_someone_elses_entry_gets_the_same_words_as_a_path_on_no_entry(self) -> None:
        someone_elses = str(self.base / "bob" / "work")
        nobodys = str(self.base / "nowhere" / "work")
        first = self.refused(someone_elses, self.person(ANA))
        second = self.refused(nobodys, self.person(ANA))
        self.assertEqual(first.replace(someone_elses, "PATH"), second.replace(nobodys, "PATH"))
        third = self.refused(str(self.base / "bob"), self.person(ANA))             # (the entry itself, and an existing folder that is nobody's)
        self.assertEqual(first.replace(someone_elses, "PATH"), third.replace(str(self.base / "bob"), "PATH"))
        self.assertNotIn("bob", first.replace(someone_elses, ""))
        self.assertNotIn(BOB, first)
        with self.assertRaises(WritableFolderError) as caught:
            check(someone_elses, (), self.person(ANA))                                # (no list at all: the same words again)
        self.assertEqual(first, str(caught.exception))

    def test_the_words_say_what_failed_why_and_what_to_do(self) -> None:
        message = self.refused(str(self.base / "elsewhere" / "x"), self.person(ANA), "set aside for you", "administrator", "writable_folders in controller.json")
        self.assertNotIn("write", message.replace("writable_folders", "").replace("receive work", ""))      # (nothing here says writing is on offer)

    def test_the_entries_of_one_account(self) -> None:
        self.assertEqual((WritableFolder(self.ana, ANA),), for_account(self.folders, ANA))
        self.assertEqual((), for_account(self.folders, "ac-0000000000000000"))
        self.assertEqual((), for_account(self.folders, None))

    def test_checking_writes_nothing_into_the_folder(self) -> None:
        before = sorted(str(path.relative_to(self.base)) for path in self.base.rglob("*"))
        check(self.ana, self.folders, self.person(ANA))
        check(str(self.base / "ana" / "repo"), self.folders, self.person(ANA))
        self.assertEqual(before, sorted(str(path.relative_to(self.base)) for path in self.base.rglob("*")))

    def test_the_source_names_no_provider_or_model(self) -> None:
        import re
        from forgecommand import writable_folders
        source = Path(writable_folders.__file__).read_text(encoding="utf-8").lower()
        self.assertIsNone(re.search(r"opus|sonnet|haiku|claude|gemini|openai|codex|anthropic", source))


# ============================================================================================ the read facts
class FactsTests(unittest.TestCase):
    ENTRIES = (WritableFolder("/srv/example/ana", ANA), WritableFolder("/srv/example/bob", BOB), WritableFolder("/srv/example/ws", None))

    def facts(self, *, show_all: bool, account: str | None = None, entries: object = ENTRIES, local: bool = False) -> dict:
        found = registry.build(record=lambda: None, loaded=lambda: SimpleNamespace(loaded={}), route_configured=lambda: False, can_read=None, show_kinds=show_all,
                               writable_folders=(lambda: entries) if entries is not None else None, writable_account=account, writable_local=local)
        return found["writable_folders"]

    def test_an_administrator_and_the_workstation_see_every_entry_with_its_account(self) -> None:
        shown = self.facts(show_all=True, account=ANA)
        self.assertEqual({"available": True, "read_only": True, "folders_configured": 3, "folders": [{"path": item.path, "account": item.account, "mine": item.account == ANA} for item in self.ENTRIES]}, shown)

    def test_an_administrator_with_no_entry_of_their_own_has_none_marked_mine_and_the_workstation_has_all(self) -> None:
        self.assertEqual([False, False, False], [item["mine"] for item in self.facts(show_all=True, account="ac-0000000000000000")["folders"]])
        self.assertEqual([False, False, False], [item["mine"] for item in self.facts(show_all=True, account=None)["folders"]])
        self.assertEqual([True, True, True], [item["mine"] for item in self.facts(show_all=True, local=True)["folders"]])

    def test_a_person_sees_the_count_and_paths_of_only_their_own_entries(self) -> None:
        shown = self.facts(show_all=False, account=ANA)
        self.assertEqual({"available": True, "read_only": True, "folders_configured": 1, "folders": [{"path": "/srv/example/ana"}]}, shown)
        for other in ("/srv/example/bob", "/srv/example/ws", BOB):
            self.assertNotIn(other, str(shown))

    def test_a_person_with_no_entry_or_no_account_sees_none_and_the_reason(self) -> None:
        for account in ("ac-0000000000000000", None):
            with self.subTest(account=account):
                shown = self.facts(show_all=False, account=account)
                self.assertEqual((False, 0, []), (shown["available"], shown["folders_configured"], shown["folders"]))
                self.assertIn("set aside for you", shown["reason"])
                self.assertNotIn("/srv/example", str(shown))

    def test_an_empty_list_says_none_are_allowed_and_where_it_is_set(self) -> None:
        shown = self.facts(show_all=True, entries=())
        self.assertEqual((False, True, 0, []), (shown["available"], shown["read_only"], shown["folders_configured"], shown["folders"]))
        self.assertIn("writable_folders is empty", shown["reason"])
        self.assertIn("on the host", shown["reason"])

    def test_an_unreadable_source_is_unavailable_never_a_guess(self) -> None:
        self.assertEqual({"available": False, "reason": registry.UNREADABLE_WORDS}, self.facts(show_all=True, entries=None))

        def broken() -> tuple:
            raise RuntimeError("the settings cannot be read")
        found = registry.build(record=lambda: None, loaded=lambda: SimpleNamespace(loaded={}), route_configured=lambda: False, can_read=None, show_kinds=True, writable_folders=broken)
        self.assertEqual({"available": False, "reason": registry.UNREADABLE_WORDS}, found["writable_folders"])
        self.assertTrue(found["attachments"]["available"])      # (only its own section is affected)


class RouteFactsTests(AdminWorld):
    """The same facts through the real route, with real accounts: who is an administrator comes from the account, not from the list."""

    def setUp(self) -> None:
        super().setUp()
        self.alex, self.team = self.account_id("Alex"), self.account_id("team-reviewer")
        self.controller.settings = replace(self.controller.settings, writable_folders=(WritableFolder("/srv/example/alex", self.alex), WritableFolder("/srv/example/team", self.team),
                                                                                       WritableFolder("/srv/example/ws", None)))

    def deployment(self, device: str) -> dict:
        status, _headers, body = self.get("/api/v1/capabilities/deployment", self.people[device])
        self.assertEqual(200, status, body)
        return body["writable_folders"]

    def test_an_administrators_device_sees_every_entry_and_an_operators_device_only_its_own(self) -> None:
        admin = self.deployment("alex-phone")
        self.assertEqual(3, admin["folders_configured"])
        self.assertEqual({self.alex, self.team, None}, {item["account"] for item in admin["folders"]})
        self.assertEqual({"/srv/example/alex"}, {item["path"] for item in admin["folders"] if item["mine"]})
        operator = self.deployment("team-phone")
        self.assertEqual({"available": True, "read_only": True, "folders_configured": 1, "folders": [{"path": "/srv/example/team"}]}, operator)

    def test_a_device_with_no_account_sees_none_and_the_workstation_sees_all(self) -> None:
        stray = self.deployment("stray-phone")
        self.assertEqual((0, []), (stray["folders_configured"], stray["folders"]))
        body = self.service.capabilities_deployment(self.local)["writable_folders"]
        self.assertEqual(3, body["folders_configured"])

    def test_a_list_that_cannot_be_read_is_unavailable_in_the_answer(self) -> None:
        from unittest.mock import patch
        with patch("forgecommand.intents.IntentService._writable_folders", side_effect=RuntimeError("no")):
            body = self.service.capabilities_deployment(self.local)
        self.assertEqual({"available": False, "reason": registry.UNREADABLE_WORDS}, body["writable_folders"])
        self.assertTrue(body["attachments"]["available"])

    def test_the_admin_page_data_carries_the_list_with_the_names_of_the_accounts(self) -> None:
        shown = self.service.admin_overview(self.local)["writable_folders"]
        self.assertTrue(shown["readable"])
        self.assertEqual([("/srv/example/alex", self.alex, "Alex"), ("/srv/example/team", self.team, "team-reviewer"), ("/srv/example/ws", None, None)],
                         [(item["path"], item["account_id"], item["account"]) for item in shown["folders"]])

    def test_the_admin_page_data_says_unreadable_when_the_list_cannot_be_read(self) -> None:
        from unittest.mock import patch
        with patch("forgecommand.intents.IntentService._writable_folders", side_effect=RuntimeError("no")):
            shown = self.service.admin_overview(self.local)["writable_folders"]
        self.assertEqual({"readable": False, "folders": []}, shown)

    def test_a_real_administrator_is_refused_on_another_persons_entry_and_the_workstation_is_not(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw).resolve()
            (base / "team").mkdir()
            (base / "alex").mkdir()
            folders = (WritableFolder(str(base / "alex"), self.alex), WritableFolder(str(base / "team"), self.team))
            admin = self.service.viewer(self.principal("alex-phone"))
            operator = self.service.viewer(self.principal("team-phone"))
            workstation = self.service.viewer(self.local)
            self.assertTrue(admin.admin)
            with self.assertRaisesRegex(WritableFolderError, "not in a folder that has been set aside for you"):
                check(str(base / "team"), folders, admin)
            self.assertEqual(self.team, check(str(base / "team"), folders, operator)[0].account)
            self.assertEqual(self.alex, check(str(base / "alex"), folders, admin)[0].account)
            self.assertEqual(self.team, check(str(base / "team"), folders, workstation)[0].account)
            with self.assertRaises(WritableFolderError):
                check(str(base / "alex"), folders, operator)


if __name__ == "__main__":
    unittest.main()
