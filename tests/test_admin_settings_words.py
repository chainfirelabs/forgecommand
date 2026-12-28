"""RC-ADMIN-SETTINGS-WORDS (issues 180 and 181): the folder refusals name settings by the names the Admin page shows, are made at the preview, and say the way out; temporary folders, no network, no live controller."""
from __future__ import annotations

import unittest

from forgecommand import setup_setting
from tests.test_fc_nofile_nf3b_setting import Folders


class FolderRefusals(Folders):
    def message(self, result: dict) -> str:
        return str(result["error"]["message"])

    def test_a_folder_for_new_projects_inside_a_read_folder_is_refused_in_page_words(self) -> None:
        body = self.body()
        body["directory_grant_roots"] = [str(self.base)]
        self.write(body)
        result = self.refused("FOLDER", "workspace_root", "--set", str(self.one))
        words = self.message(result)
        self.assertIn(f"The folder for new projects cannot be inside a folder agents may read ({self.base}), or agents could read other projects.", words)
        self.assertIn(f"Choose a folder outside it, or first remove {self.base} from Folders agents may read.", words)
        for raw in ("directory_grant_roots", "workspace_root", "does not load", "controller config", "[0]"):
            self.assertNotIn(raw, words)

    def test_a_folder_for_new_projects_around_or_equal_to_a_read_folder_is_refused(self) -> None:
        body = self.body()
        body["directory_grant_roots"] = [str(self.one)]
        self.write(body)
        around = self.message(self.refused("FOLDER", "workspace_root", "--set", str(self.base)))
        self.assertIn("cannot contain a folder agents may read", around)
        same = self.message(self.refused("FOLDER", "workspace_root", "--set", str(self.one)))
        self.assertIn("cannot be a folder agents may read", same)

    def test_a_read_folder_that_holds_the_folder_for_new_projects_gets_the_mirror_sentence(self) -> None:
        body = self.body()
        body["workspace_root"] = str(self.one)
        self.write(body)
        words = self.message(self.refused("FOLDER", "directory_grant_roots", "--add", str(self.base)))
        self.assertIn(f"A folder agents may read ({self.base}) cannot contain the folder for new projects ({self.one}), or agents could read other projects.", words)
        self.assertIn("Choose a folder outside it, or first change Folder for new projects.", words)
        for raw in ("directory_grant_roots", "workspace_root", "does not load"):
            self.assertNotIn(raw, words)

    def test_the_other_folder_lists_are_refused_in_the_same_way(self) -> None:
        body = self.body()
        body["workspace_root"] = str(self.one)
        self.write(body)
        words = self.message(self.refused("FOLDER", "writable_folders", "--add", str(self.base), "--account", "acct-1"))
        self.assertIn("A folder for receiving work", words)
        self.assertIn("the folder for new projects", words)
        self.assertNotIn("writable_folders", words)

    def test_an_unrelated_folder_is_still_accepted(self) -> None:
        body = self.body()
        body["directory_grant_roots"] = [str(self.one)]
        self.write(body)
        self.plan("workspace_root", "--set", str(self.base / "projects"))
        self.plan("directory_grant_roots", "--add", str(self.two))


class PageNames(unittest.TestCase):
    def test_a_refusal_swaps_config_keys_for_the_page_names(self) -> None:
        text = setup_setting.page_words("controller config directory_grant_roots[0] (/srv/example/shared) is the workspace root; workspace_root and slots stay")
        self.assertEqual("Folders agents may read, entry 1 (/srv/example/shared) is the workspace root; Folder for new projects and slots stay", text)


if __name__ == "__main__":
    unittest.main()
