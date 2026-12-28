"""RC-ADD-PROJECT-ONE-STEP-2: the Add a project sheet reads the plan with setup=empty-commit, shows "Set it up for me" on, and sends the cloud choice with the add.

The page is plain text here: these tests read dashboard.js and dashboard.html and check the wiring.  No network, no controller.
"""
from __future__ import annotations

import unittest
from pathlib import Path

TEMPLATES = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates"
JS = (TEMPLATES / "dashboard.js").read_text()
HTML = (TEMPLATES / "dashboard.html").read_text()


def body(start: str, end: str) -> str:
    return JS[JS.index(start):JS.index(end, JS.index(start))]


class SetupOffer(unittest.TestCase):
    def test_the_plan_is_read_with_setup_and_the_offer_is_shown_on(self) -> None:
        show = body("async function showAddPlan", "function confirmAddProject")
        self.assertIn("&setup=empty-commit", show)
        self.assertIn("body.plan.setup", show)
        offer = body("function renderSetupOffer", "function addError")
        self.assertIn("box.checked=true", offer)
        self.assertIn("' Set it up for me'", offer)
        self.assertIn("setup.words", offer)
        self.assertIn("setup.commands", offer)
        self.assertNotIn("innerHTML", offer)

    def test_one_confirm_sends_the_setup_and_turning_it_off_sends_nothing(self) -> None:
        confirm = body("function confirmAddProject", "function addCloudOffer")
        self.assertIn("params.setup='empty-commit'", confirm)
        self.assertIn("readWith.setup='empty-commit'", confirm)
        off = confirm.index("!ADD.setup.checked")
        self.assertLess(off, confirm.index("openSheet("), "the off choice returns before any sheet or intent")
        self.assertIn("run the commands shown above", confirm)

    def test_a_picked_or_typed_folder_and_a_new_name_are_in_the_sheet(self) -> None:
        self.assertIn('list="add-project-folders"', HTML)
        self.assertIn('id="add-project-folders"', HTML)
        self.assertIn("A name that does not exist yet is made as a new folder", HTML)
        self.assertIn("folderEntries().forEach", body("function openAddProject", "function closeAddProject"))
        self.assertIn("creates_folder", JS)


class CloudChoice(unittest.TestCase):
    def test_the_old_tick_and_second_sheet_are_gone(self) -> None:
        self.assertNotIn("let me allow cloud connections", JS)
        self.assertNotIn("projectCloud({repository_id:id},true,trigger)", JS)
        self.assertIn("Use cloud access for this project", body("function addCloudOffer", "async function reloadRepositories"))

    def test_a_person_with_cloud_grant_has_the_grant_sent_after_the_add_with_the_admin_intent(self) -> None:
        grant = body("async function grantCloudAfterAdd", "$('add-project-open')")
        self.assertIn("type=cloud.grant&target=cloud", grant)
        self.assertIn("buildEnvelope('cloud.grant','cloud',params,body.precondition_digest,randomKey())", grant)
        self.assertNotIn("openSheet", grant)
        after = body("async function afterProjectAdded", "async function grantCloudAfterAdd")
        self.assertIn("allowed('cloud.grant')", after)
        self.assertIn("grantCloudAfterAdd(id)", after)
        self.assertIn("Cloud access is on for it.", grant)

    def test_a_refused_or_blocked_grant_leaves_the_project_local_and_says_so(self) -> None:
        grant = body("async function grantCloudAfterAdd", "$('add-project-open')")
        self.assertIn("preview.blocked||preview.needs_step_up", grant)
        self.assertEqual(3, grant.count("Cloud access is still off"))

    def test_a_member_sends_the_wish_and_is_told_what_happens(self) -> None:
        confirm = body("function confirmAddProject", "function addCloudOffer")
        self.assertIn("if(offerCloud&&!allowed('cloud.grant'))params.cloud_wish=true", confirm)
        after = body("async function afterProjectAdded", "async function grantCloudAfterAdd")
        self.assertIn("An administrator was told you asked for cloud access; the project works on this machine now.", after)      # ECO-D-616 option 1: the controller files the Admin notice
        self.assertNotIn("grantCloudAfterAdd", after[:after.index("if(!allowed('cloud.grant'))")])


if __name__ == "__main__":
    unittest.main()
