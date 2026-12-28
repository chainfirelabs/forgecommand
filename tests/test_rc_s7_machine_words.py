"""RC-S7: each machine block on the Connected machines card says only what applies to that machine.

The controller sends, for each machine, whether its worker reports skills and folders and whether skill steps are kept off it.  The card reads those and its trust zone.  An older
controller payload without them gets the RC-S6 words.  Without node the scenarios skip.
"""
from __future__ import annotations

import unittest

from tests import fast_fixtures
from tests.test_admin_pages import run_node
from tests.test_fleet_skills_warning import WARNING_NODE


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SKILLS_OK = "Gets skill text for steps with skills."
SKILLS_FLAGGED = "Flagged after two skill mismatches in a row, so it gets no skill text until the flag is cleared (run forgecommand machines clear-skills-flag). A step with a skill waits for or runs on the controller machine."
SKILLS_UNMANAGED = "Not marked managed, so a step with a skill waits for or runs on the controller machine."
SKILLS_NOT_REPORTING = "Its worker does not report skills (update the worker), so a step with a skill waits for or runs on the controller machine."
TOOLS = "Tool connections: They stay on the controller machine, and a step that needs one waits for it."
FOLDERS_OK = ("Shared folders: They reach it as a read-only copy when the folder allows remote use. Otherwise a step that needs one waits for the controller machine, "
              "and stops before it starts if the controller machine cannot take it.")
FOLDERS_NO = ("Shared folders: They do not reach it (it is not managed, or its worker does not report folders). A step that needs one waits for the controller machine, "
              "and stops before it starts if the controller machine cannot take it.")
WAIT_WORDS = ("This step uses a shared folder, and either the folder is not allowed for remote use or no machine that can take a copy is free, "
              "so it waits for this machine's capacity instead of going to another machine.")
OLD = ("A machine an administrator marked managed gets skill text once its worker reports skills (a cluster once its image has reported them). A machine not marked managed, "
       "an older worker that does not report skills (update the worker to a build that reports skills) and a machine flagged after two skill mismatches in a row get none, "
       "so a step with a skill waits for or runs on the controller machine. Tool connections stay on the controller machine, and a step that needs one waits for it. "
       "Shared folders reach a managed machine that reports folders as a read-only copy when the folder allows remote use. Otherwise a step that needs one waits for the controller machine, "
       "and stops before it starts if the controller machine cannot take it.")


class MachineWordsTests(unittest.TestCase):
    def card(self, fields: str) -> str:
        seen = run_node(self, WARNING_NODE + "(async()=>{const out={};\n" + """
          const machine=Object.assign({},APPROVED[0],""" + fields + """);
          boot(ROUTES(PAGE(MACH({},[machine]),EXAMPLE_ON)));await sleep(150);
          out.text=blockOf(E('machines'),'example-machine-2 · approved').textContent;
          console.log(JSON.stringify(out));process.exit(0);})();""", "admin.js")
        return seen["text"]

    def test_managed_and_reporting_skills(self) -> None:
        text = self.card("{trust_zone:'managed',reports_skills:true,reports_folders:false,skills_flagged:false}")
        self.assertIn(SKILLS_OK, text)
        self.assertIn(TOOLS, text)
        self.assertIn("Skills on now: Example skill, Second skill.", text)
        self.assertNotIn(OLD, text)
        self.assertNotIn(SKILLS_UNMANAGED, text)

    def test_flagged(self) -> None:
        text = self.card("{trust_zone:'managed',reports_skills:true,reports_folders:false,skills_flagged:true}")
        self.assertIn(SKILLS_FLAGGED, text)
        self.assertNotIn(SKILLS_OK, text)

    def test_not_managed(self) -> None:
        text = self.card("{trust_zone:'restricted',reports_skills:true,reports_folders:true,skills_flagged:false}")
        self.assertIn(SKILLS_UNMANAGED, text)
        self.assertIn(FOLDERS_NO, text)
        self.assertNotIn(SKILLS_OK, text)

    def test_not_reporting_skills(self) -> None:
        text = self.card("{trust_zone:'managed',reports_skills:false,reports_folders:false,skills_flagged:false}")
        self.assertIn(SKILLS_NOT_REPORTING, text)
        self.assertNotIn(SKILLS_OK, text)

    def test_folders_reported(self) -> None:
        text = self.card("{trust_zone:'managed',reports_skills:true,reports_folders:true,skills_flagged:false}")
        self.assertIn(FOLDERS_OK, text)
        self.assertNotIn(FOLDERS_NO, text)

    def test_folders_not_reported(self) -> None:
        text = self.card("{trust_zone:'managed',reports_skills:true,reports_folders:false,skills_flagged:false}")
        self.assertIn(FOLDERS_NO, text)
        self.assertNotIn(FOLDERS_OK, text)

    def test_an_older_payload_gets_the_old_words(self) -> None:
        text = self.card("{}")
        self.assertIn(OLD, text)
        self.assertNotIn(SKILLS_OK, text)

    def test_worker_text_is_shown_as_text_only(self) -> None:
        text = self.card("{trust_zone:'managed',reports_skills:'<b>x</b>',reports_folders:true,skills_flagged:false}")
        self.assertIn(OLD, text)

    def test_each_part_has_its_own_label(self) -> None:
        text = self.card("{trust_zone:'managed',reports_skills:true,reports_folders:true,skills_flagged:false}")
        self.assertIn("Skills: " + SKILLS_OK, text)
        self.assertIn("Tool connections: They stay", text)
        self.assertIn("Shared folders: They reach", text)

    def copies(self, storage: str, expected: str, snapshot: str) -> str:
        return self.card("{trust_zone:'managed',reports_skills:true,reports_folders:true,skills_flagged:false,folder_copies:{snapshot_storage:'" + snapshot
                         + "',copies:[{grant_name:'Reference data',files:2,bytes:10,storage:'" + storage + "',storage_expected:'" + expected + "',state:'SENT'}]}}")

    def test_copy_storage_reads_on_disk_and_in_memory(self) -> None:
        text = self.copies("disk", "disk", "disk")
        self.assertIn("kept on disk", text)
        self.assertNotIn("kept in disk", text)
        text = self.copies("memory", "memory", "memory")
        self.assertIn("kept in memory", text)

    def test_copy_storage_mismatch_says_both_sides_the_same_way(self) -> None:
        text = self.copies("disk", "memory", "other")
        self.assertIn("kept on disk (the controller expected it kept in memory)", text)
        self.assertIn("New folder copies on this machine are kept in other.", text)
        self.assertIn("New folder copies on this machine are kept in other.", self.copies("x", "x", "other"))
        self.assertIn("New folder copies on this machine are kept on disk.", self.copies("disk", "disk", "disk"))

    def test_the_wait_words_say_why_the_step_waits(self) -> None:
        from forgecommand import dispatch
        self.assertEqual(WAIT_WORDS, dispatch.FOLDER_WAIT_WORDS)


if __name__ == "__main__":
    unittest.main()
