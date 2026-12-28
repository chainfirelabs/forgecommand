"""RC-S8: a folder copy on the Connected machines card says what the machine's last report shows, and a machine contacted 1 second ago reads "1 second ago".

The controller passes ``present`` (only a real boolean) and ``reported_state`` (only live, held or removing) for each copy.  The card shows one quiet line for a held copy the
machine's report still lists.  Without node the scenarios skip.  Neutral names only.
"""
from __future__ import annotations

import unittest
from unittest import mock

from forgecommand import folder_snapshot
from forgecommand.enrollment import contact_words
from tests import fast_fixtures
from tests.test_admin_pages import run_node
from tests.test_fleet_skills_warning import WARNING_NODE
from tests.test_rc_f2b_card import HELD_JOB, LIVE_JOB, CardWorld


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


STILL_LISTED = "The machine has reported holding this copy, so it may still be there. Remove copy is the step to take."
REMOVING = "The machine has reported that it is removing this copy."


class ControllerSideTests(CardWorld):
    def card_with(self, **extra: object) -> dict:
        real = folder_snapshot.copies_for

        def patched(connection, machine_id):
            return [{**item, **extra} for item in real(connection, machine_id)]
        with mock.patch.object(folder_snapshot, "copies_for", patched):
            return self.copies()

    def test_a_boolean_present_and_a_known_reported_state_are_passed(self) -> None:
        found = self.card_with(present=True, reported_state="held")
        self.assertIs(True, found[HELD_JOB]["present"])
        self.assertEqual("held", found[HELD_JOB]["reported_state"])
        found = self.card_with(present=False, reported_state="removing")
        self.assertIs(False, found[LIVE_JOB]["present"])
        self.assertEqual("removing", found[LIVE_JOB]["reported_state"])

    def test_wrong_types_and_unknown_states_are_left_out(self) -> None:
        for value in (1, "yes", None, 0, [True]):
            found = self.card_with(present=value, reported_state="<b>odd</b>")
            for item in found.values():
                self.assertNotIn("present", item)
                self.assertNotIn("reported_state", item)
        found = self.card_with(reported_state=5)
        self.assertNotIn("reported_state", found[HELD_JOB])


class CardLineTests(unittest.TestCase):
    def text(self, copy: str) -> str:
        seen = run_node(self, WARNING_NODE + "(async()=>{const out={};\n" + """
          const machine=Object.assign({},APPROVED[0],{trust_zone:'managed',reports_skills:true,reports_folders:true,skills_flagged:false,
            folder_copies:{snapshot_storage:'disk',copies:[Object.assign({grant_name:'Reference data',files:2,bytes:10,storage:'disk',storage_expected:'disk'},""" + copy + """)]}});
          boot(ROUTES(PAGE(MACH({},[machine]),EXAMPLE_ON)));await sleep(150);
          out.text=blockOf(E('machines'),'example-machine-2 · approved').textContent;
          console.log(JSON.stringify(out));process.exit(0);})();""", "admin.js")
        return seen["text"]

    def test_a_held_copy_the_machine_still_lists_says_so(self) -> None:
        self.assertIn(STILL_LISTED, self.text("{state:'UNCONFIRMED',held:true,present:true,can_remove:true,can_write_off:true}"))

    def test_a_held_copy_not_listed_says_nothing_extra(self) -> None:
        self.assertNotIn(STILL_LISTED, self.text("{state:'UNCONFIRMED',held:true,present:false,can_remove:true,can_write_off:true}"))

    def test_a_held_copy_with_no_or_odd_present_says_nothing_extra(self) -> None:
        for value in ("{}", "{present:'true'}", "{present:1}", "{present:null}", "{present:'<b>x</b>'}"):
            self.assertNotIn(STILL_LISTED, self.text("Object.assign({state:'UNCONFIRMED',held:true,can_remove:true,can_write_off:true}," + value + ")"))

    def test_a_sent_copy_never_gets_the_held_line(self) -> None:
        self.assertNotIn(STILL_LISTED, self.text("{state:'SENT',held:false,present:true,reported_state:'live'}"))

    def test_a_sent_copy_the_machine_is_removing_says_so(self) -> None:
        self.assertIn(REMOVING, self.text("{state:'SENT',held:false,present:true,reported_state:'removing'}"))
        self.assertNotIn(REMOVING, self.text("{state:'SENT',held:false,present:true,reported_state:'<b>removing</b>'}"))


class SecondTests(unittest.TestCase):
    def test_one_second_is_singular(self) -> None:
        self.assertEqual("1 second ago", contact_words(1))
        self.assertEqual("1 second ago", contact_words(1.9))

    def test_the_other_seconds_are_unchanged(self) -> None:
        self.assertEqual("0 seconds ago", contact_words(0))
        self.assertEqual("2 seconds ago", contact_words(2))
        self.assertEqual("89 seconds ago", contact_words(89))
        self.assertEqual("never", contact_words(None))


if __name__ == "__main__":
    unittest.main()
