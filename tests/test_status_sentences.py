"""Row 121: sentences on the Status page about a failed read, the job lists, qualifying a model and the requalify progress are true.

The served page and its real scripts run on the small DOM of ``tests/modal_world.py``.
"""
from __future__ import annotations

import json
import unittest

from forgecommand.connections import LIST_END
from tests import fast_fixtures
from tests.modal_world import run_scenario
from tests.test_modal_sheets import STATUS


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def entry(connection_id: str, kind: str) -> dict:
    return {"position": 1, "connection_id": connection_id, "label": connection_id, "kind": kind, "cloud": True, "state": "NOT_QUALIFIED", "usable": False, "in_use": False,
            "expires_at": None, "days_left": None, "words": "not qualified"}


JOB_LISTS = {"jobs": {"readable": True, "cloud_state": "on", "settings_version": 1, "max_entries": 3, "connections": [{"id": "tool-one", "label": "Tool one"}],
                      "jobs": [{"job": "approval_recommender", "title": "Approval advice", "does": "advise", "list_words": "two entries", "assigned": True, "in_use": None, "usable": False,
                                "work_waiting": False, "entries": [entry("tool-one", "tool-kind"), entry("hosted-one", "hosted-api")]}],
                      "running": [], "last": []}}
ACTIVE_JOB = {"eligibility": {"code": "NONE", "eligible": False, "reason": "A requalification is running.", "steps": []},
              "job": {"active": True, "state": "RUNNING", "state_words": "Running", "fleet_id": "fleet-example", "created_at": "2026-10-26T09:00:00+00:00", "elapsed_seconds": 5,
                      "message": "Working.", "endpoints": []}}


class StatusSentences(unittest.TestCase):
    def open(self, body: str, *, routes: str = "") -> dict:
        boot = "boot(['shell.js','sidebar.js','fleet.js','status.js']);"
        self.assertEqual(1, STATUS.count(boot))
        wrapped = ("const before=ROUTES;ROUTES=(url,method,payload)=>{" + routes +
                   "if(url.startsWith('/api/v1/fleet?'))return [200,{data:{activation_head:null,activation_heads:[],qualifications:[]},meta:{}}];"      # (the snapshot is read after the Fleet)
                   "return before(url,method,payload);};\n")
        return run_scenario(self, "status.html", "/status", STATUS.replace(boot, wrapped + boot) + body)

    def snapshot_failure(self, answer: str) -> str:
        seen = self.open("out.notice=select($('unavailable'),'p')[0].textContent;out.shown=!$('unavailable').hidden;",
                         routes="if(url.startsWith('/api/v1/dashboard'))" + answer + ";")
        self.assertTrue(seen["shown"])
        return seen["notice"]

    def test_an_error_answer_is_not_called_no_answer(self) -> None:
        for status in (500, 503):
            with self.subTest(status=status):
                notice = self.snapshot_failure("return [" + str(status) + ",{error:'unavailable'}]")
                self.assertNotIn("did not answer", notice)
                self.assertNotIn("may be stopped", notice)
                self.assertIn("answered with an error (status " + str(status) + ")", notice)
                self.assertIn("No snapshot is displayed.", notice)

    def test_a_failed_snapshot_read_is_said_in_the_exact_counts_card(self) -> None:
        seen = self.open("out.counts=$('counts').textContent;out.meta=$('snapshot-meta').textContent;",
                         routes="if(url.startsWith('/api/v1/dashboard'))return [500,{error:'unavailable'}];")
        self.assertNotIn("Not loaded", seen["counts"])
        self.assertIn("could not be loaded", seen["counts"])
        self.assertIn("Select Refresh to try again.", seen["counts"])
        self.assertNotIn("Open this card to load it", seen["meta"])

    def test_no_answer_keeps_its_words(self) -> None:
        notice = self.snapshot_failure("throw new TypeError('network')")
        self.assertIn("The controller did not answer. It may be stopped or the network may be down.", notice)

    def qualify_menu(self, send: str) -> dict:
        return self.open(r"""
const open=select(doc.body,'[data-qualify-for]')[0];open.click();await sleep(100);
btn(doc.body,'Qualify selected').click();await sleep(200);
const sheet=select(doc.body,'.qualify-sheet')[0];out.sheet=sheet.textContent;
""" + send, routes="if(method==='POST'&&url.startsWith('/api/v1/intents'))" + "{if(globalThis.DOWN)throw new TypeError('network');return [200,{outcome:'SUCCEEDED',result:{}}];}")

    def test_the_menu_sheet_names_the_card_and_both_ways_in(self) -> None:
        seen = self.qualify_menu("btn(select(doc.body,'.qualify-sheet')[0],'A change')")
        self.assertNotIn("Jobs panel", seen["sheet"])
        self.assertIn('under "Jobs and their model lists"', seen["sheet"])
        self.assertIn("the stored key for a hosted API", seen["sheet"])
        self.assertIn("the signed-in account for an agent command-line tool", seen["sheet"])

    def test_the_notes_after_sending_name_the_card(self) -> None:
        send = "const confirm=select(sheet,'button')[0];confirm.click();await sleep(300);"
        sent = self.qualify_menu(send + "out.after=doc.body.textContent;")["after"]
        self.assertIn('The results appear under "Jobs and their model lists" in a few minutes.', sent)
        self.assertNotIn("in the Jobs panel", sent)
        lost = self.qualify_menu("globalThis.DOWN=true;" + send + "out.after=sheet.textContent;")["after"]
        self.assertIn('Cancel and check "Jobs and their model lists" before trying again.', lost)

    def job_card(self, body: str) -> dict:
        return self.open(body, routes="if(url.startsWith('/api/v1/job-lists'))return [200," + json.dumps(JOB_LISTS) + "];")

    def test_each_kind_of_model_is_qualified_in_its_own_words(self) -> None:
        for connection_id, words, other in (("tool-one", "This asks the tool a few synthetic questions using the account it is signed in with.", "stored key"),
                                            ("hosted-one", "This asks the hosted API a few synthetic questions using its stored key.", "signed in")):
            with self.subTest(connection=connection_id):
                seen = self.job_card("btn($('jobs'),'Qualify " + connection_id + "').click();await sleep(200);out.intro=$('jobs-sheet-intro').textContent;")
                self.assertIn(words, seen["intro"])
                self.assertNotIn(other, seen["intro"])

    def test_approval_advice_is_not_said_to_ask_a_person_last(self) -> None:
        self.assertIn("no advice is shown", LIST_END["approval_recommender"])      # (what the controller does at the end of that list)
        seen = self.job_card("out.help=$('jobs-help').textContent;btn($('jobs'),'Change the list').click();await sleep(200);out.intro=$('jobs-sheet-intro').textContent;")
        self.assertNotIn("asks a person last", seen["help"])
        self.assertIn("Approval advice is different: no advice is shown, and the person deciding on the work does so without it.", seen["help"])
        self.assertNotIn("A person is always asked last", seen["intro"])
        self.assertIn("If none of them can be used, no advice is shown and the person deciding on the work does so without it.", seen["intro"])

    def test_the_other_jobs_still_end_with_a_person(self) -> None:
        seen = self.open("btn($('jobs'),'Change the list').click();await sleep(200);out.intro=$('jobs-sheet-intro').textContent;")
        self.assertIn("If none of them can be used, a person is asked.", seen["intro"])

    def test_progress_is_pointed_to_by_card_name(self) -> None:
        seen = self.open("out.page=doc.body.textContent;", routes="if(url.startsWith('/api/v1/fleet-requalify'))return [200," + json.dumps(ACTIVE_JOB) + "];")
        self.assertIn('Its progress is under "Requalify the Fleet" in the "Fleet and qualification" card.', seen["page"])
        self.assertNotIn('"Requalify the Fleet" below', seen["page"])


if __name__ == "__main__":
    unittest.main()
