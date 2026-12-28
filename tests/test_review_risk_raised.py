"""The review page shows the risk the controller works with, and says when it is higher than the one the person chose.

* ``attention.risk_facts``: the changed files raise the risk and never lower it; an unverified step is left as chosen.
* The page: a raised step shows the higher pill, the plain sentence and a Risk row in the summary; an unraised step shows none of those.
Node plays the page with a fake DOM.  No port, no network, no model.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import unittest
from typing import Any

from forgecommand import attention
from tests.test_request_pages import FAKE_DOM, TEMPLATES

SCENARIO = FAKE_DOM + r"""
(async()=>{
  const input=JSON.parse(process.env.CASE);
  const w=win('/review/rq-0123456789abcdef');
  const fetchImpl=async(url)=>{
    if(url.indexOf('/api/v1/session')===0)return response(200,{principal_id:'phone',scopes:['read'],actions:[]});
    if(url.indexOf('/review')>0)return response(200,input.page);
    return response(404,{});};
  new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(process.argv[1],'utf8'))(doc,w,fetchImpl,setTimeout,clearTimeout);
  await sleep(80);
  const section=all(ids.tasks,n=>n.className==='panel review-task')[0];
  const warnings=all(section,n=>n.className==='warning').map(n=>n.textContent);
  const out={summaryPills:ids['summary-pills'].textContent,summaryText:ids.summary.textContent,warnings,
    taskPills:all(section,n=>/pills/.test(n.className)).map(n=>n.textContent),
    afterHead:section.kids.map(k=>k.tag+':'+k.className).slice(0,3)};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


def play(case: unittest.TestCase, page: dict[str, Any]) -> dict[str, Any]:
    binary = shutil.which("node")
    if binary is None:
        case.skipTest("node is not installed")
    done = subprocess.run([binary, "-e", SCENARIO, str(TEMPLATES / "review.js")], capture_output=True, text=True, timeout=120, env={**os.environ, "CASE": json.dumps({"page": page})})
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


def page_of(declared: str, effective: str, words: str | None) -> dict[str, Any]:
    summary = {"goal": "Change the login", "repository_id": "r", "branch": "agent/T-1/1", "risk": declared, "declared_risk": declared, "effective_risk": effective,
               "risk_raised_by": ["src/auth/login.py"] if words else [], "risk_words": words, "attempt": 1, "attempts_allowed": 3, "base_sha": "b" * 40, "candidate_sha": "c" * 40,
               "verified": True, "files": [], "files_total": 0, "files_truncated": False, "lines_available": False, "lines_added": None, "lines_removed": None, "checks": [], "checks_total": 0,
               "review": None, "worker_claim": None, "rollout_mode": None, "notes": [], "execution": None, "diff_available": False}
    entry = {"task_id": "T-1", "title": "Change the login", "state": "READY_FOR_REVIEW", "state_label": "Ready for your review", "approved": False, "repository_id": "r", "can_cancel": False,
             "waiting": None, "summary": summary, "choices": [], "publication": None, "stopped": None, "folder": None}
    request = {"request_id": "rq-0123456789abcdef", "text": "Change the login", "state": "REVIEW", "state_label": "Ready for your review", "state_attention": False, "risk": declared,
               "effective_risk": effective, "repository_id": "r", "new_project": None}
    return {"request": request, "result": None, "tasks": [entry], "next_steps": []}


RAISED = "You chose Low risk. The controller raised this step to High because of the files it changed: src/auth/login.py. High and Critical work is never reviewed automatically, so a person must review this step."


class PageTests(unittest.TestCase):
    def test_a_raised_step_shows_the_high_pill_the_sentence_and_the_summary_row(self) -> None:
        out = play(self, page_of("LOW", "HIGH", RAISED))
        self.assertIn("High risk", out["summaryPills"])
        self.assertNotIn("Low risk", out["summaryPills"])
        self.assertIn("High (you chose Low)", out["summaryText"])
        self.assertEqual([RAISED], out["warnings"])
        self.assertTrue(any("High risk" in pills for pills in out["taskPills"]))
        self.assertEqual("warning", out["afterHead"][1].split(":")[1])      # the sentence sits right after the step's pill head

    def test_an_unraised_step_shows_none_of_them(self) -> None:
        out = play(self, page_of("LOW", "LOW", None))
        self.assertIn("Low risk", out["summaryPills"])
        self.assertNotIn("you chose", out["summaryText"])
        self.assertEqual([], out["warnings"])


class RiskFactsTests(unittest.TestCase):
    def test_a_sensitive_path_raises_a_low_step_and_names_the_path(self) -> None:
        facts = attention.risk_facts("LOW", ["docs/x.md", "src/auth/login.py"], True)
        self.assertEqual(("LOW", "HIGH", ["src/auth/login.py"]), (facts["declared_risk"], facts["effective_risk"], facts["risk_raised_by"]))
        self.assertIn("src/auth/login.py", facts["risk_words"])

    def test_a_plain_path_leaves_the_risk_as_chosen(self) -> None:
        facts = attention.risk_facts("LOW", ["docs/x.md"], True)
        self.assertEqual(("LOW", "LOW", [], None), (facts["declared_risk"], facts["effective_risk"], facts["risk_raised_by"], facts["risk_words"]))

    def test_an_unverified_step_is_left_as_chosen(self) -> None:
        facts = attention.risk_facts("LOW", ["src/auth/login.py"], False)
        self.assertEqual(("LOW", [], None), (facts["effective_risk"], facts["risk_raised_by"], facts["risk_words"]))

    def test_a_higher_choice_is_never_lowered(self) -> None:
        self.assertEqual("CRITICAL", attention.risk_facts("CRITICAL", ["docs/x.md"], True)["effective_risk"])


if __name__ == "__main__":
    unittest.main()
