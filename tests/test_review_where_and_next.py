"""The review page folds the worker's long summary and says where the files are.

* A summary longer than the 300 characters shown opens in a fold ("Show the whole summary"); over 4,000 characters the page says how long it is.
* A step with a ``where`` block lists the project's folder, the worker's copy and the branch; a hidden one says the folders are on the controller's machine.
Node plays the page with a fake DOM.  No port, no network, no model.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import unittest
from typing import Any

from tests.test_request_pages import FAKE_DOM, TEMPLATES
from tests.test_review_risk_raised import page_of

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
  const out={
    fold:all(section,n=>n.className==='claim-full').map(n=>n.textContent),
    quiet:all(section,n=>n.className==='quiet').map(n=>n.textContent),
    where:all(section,n=>n.className==='collection where-files').map(n=>n.textContent)};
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


def with_claim(full: str, length: int) -> dict[str, Any]:
    page = page_of("LOW", "LOW", None)
    summary = page["tasks"][0]["summary"]
    summary.update(worker_claim=full[:300], worker_claim_full=full[:4000], worker_claim_length=length)
    return page


class ReviewWhereAndNextTests(unittest.TestCase):
    def test_a_long_summary_opens_in_a_fold(self) -> None:
        seen = play(self, with_claim("x" * 900, 900))
        self.assertEqual(1, len(seen["fold"]))
        self.assertIn("Show the whole summary", seen["fold"][0])
        self.assertIn("x" * 900, seen["fold"][0])
        self.assertFalse([line for line in seen["quiet"] if "characters long" in line])

    def test_a_short_summary_has_no_fold(self) -> None:
        seen = play(self, with_claim("All done.", 9))
        self.assertEqual([], seen["fold"])

    def test_a_very_long_summary_says_its_length(self) -> None:
        seen = play(self, with_claim("y" * 5000, 5000))
        self.assertTrue([line for line in seen["quiet"] if "5,000 characters long" in line and "first 4,000 characters" in line], seen["quiet"])

    def test_where_rows(self) -> None:
        page = page_of("LOW", "LOW", None)
        page["tasks"][0]["where"] = {"folder": "/srv/project", "copy": "/srv/copies/T-1", "branch": "agent/T-1/1"}
        text = " ".join(play(self, page)["where"])
        for word in ("Where the files are", "The project's folder", "/srv/project", "The worker's copy", "/srv/copies/T-1", "Branch", "agent/T-1/1"):
            self.assertIn(word, text)

    def test_hidden_where_says_the_folders_are_on_the_controller(self) -> None:
        page = page_of("LOW", "LOW", None)
        page["tasks"][0]["where"] = {"hidden": True}
        text = " ".join(play(self, page)["where"])
        self.assertIn("on the controller's machine", text)
        self.assertNotIn("/srv", text)

    def test_no_where_block_without_where(self) -> None:
        self.assertEqual([], play(self, page_of("LOW", "LOW", None))["where"])


if __name__ == "__main__":
    unittest.main()
