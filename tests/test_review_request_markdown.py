"""Issues 183 and 192: the review page draws a Markdown request as text blocks, and a title made from its first line has no Markdown marks.

"You asked for" draws headings, lists, fenced code, inline code and bold with createElement and textContent only, so a mark of HTML stays text. A long request
shows its first blocks and folds the rest.  Node plays the page with a fake DOM.  No port, no network, no model.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import unittest
from typing import Any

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
  const shape=node=>({tag:node.tag,cls:node.className||'',text:node.kids&&node.kids.length?undefined:node.textContent,kids:(node.kids||[]).map(shape)});
  const asked=all(ids.summary,n=>n.className==='item request-asked')[0];
  const body=asked?all(asked,n=>n.className==='request-body')[0]:null;
  console.log(JSON.stringify({body:body?shape(body):null,text:body?body.textContent:'',summary:ids.summary.textContent}));process.exit(0);
})();
"""

REQUEST = """# Project Example: a small tool

## Goals
1. Read the **input** file
2. Write `out.txt`

- keep it small
- no <b>markup</b>

```
print("hi")
```
"""


def play(case: unittest.TestCase, text: str) -> dict[str, Any]:
    binary = shutil.which("node")
    if binary is None:
        case.skipTest("node is not installed")
    request = {"request_id": "rq-0123456789abcdef", "text": text, "state": "REVIEW", "state_label": "Ready for your review", "state_attention": False, "risk": "LOW",
               "effective_risk": "LOW", "repository_id": "r", "new_project": None}
    page = {"request": request, "result": None, "tasks": [], "next_steps": []}
    done = subprocess.run([binary, "-e", SCENARIO, str(TEMPLATES / "review.js")], capture_output=True, text=True, timeout=120, env={**os.environ, "CASE": json.dumps({"page": page})})
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


def tags(node: dict[str, Any]) -> list[str]:
    return [node["tag"] + ("." + node["cls"] if node["cls"] else "")] + [name for kid in node["kids"] for name in tags(kid)]


class RequestMarkdownTests(unittest.TestCase):
    def test_a_markdown_request_is_drawn_as_blocks_without_its_marks(self) -> None:
        out = play(self, REQUEST)
        top = [kid["tag"] + "." + kid["cls"] for kid in out["body"]["kids"]]
        self.assertEqual(["p.request-heading", "p.request-heading", "ol.plain", "ul.plain", "pre.diff request-code"], top)
        self.assertIn("strong", tags(out["body"]["kids"][2]))
        self.assertIn("code", tags(out["body"]["kids"][2]))
        self.assertNotIn("#", out["text"])
        self.assertNotIn("**", out["text"])
        self.assertIn("no <b>markup</b>", out["text"], "a mark of HTML stays text")
        self.assertIn('print("hi")', out["text"])

    def test_a_long_request_folds_after_its_first_blocks(self) -> None:
        out = play(self, "\n\n".join(f"Paragraph {number}." for number in range(1, 10)))
        kids = out["body"]["kids"]
        self.assertEqual(7, len(kids))
        self.assertEqual("details.request-fold", kids[-1]["tag"] + "." + kids[-1]["cls"])
        self.assertIn("Show the rest of the request", out["text"])
        self.assertIn("Paragraph 9.", out["text"])

    def test_a_plain_one_line_request_is_one_paragraph(self) -> None:
        out = play(self, "Tidy the docs")
        self.assertEqual(["div.request-body", "p.request-p"], [name for name in tags(out["body"]) if not name.startswith("#")])
        self.assertEqual("Tidy the docs", out["text"])


TIMING = FAKE_DOM + r"""
(async()=>{
  const w=win('/review/rq-0123456789abcdef');
  const fetchImpl=async()=>response(404,{});
  const source=fs.readFileSync(process.argv[1],'utf8')+';window.__requestBlocks=requestBlocks;window.__firstLine=firstLine;';
  new Function('document','window','fetch','setTimeout','clearTimeout',source)(doc,w,fetchImpl,setTimeout,clearTimeout);
  await sleep(20);
  const run=JSON.parse(process.env.LINES).map(line=>{
    const start=process.hrtime.bigint();
    const blocks=w.__requestBlocks(line),first=w.__firstLine(line);
    const ms=Number(process.hrtime.bigint()-start)/1e6;
    return {ms:ms,first:first,blocks:blocks.length,text:blocks.map(node=>node.textContent).join('|')};
  });
  console.log(JSON.stringify(run));process.exit(0);
})();
"""

SPACES = " " * 16000


class LongSpaceRunTests(unittest.TestCase):
    """A request can be 16,384 characters, so a long run of spaces must not make the page's patterns backtrack in quadratic time."""

    def test_a_long_run_of_spaces_returns_within_200_ms(self) -> None:
        binary = shutil.which("node")
        if binary is None:
            self.skipTest("node is not installed")
        lines = [SPACES + "a", "x" + SPACES + "y", "# " + SPACES + "a", "# Title" + SPACES + "b"]
        done = subprocess.run([binary, "-e", TIMING, str(TEMPLATES / "review.js")], capture_output=True, text=True, timeout=120,
                              env={**os.environ, "LINES": json.dumps(lines)})
        self.assertEqual(0, done.returncode, done.stderr[-2500:])
        runs = json.loads(done.stdout.strip().splitlines()[-1])
        for line, run in zip(lines, runs):
            with self.subTest(line=line[:8] + "..." + line[-2:]):
                self.assertLess(run["ms"], 200.0)
                self.assertEqual(1, run["blocks"])
        self.assertEqual(["a", "x" + SPACES + "y", "a", "Title" + SPACES + "b"], [run["first"] for run in runs])
        self.assertEqual("a", runs[2]["text"])
        self.assertEqual("Title" + SPACES + "b", runs[3]["text"])


class TitleSourceTests(unittest.TestCase):
    def test_the_list_title_leaves_out_markdown_marks(self) -> None:
        js = (TEMPLATES / "review.js").read_text(encoding="utf-8")
        self.assertIn("function plainLine(part)", js)
        self.assertIn(".split(/\\r?\\n/).map(plainLine).find(part=>part)", js)


if __name__ == "__main__":
    unittest.main()
