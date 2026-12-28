"""RC-REQUEST-LIMIT item 1 (issue 202): the start box counts against the limit of the planner that will plan the request.

An agent command-line tool as the first usable planner reads 16,384 characters; any other planner takes 100,000.  The controller tells the page which (the
``planner_tool`` flag of the cloud read), the counter says so, and a longer request is stopped before sending with words that say what to do.
"""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from forgecommand import intents
from tests import fast_fixtures
from tests.test_cloud_default_pages import PRE
from tests.test_cloud_request_pages import run_node


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def entry(kind: str, *, refused: bool = False) -> SimpleNamespace:
    return SimpleNamespace(kind=kind, ready=(lambda _entry: "not ready") if refused else None)


def service(*entries: SimpleNamespace) -> SimpleNamespace:
    return SimpleNamespace(router=SimpleNamespace(entries=lambda: list(entries)))


class PlannerToolReadTests(unittest.TestCase):
    def test_the_first_usable_planner_decides(self) -> None:
        tool = next(iter(intents._TOOL_KINDS))
        self.assertTrue(intents._first_planner_is_tool(service(entry(tool))))
        self.assertFalse(intents._first_planner_is_tool(service(entry("local_model"), entry(tool))))
        self.assertTrue(intents._first_planner_is_tool(service(entry("local_model", refused=True), entry(tool))))
        self.assertFalse(intents._first_planner_is_tool(service()))
        self.assertFalse(intents._first_planner_is_tool(service(entry(tool, refused=True))))

    def test_an_unreadable_list_is_not_a_tool(self) -> None:
        def broken() -> list:
            raise RuntimeError("unreadable")
        self.assertFalse(intents._first_planner_is_tool(SimpleNamespace(router=SimpleNamespace(entries=broken))))


class StartBoxLimitTests(unittest.TestCase):
    def test_the_counter_and_the_refusal_follow_the_planner_kind(self) -> None:
        seen = run_node(self, PRE + r"""
(async()=>{
  const out={};const typeIn=(text)=>{ids['msg-text'].value=text;(ids['msg-text'].listeners.input||[]).forEach(f=>f());};
  start(route(SESSION(CLOUD({planner_tool:true}))));await sleep(150);
  typeIn('x'.repeat(20));out.tool=ids['msg-count'].textContent;
  await submitForm('y'.repeat(16385));
  out.posts=posts.filter(p=>p.intent_type==='work.submit').length;out.refusal=ids['msg-error'].textContent;out.kept=ids['msg-text'].value.length;
  await submitForm('z'.repeat(16384));out.okPosts=posts.filter(p=>p.intent_type==='work.submit').length;
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertEqual("20 of 16,384 characters", seen["tool"])
        self.assertEqual(0, seen["posts"])
        self.assertIn("16,385 characters", seen["refusal"])
        self.assertIn("Split it", seen["refusal"])
        self.assertIn("local model planner takes up to 100,000", seen["refusal"])
        self.assertIn("Nothing was sent", seen["refusal"])
        self.assertEqual(16385, seen["kept"])
        self.assertEqual(1, seen["okPosts"])

    def test_another_planner_keeps_the_larger_limit(self) -> None:
        seen = run_node(self, PRE + r"""
(async()=>{
  const out={};
  start(route(SESSION(CLOUD({planner_tool:false}))));await sleep(150);
  ids['msg-text'].value='x'.repeat(20);(ids['msg-text'].listeners.input||[]).forEach(f=>f());out.count=ids['msg-count'].textContent;
  await submitForm('y'.repeat(20000));out.posts=posts.filter(p=>p.intent_type==='work.submit').length;
  console.log(JSON.stringify(out));process.exit(0);
})();""")
        self.assertEqual("20 of 100,000 characters", seen["count"])
        self.assertEqual(1, seen["posts"])


if __name__ == "__main__":
    unittest.main()
