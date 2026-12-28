"""FC-31.6e2c (D-170): a failed read says nothing false.

The header note ("Updated 2 s ago") is stamped by the shell when the bar's own read succeeds.  A page whose own read failed must not be stamped by that: Skills, Review, the Agent Map and Admin tell
the shell (``ForgeShell.markFailed``), and the note keeps the time of the last real success, or says "Not updated yet", with the failure words.  Skills, Review and Admin read again on the next cycle only
while their last read failed.  Review's failed or refused read shows no "Loading" and says its sentence once; the Agent Map says "No agents are disconnected." only from a map that was read.

The real served pages, ``shell.js`` and the page script run on the small DOM of ``tests/modal_world.py`` (no new harness).
"""
from __future__ import annotations

import unittest

from tests.modal_world import run_scenario
from tests.test_modal_sheets import BASE, MAP_FIXTURE
from tests.composed_pages import page_text

import json

FAILED_FIRST = "Not updated yet (the last refresh failed; retrying)"
REVIEW_PATH = "/review/rq-0123456789abcdef"
NOT_READ = "Not known yet: the map has not been read."
NOT_SHOWN = "Not shown: the review could not be read."

# page: (html, path, scripts, the route that carries the page's own read, a good answer for it, how a later read is started on the cycle)
PAGES = {
    "skills": ("skills.html", "/skills", "skills.js", "/api/v1/skills/registry", "[200,{version:1,skills:[],approvals:[],connections:[]}]"),
    "review": ("review.html", REVIEW_PATH, "review.js", "/review", "[200,{request:{text:'Tidy',state_label:'Waiting',risk:'low',repository_id:'example/repository'},tasks:[],next_steps:[]}]"),
    "admin": ("admin.html", "/admin", "admin.js", "/api/v1/admin/overview", "[200,{session:{kind:'device'},cloud:{readable:true,connections:'off',air_gapped_lock:false,version:1,line:'Off.',can_remove_lock:false,repositories:[]}}]"),
    "map": ("agent-map.html", "/agent-map", "agent-map.js", "/api/v1/agent-map", "[200,MAPDATA]"),
}


def world(route: str, good: str, script: str) -> str:
    """The routes are read from MODE ('ok' or 'fail') at each request; the page's own route fails with a 500 in 'fail' mode."""
    return BASE + f"""
const MAPDATA={json.dumps(MAP_FIXTURE)};
let MODE='fail';const OWN={json.dumps(route)};const counts={{own:0}};
const EXTRA={{offers:'ok',keys:'ok',account:'ok'}};
ROUTES=(url,method,body)=>{{
  if(url.startsWith('/api/v1/session'))return [200,Object.assign(SESSION(ACTIONS),{{admin_page:{{available:true,session:{{active:true}}}}}})];
  if(url.indexOf(OWN)>=0&&!url.startsWith('/api/v1/session')){{counts.own+=1;return MODE==='fail'?[500,{{message:'The controller could not do that.'}}]:{good};}}
  if(url.startsWith('/api/v1/skills/offers'))return EXTRA.offers==='ok'?[200,{{offers:[]}}]:[500,{{}}];
  if(url.startsWith('/api/v1/keys/names'))return [200,{{names:[]}}];
  if(url.startsWith('/api/v1/account'))return [200,{{account:{{name:'Ada'}}}}];
  return common(url,method,body);}};
boot(['shell.js','sidebar.js','{script}']);await sleep(400);
const note=()=>$('updated-note').textContent;
const cycle=async()=>{{await win.ForgeShell.refreshNow();await sleep(150);}};
"""




FLOW = r"""
await cycle();
out.never = note();
MODE='ok';
if (KIND==='map') {fire($('refresh'),'click');await sleep(250);} else {await cycle();}
out.recovered = note();
out.readsAfterRecovery = counts.own;
await cycle();await cycle();
out.readsAfterIdleCycles = counts.own;
await sleep(1100);
MODE='fail';fire($('refresh'),'click');await sleep(300);
out.kept = note();
MODE='ok';
if (KIND==='map') {fire($('refresh'),'click');await sleep(250);} else {await cycle();}
out.cleared = note();
"""


class FailedReadNoteTests(unittest.TestCase):
    def flow(self, name: str) -> dict:
        html, path, script, route, good = PAGES[name]
        return run_scenario(self, html, path, world(route, good, script) + f"const KIND={json.dumps(name)};" + FLOW, timeout=120)

    def check_flow(self, name: str) -> dict:
        seen = self.flow(name)
        self.assertEqual(FAILED_FIRST, seen["never"], name)
        self.assertRegex(seen["recovered"], r"^Updated \d+ s ago$", name)
        self.assertRegex(seen["kept"], r"^Updated [1-9]\d* s ago \(the last refresh failed; retrying\)$", name)       # the earlier time, not a new one
        self.assertRegex(seen["cleared"], r"^Updated \d+ s ago$", name)
        return seen

    def test_skills_note_after_a_failed_first_read_a_success_a_failure_and_a_success(self) -> None:
        seen = self.check_flow("skills")
        self.assertEqual(seen["readsAfterRecovery"], seen["readsAfterIdleCycles"])      # no read on a cycle after a success

    def test_review_note_after_a_failed_first_read_a_success_a_failure_and_a_success(self) -> None:
        seen = self.check_flow("review")
        self.assertEqual(seen["readsAfterRecovery"], seen["readsAfterIdleCycles"])

    def test_admin_note_after_a_failed_first_read_a_success_a_failure_and_a_success(self) -> None:
        seen = self.check_flow("admin")
        self.assertEqual(seen["readsAfterRecovery"], seen["readsAfterIdleCycles"])

    def test_agent_map_note_after_a_failed_first_read_a_success_a_failure_and_a_success(self) -> None:
        self.check_flow("map")

    def test_the_retry_is_real_on_the_next_cycle_after_a_failure(self) -> None:
        for name in ("skills", "review", "admin"):
            html, path, script, route, good = PAGES[name]
            seen = run_scenario(self, html, path, world(route, good, script) + r"""
const before=counts.own;await cycle();out.reads=counts.own-before;
""", timeout=90)
            self.assertEqual(1, seen["reads"], name)

    def test_skills_failed_offers_read_alone_shows_the_failure_words(self) -> None:
        html, path, script, route, good = PAGES["skills"]
        seen = run_scenario(self, html, path, world(route, good, script).replace("let MODE='fail'", "let MODE='ok'").replace("const EXTRA={offers:'ok'", "const EXTRA={offers:'fail'") + r"""
await cycle();out.note=note();out.state=$('state').textContent;
""", timeout=90)
        self.assertEqual(FAILED_FIRST, seen["note"])

    def test_review_each_failed_or_refused_read_says_its_sentence_once_and_never_loading(self) -> None:
        html, path, script, route, good = PAGES["review"]
        for label, answer in (("not ok", "[500,{message:'The controller could not show it.'}]"), ("401", "[401,{}]"), ("403", "[403,{}]"), ("no answer", "'THROW'")):
            body = world(route, good, script).replace("let MODE='fail'", "let MODE='ok'")
            body = body.replace("MODE==='fail'?[500,{message:'The controller could not do that.'}]:" + good, answer if answer != "'THROW'" else "(()=>{throw new Error('down');})()")
            seen = run_scenario(self, html, path, body + r"""
await cycle();
out.state=$('state').textContent;out.summary=$('summary').textContent;out.steps=$('steps').textContent;out.pills=$('summary-pills').children.length;out.note=note();
""", timeout=90)
            self.assertNotIn("Loading", seen["summary"] + seen["steps"] + seen["state"], label)
            self.assertEqual(NOT_SHOWN, seen["summary"], label)
            self.assertEqual(NOT_SHOWN, seen["steps"], label)
            self.assertEqual(0, seen["pills"], label)
            self.assertNotEqual("", seen["state"], label)
            self.assertEqual(FAILED_FIRST, seen["note"], label)
            self.assertNotIn(seen["state"], seen["summary"] + seen["steps"], label)      # the sentence stays once, in the state line

    def test_review_that_is_not_found_says_so_once_links_back_to_the_list_and_is_read_one_time_only(self) -> None:      # UX-09
        html, path, script, route, good = PAGES["review"]
        body = world(route, good, script).replace("let MODE='fail'", "let MODE='ok'")
        body = body.replace("MODE==='fail'?[500,{message:'The controller could not do that.'}]:" + good, "[404,{message:'No such review.'}]")
        seen = run_scenario(self, html, path, body + r"""
await cycle();await cycle();await cycle();
const links=[];const walk=n=>{if(!n)return;if(n.tag==='a')links.push([n.textContent,n.attrs.href]);(n.kids||[]).forEach(walk);};walk($('review-gone'));
out.title=$('page-title').textContent;out.gone=$('review-gone').textContent;out.links=links;out.summaryHidden=$('summary-panel').hidden;out.reads=counts.own;out.state=$('state').textContent;
""", timeout=90)
        self.assertEqual("Review not found", seen["title"])
        self.assertIn("This review was not found. It may already have been decided or removed, or it may belong to a project you are not a member of.", seen["gone"])
        self.assertNotIn("could not be read", seen["gone"])
        self.assertEqual([["Back to Review", "/review"]], seen["links"])
        self.assertTrue(seen["summaryHidden"])
        self.assertEqual(1, seen["reads"])      # the page asked once and stopped
        self.assertEqual("", seen["state"])

    def test_agent_map_says_none_are_disconnected_only_from_a_map_that_was_read(self) -> None:
        html, path, script, route, good = PAGES["map"]
        disc = "[$('map-disc-text').textContent,$('map-list-disc').textContent,$('map-disc-show').hidden]"
        # before the first read: the read never answers
        seen = run_scenario(self, html, path, world(route, good, script).replace("let MODE='fail'", "let MODE='ok'").replace("return MODE==='fail'?", "return new Promise(()=>{});MODE==='fail'?") + f"out.disc={disc};", timeout=90)
        self.assertEqual([NOT_READ, NOT_READ, True], seen["disc"])
        # a failed read with no map held
        seen = run_scenario(self, html, path, world(route, good, script) + f"out.disc={disc};", timeout=90)
        self.assertEqual([NOT_READ, NOT_READ, True], seen["disc"])
        # a failed read with an older map held: its count stays
        seen = run_scenario(self, html, path, world(route, good, script).replace("let MODE='fail'", "let MODE='ok'") + f"""
out.before={disc};MODE='fail';fire($('refresh'),'click');await sleep(300);out.after={disc};out.headline=$('map-state').textContent;
""", timeout=90)
        self.assertEqual(seen["before"], seen["after"])
        self.assertNotIn(NOT_READ, seen["after"])
        self.assertIn("may be out of date", seen["headline"])

    def test_the_agent_map_page_starts_with_the_not_known_sentence(self) -> None:
        html = page_text("agent-map.html")
        self.assertNotIn("No agents are disconnected.", html)
        self.assertEqual(2, html.count(NOT_READ))


if __name__ == "__main__":
    unittest.main()
