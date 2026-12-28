"""FC-31.8d (C4): the "Review" sidebar link and its count of requests waiting for review.

The markup is read from the real ``chrome.html`` and composed pages; the real ``sidebar.js`` runs under node against the small DOM of ``tests/test_shell_theme.py``.
Nothing here reaches a network.
"""
from __future__ import annotations

import re
import unittest

from forgecommand import pages
from tests import fast_fixtures
from tests.test_shell_theme import SIDEBAR_SESSION, TEMPLATES, run_node
from tests.test_status_pages import SHELL_DOM

CHROME = (TEMPLATES / "chrome.html").read_text(encoding="utf-8")
SIDEBAR_JS = (TEMPLATES / "sidebar.js").read_text(encoding="utf-8")
REVIEW_JS = (TEMPLATES / "review.js").read_text(encoding="utf-8")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class ReviewLinkMarkupTests(unittest.TestCase):
    def link(self) -> str:
        return re.search(r'<a id="tab-review".*?</a>', CHROME, re.S).group(0)

    def test_the_link_sits_between_agent_map_and_skills_is_not_hidden_and_its_icon_is_decorative(self) -> None:
        ids = re.findall(r'<a id="(tab-[a-z-]+)"', CHROME)
        self.assertEqual(ids.index("tab-agent-map") + 1, ids.index("tab-review"))
        self.assertEqual(ids.index("tab-review") + 1, ids.index("tab-skills"))
        link = self.link()
        self.assertTrue(link.startswith('<a id="tab-review" href="/review">'))
        self.assertIn('aria-hidden="true" focusable="false"', link.split("</svg>")[0])
        self.assertIn('<span class="label">Review</span>', link)
        self.assertIn('<span class="badge" id="review-badge" hidden></span>', link)      # (hidden until a count is read)

    def test_the_link_is_marked_current_on_the_list_and_on_one_request(self) -> None:
        text = pages.page("review")      # (one page serves /review and /review/rq-...)
        self.assertEqual(1, text.count('<a id="tab-review" href="/review" aria-current="page">'))
        self.assertEqual(1, text.count(" aria-current="))
        self.assertNotIn('<a id="tab-work" href="/work" aria-current', text)

    def test_the_review_link_is_not_among_the_links_shell_js_hides_by_permission(self) -> None:
        shell = (TEMPLATES / "shell.js").read_text(encoding="utf-8")
        self.assertNotIn("tab-review", shell)

    def test_no_timer_was_added_for_the_count_and_the_text_is_set_without_markup(self) -> None:
        body = SIDEBAR_JS.split("async function loadReviewBadge(")[1].split("function wire(){")[0]
        self.assertNotIn("setInterval", body)
        self.assertNotIn("setTimeout", body)
        self.assertNotIn("innerHTML", body)
        self.assertNotIn("setInterval", REVIEW_JS)
        self.assertIn("forgecommand:review-changed", REVIEW_JS)


SCENARIO = SHELL_DOM + SIDEBAR_SESSION + r"""
const badge=()=>doc.getElementById('review-badge');
const name=()=>badge().hidden===true?'Review':'Review'+badge().textContent;
const reqs=n=>Array.from({length:n},(_,i)=>({request_id:'rq-'+String(i).padStart(16,'0')}));
let reads=0;
function show(answer){
  Object.keys(ids).forEach(k=>delete ids[k]);timers.length=0;fetches=[];posts.length=0;reads=0;
  badge().hidden=true;
  return boot(['SHELL','SIDEBAR'],'/work',{'/api/v1/health-summary':OKHEALTH(),'/api/v1/session':WHO(),'/api/v1/work-projects':{work_projects:[]},
    '/api/v1/requests?waiting=review':()=>{reads+=1;return typeof answer==='function'?answer():answer;}});
}
const reviewFetches=()=>fetches.filter(f=>f.url.indexOf('/api/v1/requests?waiting=review')===0).length;
"""


class ReviewBadgeBehaviourTests(unittest.TestCase):
    def run_page(self, body: str) -> dict:
        return run_node(self, SCENARIO + "\n(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})().catch(e=>{console.error(e&&e.stack||e);process.exit(1);});")

    def test_the_accessible_name_is_review_with_the_count_in_words_and_nothing_at_zero_or_on_failure(self) -> None:
        out = self.run_page(r"""
          show(response(200,{requests:[],more:false}));await sleep(60);out.zero=[name(),badge().hidden];
          show(response(200,{requests:reqs(1),more:false}));await sleep(60);out.one=[name(),badge().hidden];
          show(response(200,{requests:reqs(7),more:false}));await sleep(60);out.many=[name(),badge().hidden];
          show(response(200,{requests:reqs(30),more:true}));await sleep(60);out.capped=[name(),badge().hidden];
          show(response(500,{}));await sleep(60);out.failed=[name(),badge().hidden];
          show(response(401,{}));await sleep(60);out.refused=[name(),badge().hidden];
          show(()=>{throw new Error('down');});await sleep(60);out.thrown=[name(),badge().hidden];
          show(response(200,{requests:'x'}));await sleep(60);out.odd=[name(),badge().hidden];
        """)
        self.assertEqual(["Review", True], out["zero"])
        self.assertEqual(["Review 1 request waiting for review", False], out["one"])
        self.assertEqual(["Review 7 requests waiting for review", False], out["many"])
        self.assertEqual(["Review 30+ requests waiting for review", False], out["capped"])
        for failure in ("failed", "refused", "thrown", "odd"):
            self.assertEqual(["Review", True], out[failure], failure)

    def test_one_read_per_page_load_one_more_when_the_list_says_it_changed_and_no_timer(self) -> None:
        out = self.run_page(r"""
          show(response(200,{requests:reqs(2),more:false}));await sleep(60);
          out.first=[reviewFetches(),name()];
          for(let i=0;i<3;i++)await sleep(10);
          out.later=reviewFetches();
          (doc.listeners['forgecommand:review-changed']||[]).forEach(f=>f({}));await sleep(60);
          out.after=reviewFetches();
        """)
        self.assertEqual([1, "Review 2 requests waiting for review"], out["first"])
        self.assertEqual(1, out["later"])
        self.assertEqual(2, out["after"])


class ReviewBadgeSignedInOnlyTests(unittest.TestCase):
    """FC-31.8b2: the count is asked for only once a person is signed in (the shell refreshes every 8000 ms; a 401 also sends the page to sign-in)."""

    def run_page(self, body: str) -> dict:
        return ReviewBadgeBehaviourTests.run_page(self, body)  # type: ignore[arg-type]

    def test_signed_out_and_no_sign_in_addresses_never_ask_and_show_nothing(self) -> None:
        out = self.run_page(r"""
          const waiting=response(200,{requests:reqs(3),more:false});
          const start=(session)=>{Object.keys(ids).forEach(k=>delete ids[k]);timers.length=0;fetches=[];posts.length=0;badge().hidden=true;
            return boot(['SHELL','SIDEBAR'],'/work',{'/api/v1/health-summary':OKHEALTH(),'/api/v1/session':session,'/api/v1/work-projects':{work_projects:[]},'/api/v1/requests?waiting=review':waiting});};
          start(response(401,{}));await sleep(60);await fire(8000);await sleep(60);out.signedOut=[reviewFetches(),name()];
          start(response(404,{}));await sleep(60);await fire(8000);await sleep(60);out.noSignIn=[reviewFetches(),name()];
        """)
        self.assertEqual([0, "Review"], out["signedOut"])
        self.assertEqual([0, "Review"], out["noSignIn"])

    def test_a_sign_in_that_arrives_later_reads_the_count_once_and_later_ticks_do_not_read_again(self) -> None:
        out = self.run_page(r"""
          let who=response(401,{});
          Object.keys(ids).forEach(k=>delete ids[k]);timers.length=0;fetches=[];posts.length=0;badge().hidden=true;
          boot(['SHELL','SIDEBAR'],'/work',{'/api/v1/health-summary':OKHEALTH(),'/api/v1/session':()=>who,'/api/v1/work-projects':{work_projects:[]},
            '/api/v1/requests?waiting=review':response(200,{requests:reqs(2),more:false})});
          await sleep(60);out.before=[reviewFetches(),name()];
          who=response(200,WHO());await fire(8000);await sleep(60);out.signedIn=[reviewFetches(),name()];
          for(let i=0;i<3;i++){await fire(8000);await sleep(30);}
          out.later=reviewFetches();
        """)
        self.assertEqual([0, "Review"], out["before"])
        self.assertEqual([1, "Review 2 requests waiting for review"], out["signedIn"])
        self.assertEqual(1, out["later"])


if __name__ == "__main__":
    unittest.main()
