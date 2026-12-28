"""FC-37.3 (D-110): the sidebar and the safety bar have one source, and the pages are served exactly as they were before.

Nine pages (account, admin, agent-map, dashboard, docs, environments, review, skills, status) carry the same sidebar and safety bar.  The markup lives once in ``templates/chrome.html``; each page holds a
marker (``<!-- chrome current="tab-status" value="page" -->``) and ``forgecommand.pages`` puts them together once, when the service starts.

* Golden hashes: the SHA-256 of each of the ten pages as the service served them at the baseline commit (``c73caa0``, the last commit before this change), taken from the page files of that
  commit.  Nothing may change a served byte until a package means to (FC-37.6c1, D-113, did: the <noscript> line in nine pages, and one sentence in the Docs page's markup; FC-40.1b3a, on purpose: the Docs page draws the controller's documents (the search label, the Technical details block, no "Longer references"); FC-37.6c2, D-113, did: ``data-personal`` on the <main> of Status, Review, Work and Agent Map; FC-37.5c3 did: the statement page's heading in a ``section-heading`` and its <main> marked ``statement``) (FC-31.6, the redesign, updates them deliberately (FC-31.7c2: the Work page after the FC-31.7c header and FC-31.7d activity line), by running the command below at the commit just before its change and
  pasting the new values).  They were made with::

      for p in account admin agent-map dashboard docs review skills status sign-in projects-need-sign-in; do
          printf '%s ' "$p"; git show c73caa0:src/forgecommand/templates/$p.html | sha256sum
      done

  (``git show`` prints the page file byte for byte; before this change the service decoded it as UTF-8 and encoded it again, which gives the same bytes.)
* The fail-closed table: a page with no marker, two, a malformed one, an unknown link, a bad value, or a chrome that already marks a link raises ``ValueError`` naming the page.
* One source: only ``chrome.html`` holds the safety bar and the project list; no page file carries a copy; nothing serves the fragment, and no marker reaches a browser.
"""
from __future__ import annotations

import hashlib
import http.client
import unittest
from importlib.resources import files

from forgecommand import pages, service
from tests import fast_fixtures
from tests.test_dashboard_actions import ActionWorld
from tests.test_intent_transports import call

GOLDEN = {      # (R23-TASK-DETAIL, on purpose: the Status page gained the task details panel, and the task ids in its timeline and cancellation log link to it) (R22-DASHBOARD-POLISH-1 part B,on purpose: the sidebar has one Skills and Tools entry, and the Docs page lost its search note and source fold) (R22-DASHBOARD-POLISH-1, on purpose: the banner, the footer notes and the time zone line left the pages, and the Status help marks the state names) (FC-PX-9 W3: every page with the chrome changes because the sidebar gained the Environments link (admin-only, hidden until the controller says the reader is an administrator), and shell.js carries its rule; FC-31.9b: admin follows the five tabs; FC-31.8d: the digests of the pages with the chrome follow the new Review link and its badge; sign-in pages have no chrome; FC-31.9g, P2-04: the sign-in page carries the emergency steps itself, no link to /docs; P2-10: Status says what Stopped, Blocked and Needs a person mean; M2-PART2: Status joins fc-refusal-words, fc-p10-05 and fc-status-ack-words)
    "account": "a9da6e43084cc1602e340f004e9ad8fb65b58e47da64fcc3214f487cfb348f3b",
    "admin": "a15ac4bbef77023ee742c1d88e77ece6f892b1102705339d090374261968c37b",      # row 90-92 rename (on purpose): the card is titled Skills and Tools;PX1-JOINFIX2: the adapter step-up password field's eye button; PX-1f-3: Adapters card and sheet; PX-1d: Plan templates card; PX-1c: Security assessments card; FC-H3-ADMIN-WORDING: tab "Your session"; m2-final: 11r Agent setup card; m2-part2: PX-7 W1 Maintenance tab
    "agent-map": "060390c038557656e97dd02e88bf549568eeaa6090ce42bbb4f01f5186500eb0",      # (stepup-words, on purpose: the step-up sentence has an id so the page can name only the factors the account has) (R23-HIGH-RISK-HOLD, on purpose: the Release plan sheet asks for a reason and a password or code, and its password field has the show/hide button) (R22-STATUS-TRUTH, on purpose: the help, the line words, the attempt record sentences and the configured agent's note and links say what is true)
    "dashboard": "04cedc4759216d4e18ce3c3ec767a301ef2395a885845f5af2084f6f88f725d8",      # (RC-COUNTER-COMMA, on purpose: the message and direction counters write 20,000; before that, batch 77, on purpose: RC-PROJECT-CLOUD-MERGE cloud access line in the project view header and on the start screen, with RC-START-WORDS-2 ask-an-administrator box as a short state line with an information icon)
    "docs": "b02c49811c8270623bf981d62f3dcd551f8af5200499347aedfe34b071c91f9a",      # (row 126, on purpose: the subtitle names uploaded, synced and mounted documents)
    "environments": "ae8a57becbd65cbd7524e05090a971ca56bb66dd862f993d5780de2c77aabd79",      # (new-intro, on purpose: the New environment sentence has an id so the page can name only the factor the account has) (more-words, on purpose: the list note says the left-out confirmed environments are the older ones, that they can appear when listed ones are queued, and that one never queued stays out) (confirmed-more, on purpose: the list note says the 100 newest confirmed environments are listed and that the page says how many more there are) (stepup-words, on purpose: the Confirm intro has an id so the page can name only the factors the account has)R23-ENV-POLISH item 4 (on purpose): Draft the plan asks before it replaces edits, a note says typing is paused while a request runs, and the admin lines of New environment stand in their own block; R23-ENV-DESCRIPTION (on purpose): the note above the Description box now says each part receives it (ECO-D-241); ECO-D-236 (on purpose): the admin session rule names withdrawing; ECO-D-240 (on purpose): the list note says every confirmed environment is listed; R22-ENVIRONMENTS (on purpose): the list's admin session line stands a row's gap above the list; R22-ENVIRONMENTS (on purpose): the list says its true order and what its limit leaves out; R22-ENVIRONMENTS (on purpose): the page says that its steps need an admin session;R22-WORDING-2 (on purpose):the draft button reads "Apply the changes"; R22-WORDING-1 (on purpose):the draft heading reads "Review and change the draft"; FC-PX-9 W3: the new Environments page
    "review": "dfaef5a3ba4014d1ae7d1ef3f7ba0f5f838f66fbfa56565bfee3fd2e373ca8f5",      # (RC-DECISION-PATH W4, on purpose: the decision window is a three-row grid with a head and a foot, the heading has an id so the not-found page can retitle it, and the back link is a plain text link)
    "skills": "45d194a8e111a27b362f600f09ff95fa3e9e5d76dcb0e1358d0bf03c26665a7c",      # (stepup-words, on purpose: the approvals intro wraps the factor words in a span the page can fill) (row 126, on purpose: the connection address is http or https, with a note on what http allows) m2-int5: FC-45c starter offers + FC-31.9d Tool connections anchor; PX-1e: the Add a skill button and sheet
    "status": "ad72fb32a81c0f4d46ad32a5f20c1ae72adbd855af7ddfba4fb63fe59b1aa3b7",     # (RC-HEALTH-BUTTON, on purpose: the tiles note is the button alone, with no sentence before it, issue 200) (R22-STATUS-TRUTH, on purpose: the sentences for failed reads, running, published and integrated work, job lists, qualifying and requalify progress say only what is known; RC-STATUS-REQUESTS-3: the card is Active work, grouped by request)
    "sign-in": "6a3238d1159314408a584689b53c65fd58053d7bb51123a64b7a561a1bbff96c",      # setup-leftovers item 4, on purpose: the setup form's remember row is an info-line row; m2-final: c30eac34 emergency link block + 180e831a emergency steps; L-WEB-b (on purpose): the emergency link field says what it shows (UI-14)
    "projects-need-sign-in": "a537bb6676ce6db5a91f98caa1d5d5355ee26fe3889369ba2a0b7024bba01cba",      # ECO-D-560, on purpose: the Status page button row carries the shared message card action class; RC-FIRST-RUN, on purpose: the advice names the guided command `setup api-listener --plan`, no web_tls; R25, on purpose: the sign-in advice is shorter and the flag stays on one line; row 127, on purpose: the example listener address is one a default setup accepts, and the page says what another address needs
}
SERVED = {      # the module constant the service serves each page from
    "account": "ACCOUNT_PAGE", "admin": "ADMIN", "agent-map": "AGENT_MAP", "dashboard": "DASHBOARD", "docs": "DOCS_PAGE", "environments": "ENVIRONMENTS_PAGE", "review": "REVIEW", "skills": "SKILLS_PAGE", "status": "STATUS",
    "sign-in": "SIGN_IN_PAGE", "projects-need-sign-in": "PROJECTS_NEED_SIGN_IN_PAGE",
}
TEMPLATES = files("forgecommand").joinpath("templates")
CHROME = pages.fragment()
NOSCRIPT = CHROME.split("\n", 1)[0]      # FC-37.6c1 (D-113): the first line of the fragment is the <noscript> line
GOOD = '<html>\n  <!-- chrome current="tab-status" value="page" -->\n</html>\n'


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class GoldenPagesTests(unittest.TestCase):
    def test_the_table_covers_the_nine_chrome_pages_and_the_two_without(self) -> None:
        self.assertEqual(set(pages.CHROME_PAGES) | {"sign-in", "projects-need-sign-in"}, set(GOLDEN))
        self.assertEqual(set(GOLDEN), set(SERVED))

    def test_each_composed_page_is_the_byte_for_byte_page_of_the_baseline(self) -> None:
        for name, digest in GOLDEN.items():
            with self.subTest(name):
                self.assertEqual(digest, sha(pages.page(name)))

    def test_the_service_serves_those_bytes(self) -> None:
        for name, digest in GOLDEN.items():
            with self.subTest(name):
                self.assertEqual(digest, sha(getattr(service, SERVED[name])))

    def test_a_page_without_chrome_goes_through_unchanged(self) -> None:
        for name in ("sign-in", "projects-need-sign-in"):
            with self.subTest(name):
                self.assertEqual(TEMPLATES.joinpath(f"{name}.html").read_bytes().decode("utf-8"), pages.page(name))

    def test_the_composed_text_has_no_marker_and_one_current_link(self) -> None:
        for name in pages.CHROME_PAGES:
            with self.subTest(name):
                text = pages.page(name)
                self.assertNotIn("<!-- chrome", text)
                self.assertEqual(1, text.count(" aria-current="))


class FailClosedTests(unittest.TestCase):
    CASES = (
        ("no marker", "status", "<html>\n</html>\n"),
        ("two markers", "status", GOOD + GOOD),
        ("a marker of another shape", "status", '<!-- chrome tab-status -->'),
        ("a marker with extra words", "status", '<!-- chrome current="tab-status" value="page" extra="x" -->'),
        ("an unknown link", "status", '<!-- chrome current="tab-nowhere" value="page" -->'),
        ("a link that is not a link of the chrome", "status", '<!-- chrome current="nav-project-list" value="page" -->'),
        ("a bad value", "status", '<!-- chrome current="tab-status" value="yes" -->'),
        ("an empty value", "status", '<!-- chrome current="tab-status" value="" -->'),
        ("a marker inside the text of a second marker", "status", '<!-- chrome current="tab-status" value="page" --><!-- chrome'),
    )

    def test_every_case_raises_naming_the_page(self) -> None:
        for what, name, text in self.CASES:
            with self.subTest(what):
                with self.assertRaises(ValueError) as caught:
                    pages.compose(name, text, CHROME)
                self.assertIn(repr(name), str(caught.exception))

    def test_a_page_that_must_carry_the_chrome_may_not_leave_it_out_but_another_page_may(self) -> None:
        for name in pages.CHROME_PAGES:
            with self.subTest(name):
                with self.assertRaises(ValueError) as caught:
                    pages.compose(name, "<html></html>", CHROME)
                self.assertIn(repr(name), str(caught.exception))
        self.assertEqual("<html></html>", pages.compose("sign-in", "<html></html>", CHROME))

    def test_a_chrome_that_already_marks_a_link_is_refused(self) -> None:
        marked = CHROME.replace('<a id="tab-status" href="/status"', '<a id="tab-status" href="/status" aria-current="page"')
        self.assertNotEqual(CHROME, marked)
        with self.assertRaises(ValueError) as caught:
            pages.compose("status", GOOD, marked)
        self.assertIn("'status'", str(caught.exception))

    def test_a_link_the_chrome_has_twice_is_refused(self) -> None:
        doubled = CHROME + CHROME
        with self.assertRaises(ValueError) as caught:
            pages.compose("status", GOOD, doubled)
        self.assertIn("'status'", str(caught.exception))

    def test_the_marker_is_replaced_in_place_and_the_value_goes_after_the_href(self) -> None:
        text = pages.compose("status", GOOD, CHROME)
        self.assertTrue(text.startswith("<html>\n  " + NOSCRIPT + "\n<div class=\"sidebar\""))
        self.assertTrue(text.endswith("</header>\n</html>\n"))
        self.assertEqual(1, text.count('<a id="tab-status" href="/status" aria-current="page">'))

    def test_the_review_page_marks_review_with_page_and_no_other_link(self) -> None:      # (FC-31.8d: it marked Work with "true" before the Review link existed)
        text = pages.page("review")
        self.assertEqual(1, text.count('<a id="tab-review" href="/review" aria-current="page">'))
        self.assertEqual(1, text.count(" aria-current="))

    def test_a_broken_page_stops_the_service_from_loading(self) -> None:
        """The service composes its pages when it is imported; a broken page raises there, not for a visitor."""
        source = (files("forgecommand").joinpath("service.py")).read_text(encoding="utf-8")
        for name in pages.CHROME_PAGES:
            self.assertIn(f'pages.page("{name}")', source, name)


class OneSourceTests(unittest.TestCase):
    def html_files(self) -> dict[str, str]:
        return {path.name: path.read_text(encoding="utf-8") for path in TEMPLATES.iterdir() if path.name.endswith(".html")}

    def test_only_the_fragment_holds_the_safety_bar_and_the_project_list(self) -> None:
        found = self.html_files()
        self.assertIn("chrome.html", found)
        for marker in ('id="safety-bar"', 'id="nav-project-list"', 'class="sidebar"', 'class="topbar"', 'id="bar-sheet"'):
            with self.subTest(marker):
                self.assertEqual(["chrome.html"], sorted(name for name, text in found.items() if marker in text))

    def test_every_chrome_page_has_one_marker_and_the_two_others_have_none(self) -> None:
        for name, text in self.html_files().items():
            with self.subTest(name):
                stem = name[:-len(".html")]
                self.assertEqual(1 if stem in pages.CHROME_PAGES else 0, text.count("<!-- chrome"))

    def test_the_fragment_is_the_whole_block_from_the_sidebar_to_the_end_of_the_header(self) -> None:
        self.assertTrue(CHROME.startswith(NOSCRIPT + '\n<div class="sidebar" id="sidebar">'))      # (FC-37.6c1: the line for scripting off comes first)
        self.assertTrue(CHROME.endswith("</header>"))
        self.assertEqual(1, CHROME.count('<div class="sidebar"'))
        self.assertEqual(1, CHROME.count("</header>"))
        self.assertNotIn(" aria-current", CHROME)


class ServedPagesTests(ActionWorld):
    def fetch(self, path: str) -> tuple[int, dict, object]:
        return call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", path)

    def test_every_page_address_serves_a_golden_page_with_no_marker(self) -> None:
        for path, name in (("/work", "dashboard"), ("/status", "status"), ("/agent-map", "agent-map"), ("/admin", "admin"), ("/account", "account"), ("/docs", "docs"),
                           ("/environments", "environments"), ("/skills", "skills"), ("/review/rq-0123456789abcdef", "review"), ("/review", "review")):
            with self.subTest(path):
                status, headers, body = self.fetch(path)
                self.assertEqual(200, status)
                self.assertEqual("text/html; charset=utf-8", headers["content-type"])
                self.assertEqual(GOLDEN[name], hashlib.sha256(body).hexdigest())
                self.assertNotIn(b"<!-- chrome", body)

    def test_nothing_serves_the_fragment(self) -> None:
        for path in ("/chrome.html", "/assets/chrome.html", "/templates/chrome.html", "/assets/chrome", "/chrome", "/assets/chrome.html?x=1", "/assets/../chrome.html"):
            with self.subTest(path):
                self.assertNotEqual(200, self.fetch(path)[0])

    def test_the_service_never_reads_the_fragment_itself(self) -> None:
        source = (files("forgecommand").joinpath("service.py")).read_text(encoding="utf-8")
        self.assertNotRegex(source, r"joinpath\([^)]*chrome")      # (only forgecommand.pages reads the fragment)


if __name__ == "__main__":
    unittest.main()
