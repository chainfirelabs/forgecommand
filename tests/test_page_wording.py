"""F-102: page wording the operator asked for, and the Work page's "User attention required" section naming whose attention each item needs.

Wording (read from the real templates): the old words are gone and the new ones are in place, the sentences that were removed are removed and the rest of their
paragraphs stay.  The controller says, for every item it lists, who can act on it (``needs.who``): the reader, an operator, or an administrator; the page only turns that
into words, as text, with the signed-in person's account name.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from tests import fast_fixtures
from tests.account_world import LevelWorld
from tests.test_admin_pages import run_node
from tests.test_collapsible_cards import STATUS_BASE, finish, status_scenario
from tests.test_info_toggles import load
from tests.test_request_pages import DASHBOARD_SCENARIO
from tests.composed_pages import page_text


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def read(name: str) -> str:
    return page_text(name)


class WordingTests(unittest.TestCase):
    def test_the_admin_cards_use_the_new_titles(self) -> None:
        script, html = read("admin.js"), read("admin.html")
        self.assertNotIn("What these are", script)
        self.assertEqual(4, script.count("'What are these?'"))
        self.assertIn("infoCard('Enforced'", script)
        self.assertNotIn("'In force'", script)
        self.assertIn("aboutCard('What are these?',view.words)", script)
        self.assertNotIn("machines that connect to this controller", script)
        for old in ("Who can see which project", "Machines that connect to this controller"):
            self.assertNotIn(old, html)
        self.assertEqual(2, html.count("Control who can see a project"))                # the title and its "needs you" label
        self.assertEqual(2, html.count("Connected machines"))
        headings = [element["text"].strip() for element in load("admin.html").elements if element["tag"] == "span" and "card-title" in element["classes"]]
        self.assertIn("Control who can see a project", headings)
        self.assertIn("Connected machines", headings)

    # DOC-14: one name per thing in what people read.  The main page is the Work page, the site is ForgeCommand or the pages, a person's unit of work is a project and
    # its requests; a repository is named only where an id or path is typed.  Code comments, ids, file names and data keys keep their old words, so comments are removed first.
    RETIRED_WORDS = ("the dashboard", "this dashboard", "Dashboard address", "dashboard address", "Dashboard loaded", "Loading dashboard", "Back to the dashboard",
                     "work item", "Work item", "a lower may", "this lower would", "Choose a repository or name", "A project (a repository id)")
    CHECKED_PAGES = ("dashboard.html", "dashboard.js", "admin.html", "admin.js", "admin-refusal.html", "api-not-found.html", "api-needs-sign-in.html", "status.html", "status.js",
                     "review.html", "review.js", "account.html", "account.js", "sign-in.html", "sign-in.js", "fleet.js", "agent-map.html", "agent-map.js", "environments.html",
                     "environments.js", "skills.html", "skills.js", "docs.html", "docs.js", "sidebar.js", "chrome.html", "projects-need-sign-in.html")

    def test_retired_words_are_gone_from_what_people_read(self) -> None:
        import re
        for name in self.CHECKED_PAGES:
            visible = re.sub(r"/\*.*?\*/", "", read(name), flags=re.S)
            for old in self.RETIRED_WORDS:
                with self.subTest(page=name, word=old):
                    self.assertNotIn(old, visible)

    def test_the_new_words_are_in_place(self) -> None:
        refusal, missing, sign_in = read("admin-refusal.html"), read("api-not-found.html"), read("api-needs-sign-in.html")
        self.assertIn('<a class="button-link" href="/work">Go to Work</a>', refusal)
        links = refusal[refusal.index('id="refusal-links"'):]
        self.assertEqual(1, links[:links.index("</p>")].count("<a "))                      # one link, to Work
        self.assertNotIn('href="/dashboard"', refusal)
        self.assertIn("are on the Work page.", missing)
        self.assertIn(">Open the Work page</a>", missing)
        self.assertIn("<h1>For the Work page and scripts</h1>", sign_in)
        self.assertIn(">Open the Work page</a>", sign_in)
        script, work, status, status_script = read("admin.js"), read("dashboard.js"), read("status.html"), read("status.js")
        self.assertIn("Address of the pages for the QR code", script)
        self.assertIn("Add an address of the pages", script)
        self.assertIn("a lower limit may mean some models are checked again first", script)
        self.assertIn("Asking the controller what lowering this limit would do", script)
        self.assertIn("{value:'project',label:'A project (its id)'}", script)
        self.assertIn("Choose a project or name a new one first.", work)
        self.assertIn("'Project for this work'", work)
        self.assertIn("Work page loaded.", work)
        self.assertIn("A project is one repository and the requests made for it.", read("dashboard.html"))
        self.assertEqual(2, status.count("Active work"))
        self.assertIn("const UNNAMED='Unnamed request';", status_script)
        self.assertIn("const LOG_HEADERS=['When','Request',", status_script)

    def test_the_admin_page_has_no_footer_note(self) -> None:
        html = read("admin.html")
        self.assertNotIn("Hiding a button here never limits anyone", html)
        self.assertNotIn("Every change on this page is shown first", html)      # issue row 89

    def test_the_account_page_says_your_user_account_and_has_no_footer_note(self) -> None:
        html = read("account.html")
        self.assertIn('<p class="eyebrow">ACCOUNT</p><h2 id="who-heading">Your user account</h2>', html)
        for old in ("Who is signed in", '<p class="eyebrow">YOU</p>'):
            self.assertNotIn(old, html)
        self.assertNotIn("Hiding a button here never limits anyone", html)
        self.assertNotIn("stored only as a salted hash", html)      # issue row 83

    def test_the_status_page_has_no_more_detail_wrapper_and_three_ordinary_cards(self) -> None:
        html = read("status.html")
        for gone in ("more-detail", "More detail", "<details", "Open this section"):
            self.assertNotIn(gone, html)
        page = load("status.html")
        ids = {element["attrs"]["id"]: element for element in page.elements if "id" in element["attrs"]}
        for key, title in (("counts", "Exact work counts"), ("active", "Active work"), ("local", "Integration and publication")):
            self.assertEqual(title, ids[f"{key}-heading"]["text"].strip())
            self.assertEqual("false", ids[f"card-{key}-toggle"]["attrs"]["aria-expanded"])
            self.assertTrue(ids[f"card-{key}-body"]["hidden"])
        self.assertIn("Detail unavailable", html)                                       # the notice stays, outside every card
        unavailable = ids["unavailable"]
        self.assertNotIn("card", unavailable["classes"])
        self.assertIn('id="card-counts-body"', html)
        self.assertLess(html.index('id="card-counts-body"'), html.index("the controller snapshot"))
        self.assertLess(html.index("the controller snapshot"), html.index('id="card-active"'))     # the machine-readable link sits in the work-counts card

    def test_the_work_page_has_a_line_under_the_headline_and_the_section_title(self) -> None:
        # FC-31.5 (D-108): "Ask or request" and its line are replaced by the "New project" headline and the one-line explanation from the approved screen; the longer explanation stays behind the button
        html = read("dashboard.html")
        self.assertIn('<p id="work-lead" class="start-lead">Ask a question or describe the work</p>', html)       # RC-START-WORDS: the lead is a short label; its explanation is in work-help
        self.assertIn("A project is one repository and the requests made for it.</p>", html)
        self.assertNotIn("Ask a question, start a project or edit an existing project", html)
        self.assertLess(html.index('id="greeting"'), html.index('id="work-lead"'))
        self.assertLess(html.index('id="work-lead"'), html.index('id="work-help"'))            # the longer explanation stays behind the information button
        self.assertIn('aria-controls="work-help"', html)
        self.assertIn('<p id="work-help" class="info-text" hidden>', html)
        page = load("dashboard.html")
        lead = next(element for element in page.elements if element["attrs"].get("id") == "work-lead")
        self.assertFalse(lead["hidden"])
        self.assertFalse(lead["in_info"])
        self.assertIn('<span id="needs-heading" class="card-title">User attention required</span>', html)      # (the title of a collapsed line, as on the Status page)
        for gone in ("WAITING ON YOU", ">What needs you<"):
            self.assertNotIn(gone, html)


class NoSpacedDashTests(unittest.TestCase):
    """No template shows a spaced long dash between words; comments and CSS are not shown, so they are skipped."""

    DASH = " " + chr(0x2014) + " "

    @staticmethod
    def visible_lines(name: str, text: str) -> list[tuple[int, str]]:
        if name.endswith(".html"):
            text = re.sub(r"<!--.*?-->", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
            text = re.sub(r"<style\b.*?</style>", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
        else:
            text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
            text = re.sub(r"(?m)^\s*//.*$|(?<=[\s;{}])//\s.*$", "", text)
        return list(enumerate(text.splitlines(), start=1))

    def test_no_template_line_holds_a_spaced_long_dash(self) -> None:
        folder = Path(__file__).resolve().parent.parent / "src" / "forgecommand" / "templates"
        found = []
        for path in sorted(folder.iterdir()):
            if path.suffix not in (".html", ".js"):
                continue
            for number, line in self.visible_lines(path.name, path.read_text(encoding="utf-8")):
                if self.DASH in line or "\\" + "u2014" in line or "&" + "mdash;" in line:
                    found.append(f"{path.name}:{number}")
        self.assertEqual([], found, "templates with a spaced long dash in shown text: " + ", ".join(found))


class WhoNeedsItTests(LevelWorld):
    """The controller says who can act on each attention item (``needs.who``), from the same rules that decide the choices."""

    def item(self, device: str) -> dict:
        self.set_state(self.tasks[0], "HUMAN_APPROVAL_REQUIRED")
        attention = self.read(device, "/api/v1/attention")[1]
        return next(item for item in attention["items"] if item["subject"] == self.tasks[0])

    def test_a_reader_who_can_decide_is_told_it_is_theirs(self) -> None:
        self.grant("Dana", "approve")
        self.assertEqual({"who": "viewer"}, self.item("dana-phone")["needs"])
        self.assertEqual({"who": "viewer"}, self.item("alice-phone")["needs"])

    def test_an_administrator_sees_their_own_name_on_everything(self) -> None:
        self.assertEqual({"who": "viewer"}, self.item("root-phone")["needs"])

    def test_a_reader_who_lacks_the_level_is_told_an_administrator_is_needed_and_still_sees_the_item(self) -> None:
        for level, who in (("read", "administrator"), ("edit", "administrator"), ("review", "viewer"), ("approve", "viewer")):
            with self.subTest(level=level):
                self.grant("Dana", level)
                expected = {"who": who} if level == "approve" else {"who": who, "withheld": True}      # (below approve, some choice is left out for this reader, and the answer says so)
                self.assertEqual(expected, self.item("dana-phone")["needs"])       # at edit level only Cancel is left, which is not the decision the item waits for
        self.grant("Dana", "read")
        shown = self.item("dana-phone")
        self.assertEqual([], shown["choices"])                                        # shown without a button, so the person knows what they are waiting for
        self.assertEqual("administrator", shown["needs"]["who"])
        self.assertIs(True, shown["needs"]["withheld"])


class CapabilityWordingTests(unittest.TestCase):
    """FC-20.6 (D-058): the plain-English words of the Skills and tool connections card, the project section and the step disclosure.  Plain words (D-017): no protocol or tool-chain jargon."""

    def new_part(self, name: str, start: str, end: str) -> str:
        source = read(name)
        return source[source.index(start):source.index(end)]

    def test_the_admin_card_has_its_title_once_and_its_add_button_and_the_words_for_what_stays_at_the_workstation(self) -> None:
        html, script = read("admin.html"), read("admin.js")
        self.assertEqual(2, html.count('class="card-title">Skills and Tools</span>') + html.count('"Skills and Tools: needs you"'))      # the title and its "needs you" label
        self.assertNotIn("Skills and tool connections", html)
        self.assertIn('<button id="capabilities-add-connection" type="button">Add a tool connection</button>', html)
        headings = [element["text"].strip() for element in load("admin.html").elements if element["tag"] == "span" and "card-title" in element["classes"]]
        self.assertIn("Skills and Tools", headings)
        card = self.new_part("admin.js", "function renderCapabilities()", "/* ---- repository groups, policies and limits")
        for words in ("aboutCard('About Skills and Tools'","'Adding a skill, and setting a program'", "'what needs the workstation'", "'For example: '", "There are no skills yet.", "There are no tool connections yet.",
                      "Nothing is assigned yet, so no step is given a skill or a tool connection.", "The emergency administrator cannot change skills or tool connections.",
                      "The skills and tool connections are not available."):
            self.assertTrue(words in card, words)
        self.assertIn("An enabled skill that is assigned to a step is placed in its working copy as read-only reference files, and only if it passes its checks for the agent tool that runs the step.", card)
        self.assertIn("A tool connection is loaded for a step only when it lists a tool that can be called (accepted, and marked read-only by an administrator); until then it is recorded as assigned, and nothing starts or reaches it. A probe is the other time a program is started or an address reached. A deny always wins over an allow.", card)
        self.assertEqual(4, script.count("'What are these?'"))                              # the new card does not reuse the old title

    def test_the_words_on_each_card_say_what_was_checked_how_it_is_reached_and_that_a_started_server_is_not_checked(self) -> None:
        script = self.new_part("admin.js", "const CAP_STATUS_WORDS", "function addConnection()")
        for words in ("'Skill · '", "'Checks: '", "'For the agent tool '", "' (by an older version of the checks)'", "'Problem: '", "'Tool connection · '", "'Health: '",
                      "It names a stored key (the key is never shown here).", "It names no stored key.", "(names only; they grant nothing)", "(declarations only: they grant nothing)",
                      "registered, not enabled", "'Disable'", "'Enable'", "'Check'", "'Probe'", "'Accept the tools'", "'Assign'", "'Unassign'", "'Remove'"):
            self.assertTrue(words in script, words)
        from forgecommand import capability_views, mcp_probe
        self.assertIn("workstation command line", capability_views.SKILL_ADD_WORDS)
        self.assertIn("workstation command line", capability_views.PROGRAM_WORDS)
        self.assertTrue(mcp_probe.NOT_CHECKED_STDIO.startswith("not checked"))
        for jargon in ("MCP", "lint", "Lint", "adapter identity", "digest of", "JSON"):
            self.assertFalse(jargon in script, jargon)

    def test_the_work_page_section_and_the_step_disclosure_use_plain_titles(self) -> None:
        html = read("dashboard.html")
        self.assertIn('<h2 id="project-capabilities-heading">Skills and Tools for your projects</h2>', html)
        self.assertLess(html.index('id="needs-heading"'), html.index('id="project-capabilities-heading"'))
        part = self.new_part("dashboard.js", "const CAPS={", "function taskRow(")
        for words in ("You can change these: you have the edit level on ", "You can see these but not change them. Changing them needs the edit level on ",
                      "It names a stored key. Changing it here needs an operator or administrator account with the edit level on this project.", "No attempt has started for this step yet, so nothing has been given to it.",
                      "No skills, tool connections or directories were given to this step.", "Directories (read-only, with everything under them)", "What this step was given could not be read.", "This step is not known to you, so nothing can be shown about it.",
                      "Skills (read-only reference files placed in the step\\'s working copy)", "A tool connection is loaded only when it lists a tool that can be called; the others were recorded as assigned, and none was started or reached for this step.",
                      "The step went on without any skills.", "Review the assignment", "Say which "):
            self.assertTrue(words in part, words)
        self.assertNotIn("not access to folders", part)          # row 128: the list now draws the directories, so it no longer says it leaves them out
        self.assertIn("el('summary','','Skills given to this step')", part)
        self.assertIn("row.append(stepSkills(task));", read("dashboard.js"))
        for jargon in ("MCP", "lint", "Lint", "packet"):
            self.assertFalse(jargon in part, jargon)


DASHBOARD_BASE = DASHBOARD_SCENARIO.split("(async()=>{")[0]


class WorkPageAttentionTests(unittest.TestCase):
    def run_work(self, session_extra: str, items: str) -> dict:
        scenario = DASHBOARD_BASE + f"""
(async()=>{{
  routes['/api/v1/session']=Object.assign({{principal_id:'phone',scopes:['read'],actions:['task.approve','task.cancel']}},{session_extra});
  routes['/api/v1/attention']={{items:{items}}};
  run(process.argv[1],'/dashboard',routes);
  await sleep(200);
  const target=ids['needs-you'];
  const cards=all(target,n=>n.tag==='article');
  const out={{cards:cards.map(c=>c.textContent),lines:all(target,n=>n.className==='needs-who').map(n=>n.textContent),tags:all(target,n=>n.tag==='b').length}};
  console.log(JSON.stringify(out));process.exit(0);
}})();
"""
        return run_node(self, scenario, "dashboard.js")

    ITEMS = """[
      {kind:'APPROVAL',subject:'T-1',title:'Task T-1 is waiting for your decision',needs:{who:'viewer'},facts:[],evidence:[],choices:[{key:'a',label:'Approve',effect:'x',intent:'task.approve',target:'T-1',human_only:true,needs_reason:true,default_reason:'ok',precondition_digest:'p'.repeat(64),params:{}}]},
      {kind:'APPROVAL',subject:'T-2',title:'Task T-2 is waiting for a decision',needs:{who:'administrator'},facts:[],evidence:[],choices:[]},
      {kind:'QUALIFICATION',subject:'qualification',title:'A model qualification needs action',needs:{who:'operator'},facts:[],evidence:[],choices:[]}]"""

    def test_an_item_for_the_viewer_names_them_and_an_administrator_item_says_so_to_everyone_else(self) -> None:
        seen = self.run_work("{account:{name:'Alex',role:'operator',state:'active'}}", self.ITEMS)
        self.assertEqual(["Needs Alex's attention", "Needs an administrator's attention", "Needs an operator's attention"], seen["lines"])
        self.assertEqual(3, len(seen["cards"]))
        self.assertIn("Task T-2 is waiting for a decision", seen["cards"][1])                      # shown to a non-administrator, so they know what they wait for

    def test_an_administrator_sees_their_own_name_and_a_device_without_an_account_is_addressed_as_you(self) -> None:
        admin = self.run_work("{account:{name:'Root',role:'admin',state:'active'}}", self.ITEMS.replace("who:'administrator'", "who:'viewer'").replace("who:'operator'", "who:'viewer'"))
        self.assertEqual(["Needs Root's attention"] * 3, admin["lines"])
        nobody = self.run_work("{account:null}", self.ITEMS)
        self.assertEqual(["Needs your attention", "Needs an administrator's attention", "Needs an operator's attention"], nobody["lines"])

    def test_a_name_is_set_as_text_and_never_as_markup(self) -> None:
        seen = self.run_work("{account:{name:'<b>Alex</b> & co',role:'operator',state:'active'}}", self.ITEMS)
        self.assertEqual("Needs <b>Alex</b> & co's attention", seen["lines"][0])
        self.assertEqual(0, seen["tags"])
        script = read("dashboard.js")
        self.assertNotIn("innerHTML", script)
        self.assertIn("el('span','needs-who',whoNeeds(item))", script)

    HIDDEN = """[
      {kind:'APPROVAL',subject:'T-3',title:'Task T-3 is waiting for a decision',needs:{who:'administrator',withheld:true},facts:[],evidence:[],choices:[]},
      {kind:'EMERGENCY_STOP',subject:'controller',title:'The emergency stop is on',needs:{who:'operator',withheld:true},facts:[],evidence:[],choices:[]},
      {kind:'CONFIGURATION_BLOCKED',subject:'health:x',title:'A setting needs attention',needs:{who:'administrator'},facts:[],evidence:[],choices:[]}]"""

    def test_a_button_left_out_for_the_access_level_is_not_called_a_workstation_change(self) -> None:
        cards = self.run_work("{account:{name:'Alex',role:'collaborator',state:'active'},actions:['task.approve','work.submit']}", self.HIDDEN)["cards"]
        for card in cards[:2]:
            self.assertNotIn("needs a change on the workstation", card)
        self.assertIn("Your access level does not include this, so there is no button for you here. Someone with the access it needs, such as an administrator, can act on it.", cards[0])
        self.assertIn("Your access level does not include this, so there is no button for you here. An operator or an administrator can act on it.", cards[1])
        self.assertIn("This needs a change on the workstation (configuration, a credential or a model), so there is no button for it.", cards[2])      # nothing was left out: it never had a button

    def test_a_read_only_device_is_named_as_the_reason_a_button_may_be_missing(self) -> None:
        cards = self.run_work("{account:{name:'Alex',role:'operator',state:'active'},actions:[]}", self.HIDDEN)["cards"]
        self.assertIn("This device is read-only, so there is no button for you here. On a full device of your account, a button shows if your access includes this.", cards[0])
        self.assertIn("This needs a change on the workstation", cards[2])


class SnapshotCardsTests(unittest.TestCase):
    def run_status(self, body: str) -> dict:
        return run_node(self, finish(status_scenario(body, STATUS_BASE)), "status.js")

    def test_the_snapshot_is_read_on_page_open_and_again_at_once_when_a_detail_card_is_opened(self) -> None:
        seen = self.run_status("""
          startStatus();await sleep(250);
          const asked=()=>fetches.filter(f=>f.url.startsWith('/api/v1/dashboard')).length;
          out.before=asked();out.counts=stateOf(E('card-counts'));
          press(toggleOf(E('card-counts')));await sleep(120);
          out.after=asked();out.summary=stateOf(E('card-counts')).summary;out.active=stateOf(E('card-active')).summary;out.text=E('counts').textContent;
          press(toggleOf(E('card-active')));await sleep(60);
          out.second=asked();
        """)
        self.assertEqual(1, seen["before"])                                                  # (D-116: the four count cards need its numbers on page open, so it is read before any card is opened)
        self.assertEqual(("false", True), (seen["counts"]["expanded"], seen["counts"]["bodyHidden"]))
        self.assertGreater(seen["after"], seen["before"])                                    # opening a detail card reads it again at once
        self.assertEqual("2 requests", seen["summary"])
        self.assertEqual("0 tasks", seen["active"])
        self.assertIn("Waiting to start", seen["text"])
        self.assertGreater(seen["second"], seen["after"])                                    # opening another detail card reads it again at once

    def test_when_the_snapshot_cannot_be_read_the_notice_is_visible_on_open_outside_the_cards(self) -> None:
        seen = self.run_status("""
          startStatus({'/api/v1/dashboard':()=>response(500,{})});await sleep(250);
          out.before=E('unavailable').hidden;
          press(toggleOf(E('card-counts')));await sleep(150);
          out.after={hidden:E('unavailable').hidden,insideACard:E('unavailable').closest('.card')!==null,text:E('unavailable').textContent};
        """)
        self.assertFalse(seen["before"])                                                      # (shown on page open, with no card opened)
        self.assertFalse(seen["after"]["hidden"])
        self.assertFalse(seen["after"]["insideACard"])
        self.assertIn("Detail unavailable", seen["after"]["text"])


if __name__ == "__main__":
    unittest.main()
