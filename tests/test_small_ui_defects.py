"""FC-37.6c1 (D-113): small defects from the code review.

C1 the Docs Refresh button reloads the guides (a newer answer wins, the same answer redraws nothing, a failed reload keeps what is shown).  C2 the Agent Map's Fleet link and the two fragments
(``#card-<key>`` on Status, ``#prefs-heading`` on Account).  C3 a 403 on the health read has its own words.  C4 the ``<noscript>`` line.  C5 focus returns to "End all my other sessions" after the
sheet closes.  C7 the mutations: each guard removed must fail a test.  (C6, the SSH test race, is in ``test_ssh_machines``.)

The pages run on the small DOM of ``tests/modal_world.py`` (the real served page and the real scripts).
"""
from __future__ import annotations

import http.client
import re
import unittest
from importlib.resources import files

from forgecommand import service
from tests import fast_fixtures
from tests.composed_pages import page_text
from tests.modal_world import run_scenario
from tests.test_dashboard_actions import ActionWorld
from tests.test_intent_transports import call
from tests.test_live_regions import WATCH, patched
from tests.test_modal_sheets import ACCOUNT, BASE, STATUS

TEMPLATES = files("forgecommand").joinpath("templates")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# ------------------------------------------------------------------------------------------------------------------------------------------ C1: Docs
DOCS = BASE + WATCH + r"""
const GUIDES=(first,second)=>({guides:[{id:'start',title:first,summary:'The first guide',sections:[{id:'one',title:'One',blocks:[{type:'p',text:'Alpha words here'}]}]},
  {id:'other',title:second,summary:'The second guide',sections:[]}],references:[],references_note:''});
let ANSWER=()=>[200,GUIDES('Start','Other')];let CALLS=0,SCROLLS=0;
win.scrollTo=()=>{SCROLLS+=1;};
let LASTDATA={guides:[]};
ROUTES=async(url,method,body)=>{
  if(url==='/api/v1/docs'){CALLS+=1;const answer=await ANSWER(CALLS);if(answer[0]!==200)return answer;LASTDATA=answer[1];return [200,{source:'checkout',note:'',documents:answer[1].guides.map(g=>({id:g.id,title:g.title}))}];}
  if(url.startsWith('/api/v1/docs/')){CALLS+=1;const found=LASTDATA.guides.find(g=>url==='/api/v1/docs/'+g.id);return found?[200,found]:[404,{}];}
  return common(url,method,body);};
const title=()=>{const h=$('docs-title');return h?h.textContent:'';};
"""

C1_SAME = r"""
boot(['shell.js','docs.js']);await sleep(300);
BOX=()=>$('docs-article');
const first=kidsOf(),chapters=Array.from($('docs-chapters').children),input=$('docs-search');
input.value='alpha';fire(input,'input');await sleep(100);const hits=Array.from($('docs-results').children);
MUT=0;SCROLLS=0;const before=CALLS;
$('refresh').click();await sleep(200);
out.requested=CALLS-before;out.mutations=MUT;out.articleSame=same(first,kidsOf());out.chaptersSame=same(chapters,Array.from($('docs-chapters').children));out.scrolls=SCROLLS;
out.search=input.value;out.hitsSame=same(hits,Array.from($('docs-results').children))&&hits.length>0;out.hidden=$('docs-unavailable').hidden;
"""

C1_CHANGED = r"""
win.location.hash='#other';
boot(['shell.js','docs.js']);await sleep(300);
out.before=title();
ANSWER=()=>[200,GUIDES('Start','Other, reworded')];
$('refresh').click();await sleep(200);
out.after=title();out.current=$('chapter-other').getAttribute('aria-current');
ANSWER=()=>[200,{guides:GUIDES('Start only','x').guides.slice(0,1),references:[]}];
$('refresh').click();await sleep(200);
out.removed=title();
"""

C1_FAILED = r"""
boot(['shell.js','docs.js']);await sleep(300);
BOX=()=>$('docs-article');
const first=kidsOf();MUT=0;
ANSWER=()=>[500,{}];
$('refresh').click();await sleep(200);
out.still=same(first,kidsOf())&&first.length>0;out.mutations=MUT;out.state=$('docs-state').textContent;out.hidden=$('docs-unavailable').hidden;out.chapters=$('docs-chapters').children.length;
ANSWER=()=>[200,GUIDES('Start','Other')];
$('refresh').click();await sleep(200);
out.recovered=$('docs-state').textContent;
"""

C1_FIRST_FAILED = r"""
ANSWER=()=>[500,{}];
boot(['shell.js','docs.js']);await sleep(300);
out.firstHidden=$('docs-unavailable').hidden;out.firstState=$('docs-state').textContent;out.firstArticle=$('docs-article').textContent;out.firstWords=$('docs-unavailable').textContent;
ANSWER=()=>[200,GUIDES('Start','Other')];
$('refresh').click();await sleep(200);
out.hidden=$('docs-unavailable').hidden;out.title=title();out.chapters=$('docs-chapters').children.length;out.state=$('docs-state').textContent;
"""

C1_OLDER = r"""
boot(['shell.js','docs.js']);await sleep(300);
let release;const held=new Promise(r=>{release=r;});let n=0;
ANSWER=()=>{n+=1;return n===1?held.then(()=>[200,GUIDES('Old answer','Other')]):[200,GUIDES('New answer','Other')];};
$('refresh').click();await sleep(30);$('refresh').click();await sleep(150);
out.newer=title();
release();await sleep(150);
out.afterOlder=title();
"""


def docs(case: unittest.TestCase, body: str, *patches: tuple[str, str, str]) -> dict:
    return run_scenario(case, "docs.html", "/docs", patched(DOCS + body, *patches) if patches else DOCS + body, timeout=120)


class DocsRefresh(unittest.TestCase):
    def test_c1_the_same_answer_redraws_nothing_and_the_search_stays(self) -> None:
        out = docs(self, C1_SAME)
        self.assertEqual({"requested": 2, "mutations": 0, "articleSame": True, "chaptersSame": True, "scrolls": 0, "search": "alpha", "hitsSame": True, "hidden": True}, out)

    def test_c1_a_changed_answer_redraws_and_the_open_guide_stays_open(self) -> None:
        out = docs(self, C1_CHANGED)
        self.assertEqual({"before": "Other", "after": "Other, reworded", "current": "page", "removed": "Start only"}, out)

    def test_c1_a_failed_reload_keeps_the_guides_and_says_they_are_from_earlier(self) -> None:
        out = docs(self, C1_FAILED)
        self.assertTrue(out["still"], out)
        self.assertEqual(0, out["mutations"])
        self.assertIn("could not be refreshed", out["state"])
        self.assertIn("from earlier", out["state"])
        self.assertIn("Select Refresh", out["state"])
        self.assertNotIn("reload the page", out["state"])
        self.assertTrue(out["hidden"])
        self.assertEqual(3, out["chapters"])      # the "Guides" title and the two guides
        self.assertEqual("", out["recovered"])

    def test_c1_a_first_load_that_failed_is_replaced_by_the_guides_at_the_next_refresh(self) -> None:
        out = docs(self, C1_FIRST_FAILED)
        self.assertFalse(out["firstHidden"])
        self.assertEqual("The documents could not be loaded.", out["firstState"])
        self.assertIn("Select Refresh", out["firstArticle"])
        self.assertIn("select Refresh", out["firstWords"])
        self.assertNotIn("reload", out["firstWords"] + out["firstArticle"])
        self.assertEqual({"hidden": True, "title": "Start", "chapters": 3, "state": ""}, {key: out[key] for key in ("hidden", "title", "chapters", "state")})

    def test_c1_an_older_answer_that_arrives_after_a_newer_one_is_ignored(self) -> None:
        out = docs(self, C1_OLDER)
        self.assertEqual({"newer": "New answer", "afterOlder": "New answer"}, out)

    # ---- C7: each guard removed must fail
    def test_c7_without_the_older_answer_check_the_old_answer_wins(self) -> None:
        out = docs(self, C1_OLDER, ("docs.js", "  if(mine!==D.seq)return;\n", ""))
        self.assertEqual("Old answer", out["afterOlder"])

    def test_c7_without_the_same_answer_check_the_article_is_redrawn(self) -> None:
        out = docs(self, C1_SAME, ("docs.js", "if(!first&&raw===D.raw){", "if(false){"))
        self.assertGreater(out["mutations"], 0)
        self.assertFalse(out["articleSame"])


# ------------------------------------------------------------------------------------------------------------------------------------------ C2: deep links
STATUS_WITH_CARDS = STATUS.replace("boot(['shell.js','sidebar.js','fleet.js','status.js'])", "boot(['theme.js','shell.js','sidebar.js','fleet.js','status.js'])")
LINKED = r"""
const cards=()=>win.ForgeCards;
out.open=cards().isOpen('fleet');out.scrolled=$('card-fleet').scrolled||0;
cards().get('fleet').set(false);await win.ForgeShell.refreshNow();await sleep(100);
out.stayedClosed=!cards().isOpen('fleet');
"""
PREFS = r"""
const heading=$('prefs-heading');out.scrolled=heading.scrolled||0;
$('refresh').click();await sleep(200);$('refresh').click();await sleep(200);
out.afterRefreshes=heading.scrolled||0;
"""


class DeepLinks(unittest.TestCase):
    def test_c2_the_agent_map_links_to_the_fleet_card_on_status_and_that_card_exists(self) -> None:
        source = (TEMPLATES / "agent-map.js").read_text(encoding="utf-8")
        links = re.search(r"const AGENT_LINKS=(\[\[.*?\]\]);", source).group(1)
        self.assertEqual("[['/status#jobs-panel','Jobs and their model lists on the Status page'],['/status#card-fleet','Fleet and qualification on the Status page']]", links)
        self.assertIn('id="card-fleet"', page_text("status.html"))
        self.assertNotIn("/admin#card-fleet", source)

    def test_c2_status_with_the_card_fragment_opens_that_card_once(self) -> None:
        out = run_scenario(self, "status.html", "/status", "win.location.hash='#card-fleet';" + STATUS_WITH_CARDS + LINKED)
        self.assertEqual({"open": True, "scrolled": 1, "stayedClosed": True}, out)

    def test_c2_status_without_a_fragment_opens_nothing(self) -> None:
        out = run_scenario(self, "status.html", "/status", STATUS_WITH_CARDS + LINKED.split("cards().get")[0])
        self.assertEqual({"open": False, "scrolled": 0}, out)

    def test_c2_account_with_the_preferences_fragment_scrolls_once_after_load(self) -> None:
        out = run_scenario(self, "account.html", "/account", "win.location.hash='#prefs-heading';" + ACCOUNT + PREFS)
        self.assertEqual({"scrolled": 1, "afterRefreshes": 1}, out)

    def test_c2_account_without_the_fragment_does_not_scroll(self) -> None:
        out = run_scenario(self, "account.html", "/account", ACCOUNT + PREFS)
        self.assertEqual({"scrolled": 0, "afterRefreshes": 0}, out)


# ------------------------------------------------------------------------------------------------------------------------------------------ C3: a 403 on health
BAR = BASE + r"""
let HSTATUS=403;const REPLACED=[];
win.location.replace=path=>{REPLACED.push(path);};
store['forgecommand.token']='fcs1.abc';
ROUTES=(url,method,body)=>url.startsWith('/api/v1/health-summary')?(HSTATUS===200?[200,HEALTH]:[HSTATUS,{}]):common(url,method,body);
boot(['shell.js']);await sleep(300);
"""
FORBIDDEN = r"""
out.state=$('bar-state').textContent;out.health=$('bar-health').textContent;out.redirects=REPLACED.length;
HSTATUS=200;await win.ForgeShell.refreshNow();await sleep(100);
out.goodState=$('bar-state').textContent;out.goodHealth=$('bar-health').textContent;
"""
UNSIGNED = r"""
HSTATUS=401;await win.ForgeShell.refreshNow();await sleep(100);
out.state=$('bar-state').textContent;out.health=$('bar-health').textContent;out.redirects=REPLACED.length;
"""
NOT_ALLOWED = "Controller: this sign-in is not allowed to read its state"


class ForbiddenHealth(unittest.TestCase):
    def test_c3_a_403_says_the_sign_in_is_not_allowed_and_does_not_ask_to_sign_in_and_the_next_good_answer_clears_it(self) -> None:
        out = run_scenario(self, "account.html", "/account", BAR + FORBIDDEN)
        self.assertEqual({"state": NOT_ALLOWED, "health": "Health: not shown to this sign-in", "redirects": 0}, {key: out[key] for key in ("state", "health", "redirects")})
        self.assertNotIn("sign in", out["state"].replace("this sign-in", ""))
        self.assertTrue(out["goodState"].startswith("Controller: "), out)
        self.assertNotIn("not allowed", out["goodState"])
        self.assertTrue(out["goodHealth"].startswith("Health: OK") or "All well" in out["goodHealth"], out)

    def test_c3_a_401_still_goes_to_sign_in(self) -> None:
        out = run_scenario(self, "account.html", "/account", BAR + UNSIGNED)
        self.assertEqual({"state": "Controller: sign in to see its state", "health": "Health: unknown until you sign in", "redirects": 1}, out)

    def test_c7_without_the_403_flag_the_bar_asks_to_sign_in(self) -> None:
        out = run_scenario(self, "account.html", "/account", patched(BAR + FORBIDDEN, ("shell.js", "S.notAllowed=response.status===403;", "S.notAllowed=false;")))
        self.assertNotEqual(NOT_ALLOWED, out["state"])


# ------------------------------------------------------------------------------------------------------------------------------------------ C4: the <noscript> line
# ------------------------------------------------------------------------------------------------------------------------------------------ FC-EMERGENCY-HEADER
# A tab holding an emergency administrator session (one-time link) is refused on the session and health reads by design: the bar does not poll them and says who is signed in.
EMERGENCY = BASE + r"""
const REPLACED=[];win.location.replace=path=>{REPLACED.push(path);};
store['forgecommand.emergency']='fce1.held';
ROUTES=(url,method,body)=>(url.startsWith('/api/v1/session')||url.startsWith('/api/v1/health-summary'))?[401,{}]:common(url,method,body);
boot(['shell.js']);await sleep(300);await win.ForgeShell.refreshNow();await sleep(100);
const polled=()=>FETCHES.filter(f=>f.url.startsWith('/api/v1/session')||f.url.startsWith('/api/v1/health-summary')).length;
out.state=$('bar-state').textContent;out.health=$('bar-health').textContent;out.mode=$('bar-mode').textContent;out.modeKind=$('bar-mode').dataset.mode;
out.note=$('updated-note').textContent;out.polled=polled();out.redirects=REPLACED.length;
delete store['forgecommand.emergency'];ROUTES=common;await win.ForgeShell.refreshNow();await sleep(100);
out.pollsAfter=polled();out.stateAfter=$('bar-state').textContent;
"""
EMERGENCY_STATE = "Controller: Emergency administrator (one-time link)"


class EmergencyHeader(unittest.TestCase):
    def test_an_emergency_session_is_named_in_the_bar_with_no_session_or_health_poll_and_no_false_failure(self) -> None:
        out = run_scenario(self, "account.html", "/account", EMERGENCY)
        self.assertEqual(EMERGENCY_STATE, out["state"])
        self.assertEqual("Health: not read by the emergency administrator", out["health"])
        self.assertEqual("Mode not read by the emergency administrator", out["mode"])
        self.assertEqual("unknown", out["modeKind"])
        self.assertNotIn("failed", out["note"])
        self.assertEqual(0, out["polled"])
        self.assertEqual(0, out["redirects"])

    def test_once_the_emergency_session_is_gone_the_bar_reads_the_controller_again(self) -> None:
        out = run_scenario(self, "account.html", "/account", EMERGENCY)
        self.assertGreaterEqual(out["pollsAfter"], 2)
        self.assertNotEqual(EMERGENCY_STATE, out["stateAfter"])

    def test_without_the_guard_the_bar_polls_and_reports_a_failure(self) -> None:
        guard = "  if(emergencyHeld()){S.session=null;S.health=null;S.mode=null;S.modeChecking=false;S.notAllowed=false;renderBar();return true;}"
        out = run_scenario(self, "account.html", "/account", patched(EMERGENCY, ("shell.js", guard, "  if(false){}")))
        self.assertGreater(out["polled"], 0)


LINE = "ForgeCommand needs JavaScript to show this page. Turn it on in this browser, then reload the page."
NOSCRIPT = re.compile(r"<noscript>(.*?)</noscript>", re.S)


class NoscriptLine(ActionWorld):
    def fetch(self, path: str) -> str:
        status, _headers, body = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", path)
        self.assertEqual(200, status)
        return body.decode("utf-8")

    def test_c4_each_of_the_nine_pages_has_the_line_inside_noscript_and_the_page_without_scripts_has_none(self) -> None:
        served = {path: self.fetch(path) for path in ("/work", "/status", "/agent-map", "/admin", "/account", "/docs", "/skills", "/review/rq-0123456789abcdef")}
        served["/sign-in"] = service.SIGN_IN_PAGE
        for path, text in served.items():
            with self.subTest(path):
                found = NOSCRIPT.findall(text)
                self.assertEqual(1, len(found), "one <noscript>")
                self.assertIn(LINE, found[0])
                self.assertNotIn("style=", found[0])      # (the CSP allows no inline style)
        self.assertEqual(9, len(served))
        self.assertEqual([], NOSCRIPT.findall(service.PROJECTS_NEED_SIGN_IN_PAGE))
        self.assertNotIn("noscript", service.PROJECTS_NEED_SIGN_IN_PAGE)

    def test_c4_the_line_has_a_style_from_existing_tokens(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text(encoding="utf-8")
        rule = re.search(r"\.noscript-line\{([^}]*)\}", css).group(1)
        for token in re.findall(r"var\((--[a-z-]+)\)", rule):
            self.assertIn(f"{token}:", css.split(".noscript-line")[0], token)


# ------------------------------------------------------------------------------------------------------------------------------------------ C5: end-sheet focus
END_SHEET = r"""
{const focus=El.prototype.focus;El.prototype.focus=function(){if(this.disabled)return;return focus.call(this);};}      // (a browser does not give focus to a disabled button; the small DOM does)
const trigger=$('sessions-others');trigger.focus();trigger.click();await sleep(150);
const box=$('end-sheet');$('end-confirm').click();await sleep(300);
out.closed=!!box.hidden;out.focusOnTrigger=doc.activeElement===trigger;out.enabled=!trigger.disabled;out.inert=inertIds();
"""


class EndSheetFocus(unittest.TestCase):
    def test_c5_after_an_accepted_end_others_focus_is_on_the_button_and_it_is_enabled(self) -> None:
        out = run_scenario(self, "account.html", "/account", ACCOUNT + END_SHEET)
        self.assertEqual({"closed": True, "focusOnTrigger": True, "enabled": True, "inert": []}, out)

    def test_c7_with_the_button_still_disabled_when_the_sheet_closes_focus_is_lost(self) -> None:
        mutated = ("account.js", "const ended=outcome.result.sessions_ended||0;reenableOthers();endSheetClose(true);", "const ended=outcome.result.sessions_ended||0;endSheetClose(true);")
        out = run_scenario(self, "account.html", "/account", patched(ACCOUNT + END_SHEET, mutated))
        self.assertFalse(out["focusOnTrigger"], out)


class PhoneSafetyBar(unittest.TestCase):
    """FC-31.6e1a: the safety bar is compact on a phone and the Health pill is a full pill only where it stays on one line."""

    CSS = TEMPLATES.joinpath("dashboard.css").read_text(encoding="utf-8")

    def test_the_narrow_rule_sizes_buttons_to_their_words(self) -> None:
        narrow = re.findall(r"@media \(max-width:39\.99rem\)\{\.safety-bar\{[^\n]*", self.CSS)
        self.assertEqual(1, len(narrow), narrow)
        self.assertNotIn("flex:1 1 40%", narrow[0])
        self.assertNotIn("flex:1 1 100%", narrow[0])
        self.assertNotIn("flex:1 1 40%", self.CSS)

    def test_the_full_pill_radius_is_only_at_wide_widths(self) -> None:
        for line in self.CSS.splitlines():
            if "999px" in line and ".bar-health" in line:
                self.assertTrue(line.startswith("@media (min-width:40rem)"), line)


if __name__ == "__main__":
    unittest.main()
