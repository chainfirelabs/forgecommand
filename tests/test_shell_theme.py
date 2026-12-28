"""FC-31.0 (D-087), slice A: the shell, the tokens and every page in the ChainFire Labs dark look.

The pages stay static files (no server templating), so the sidebar, the safety header and the footer are copied into each page; one test proves the copies are identical except for the
current-page mark.  The behavior of the new parts runs against a tiny hand-rolled DOM under node: which links the sidebar offers, the menu on a narrow screen (aria-expanded, Escape, a click
outside, focus), the list of work projects (rows, state words, badge, empty and failed reads), the person and Sign out, and the tabs of the sign-in page.  The colors themselves are checked in
tests/test_branding.py.
"""
from __future__ import annotations

import http.client
import json
import re
import shutil
import subprocess
import unittest

from tests import fast_fixtures
from tests.test_dashboard_actions import ActionWorld
from tests.test_intent_transports import call
from tests.test_request_pages import FAKE_DOM, TEMPLATES, parse
from tests.test_status_pages import SHELL_DOM
from tests.test_sign_in_pages import PAGE_NODE
from tests.composed_pages import page_text

# page file -> the id of the sidebar link that marks it as the current page, and the value of aria-current
SHELL_PAGES = {"dashboard.html": ("tab-work", "page"), "status.html": ("tab-status", "page"), "agent-map.html": ("tab-agent-map", "page"), "review.html": ("tab-review", "page"),
               "admin.html": ("tab-admin", "page"), "account.html": ("tab-account", "page"), "skills.html": ("tab-skills", "page"), "docs.html": ("tab-docs", "page")}
ALL_PAGES = (*SHELL_PAGES, "sign-in.html")
NAV_ORDER = ["tab-work", "nav-new-project", "tab-status", "tab-agent-map", "tab-review", "tab-skills", "tab-account", "tab-docs", "tab-admin", "tab-environments"]   # (FC-PX-9 W3: Environments follows Admin; FC-31.8d: Review sits between Agent Map and Skills)
FROZEN_POLICY = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; manifest-src 'self'; base-uri 'none'; "
                 "form-action 'none'; frame-ancestors 'none'")


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def shell_parts(html: str) -> tuple[str, str, str]:
    """The sidebar with the scrim and the menu bar (without the current-page mark), the safety header, and the footer."""
    top = html[html.index('<div class="sidebar" id="sidebar">'):html.index('<header class="topbar">')]
    safety = re.search(r'<header class="topbar">.*?</header>', html, re.S).group(0)
    footer = re.search(r"<footer>.*?</footer>", html, re.S).group(0)
    return re.sub(r' aria-current="[^"]*"', "", top), safety, footer


class ShellMarkupTests(unittest.TestCase):
    def test_every_page_but_sign_in_carries_the_same_sidebar_safety_header_and_footer(self) -> None:
        parts = {page: shell_parts(page_text(page)) for page in SHELL_PAGES}
        reference = parts["dashboard.html"]
        for page, found in parts.items():
            with self.subTest(page):
                self.assertEqual(reference[0], found[0], "the sidebar differs")
                self.assertEqual(reference[1], found[1], "the safety header differs")
                self.assertEqual(reference[2], found[2], "the footer differs")

    def test_each_page_marks_exactly_its_own_sidebar_link_as_current(self) -> None:
        for page, (tab, value) in SHELL_PAGES.items():
            with self.subTest(page):
                html, collector = parse(page)
                marked = [attrs["id"] for tag, attrs in collector.tags if tag == "a" and attrs.get("aria-current") and attrs.get("id", "").startswith("tab-")]
                self.assertEqual([tab], marked)
                self.assertEqual(value, next(attrs["aria-current"] for tag, attrs in collector.tags if attrs.get("id") == tab))
                nav = [attrs for tag, attrs in collector.tags if tag == "nav"]
                self.assertEqual(["Pages"], [attrs.get("aria-label") for attrs in nav])      # one navigation landmark, named

    def test_the_sidebar_lists_the_pages_in_order_and_hides_what_not_everyone_may_use(self) -> None:
        html, collector = parse("dashboard.html")
        nav = html[html.index('<nav class="nav"'):html.index("</nav>")]
        self.assertEqual(NAV_ORDER, re.findall(r'<a id="([a-z-]+)"', nav))
        hrefs = dict(re.findall(r'<a id="([a-z-]+)" (?:class="proj" )?href="([^"]+)"', nav))
        self.assertEqual({"tab-work": "/work", "nav-new-project": "/work", "tab-status": "/status", "tab-agent-map": "/agent-map", "tab-review": "/review", "tab-skills": "/skills", "tab-account": "/account", "tab-docs": "/docs",
                          "tab-admin": "/admin", "tab-environments": "/environments"}, hrefs)
        hidden = {attrs["id"] for tag, attrs in collector.tags if tag == "a" and "hidden" in attrs and attrs.get("id", "").startswith("tab-")}
        self.assertEqual({"tab-agent-map", "tab-skills", "tab-admin", "tab-environments"}, hidden)      # (each keeps the visibility rule it had; shell.js shows them when the controller says so)
        self.assertIn('id="nav-projects-label">Your projects</span>', nav)      # (FC-32.1d: the heading is the name inside the button that collapses the list)
        self.assertRegex(nav, r'<button type="button" id="nav-projects-toggle" class="projects-toggle" aria-expanded="true" aria-controls="nav-project-list">')
        self.assertRegex(nav, r'id="nav-project-list" aria-live="polite"><p class="proj-note">Loading your projects')      # (a status line from the start, never a blank)
        self.assertRegex(html, r'<button id="nav-sign-out" type="button" class="signout" hidden>')

    def test_the_menu_button_for_a_narrow_screen_names_what_it_controls_and_whether_it_is_open(self) -> None:
        for page in SHELL_PAGES:
            with self.subTest(page):
                html = page_text(page)
                self.assertRegex(html, r'<button id="menu-button" type="button" class="icon-button" aria-expanded="false" aria-controls="sidebar" aria-label="Open the menu">')
                self.assertIn('<div class="sidebar" id="sidebar">', html)      # (the id the button controls)

    def test_the_brand_has_the_icon_and_the_two_line_tagline_and_the_footer_one_safe_link(self) -> None:
        for page in ALL_PAGES:
            with self.subTest(page):
                html = page_text(page)
                self.assertIn("<span>Command the Agents ·</span><span>Forge the Product</span>", html)
                self.assertIn('src="/assets/brand/chainfire-icon.svg"', html)
                self.assertEqual(1, len(re.findall(r'target="_blank"', html)))
                self.assertEqual(1, len(re.findall(r"https://chainfirelabs\.com", html)))
                self.assertRegex(html, r'<footer>\s*<p class="brand-footer">ForgeCommand by ChainFire Labs · <a href="https://chainfirelabs\.com" target="_blank" rel="noopener noreferrer">')

    def test_every_page_stays_inside_the_unchanged_policy(self) -> None:
        from forgecommand.service import CONTENT_SECURITY_POLICY
        self.assertEqual(FROZEN_POLICY, CONTENT_SECURITY_POLICY)
        for page in ALL_PAGES:
            with self.subTest(page):
                html, collector = parse(page)
                self.assertNotRegex(html, r"<script(?![^>]*\bsrc=)[^>]*>")
                self.assertNotIn("<style", html.lower())
                self.assertNotRegex(html.lower(), r"\bon[a-z]+\s*=")
                self.assertNotIn("javascript:", html.lower())
                self.assertIn('<meta name="color-scheme" content="dark">', html)
                for tag, attrs in collector.tags:
                    self.assertNotIn("style", attrs, tag)
                    self.assertFalse((attrs.get("src") or "").startswith(("http:", "https:", "//")), attrs)
                    if tag == "button":
                        self.assertIn(attrs.get("type"), {"button", "submit"}, attrs)
                    if tag == "svg" and attrs.get("class") == "ic":
                        self.assertEqual("true", attrs.get("aria-hidden"), "an icon is decoration; the words carry the meaning")
                self.assertNotRegex(html, r"(?:src|href|url\()\s*[=(]?\s*[\"']?https?://(?!chainfirelabs\.com[\"'/])")
        for name in ("dashboard.css", "agent-map.css"):
            css = (TEMPLATES / name).read_text()
            self.assertNotRegex(css, r"url\(\s*['\"]?(?:https?:)?//")
            self.assertNotRegex(css, r"@import")

    def test_the_sign_in_page_is_a_centered_card_with_tabs_and_no_sidebar(self) -> None:
        html, collector = parse("sign-in.html")
        self.assertNotIn('id="sidebar"', html)
        self.assertNotIn("<nav", html)
        self.assertIn('<body class="bare">', html)
        self.assertRegex(html, r'<p class="product-name">ForgeCommand</p>')
        tabs = [(attrs["id"], attrs["aria-controls"], attrs["aria-selected"]) for tag, attrs in collector.tags if attrs.get("role") == "tab"]
        self.assertEqual([("method-oidc", "oidc-panel", "false"), ("method-password", "password-panel", "true"), ("method-setup", "setup-panel", "false"), ("method-token", "token-panel", "false")], tabs)
        ids = {attrs["id"] for _tag, attrs in collector.tags if attrs.get("id")}
        for _tab, panel, _selected in tabs:
            self.assertIn(panel, ids)
        self.assertEqual("tablist", next(attrs["role"] for tag, attrs in collector.tags if attrs.get("role") == "tablist"))
        for panel in ("oidc-panel", "setup-panel", "token-panel"):
            self.assertRegex(html, rf'<section id="{panel}"[^>]*\bhidden\b')      # (one panel at a time: the password panel is the one shown)
        self.assertNotRegex(html, r'<section id="password-panel"[^>]*\bhidden\b')
        self.assertRegex(html, r'<button id="method-oidc"[^>]*\bhidden\b')            # (the identity provider's tab appears only when one is set up)

    def test_the_styles_fold_the_sidebar_under_900_px_and_keep_the_agent_map_contract(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        self.assertRegex(css, r"\.sidebar\{[^}]*inline-size:16rem")                                       # 256 px wide
        self.assertRegex(css, r"@media \(max-width:899px\)\{\s*\.sidebar\{[^}]*translateX\(-100%\)[^}]*visibility:hidden")
        self.assertIn("body[data-nav=open] .sidebar{transform:none;visibility:visible", css)
        self.assertRegex(css, r"\.nav a\{[^}]*min-block-size:44px")                                       # a touch target
        self.assertIn("overflow-x:hidden", css)                                                           # no sideways scroll at 375 px
        self.assertIn("prefers-reduced-motion", css)
        map_css = (TEMPLATES / "agent-map.css").read_text()
        self.assertRegex(map_css, r"\.map-canvas\{[^}]*touch-action:none")
        for needed in ("--cond-colour", "--cond-width", "--cond-dash", "--cond-fill", ".badge-replanning", ".map-plan-badge"):
            self.assertIn(needed, map_css, needed)
        map_js = (TEMPLATES / "agent-map.js").read_text()
        self.assertRegex(map_js, r"translate\(")
        self.assertRegex(map_js, r"scale\(")

    def test_every_script_lookup_of_the_agent_map_still_finds_its_element(self) -> None:
        html, collector = parse("agent-map.html")
        ids = {attrs["id"] for _tag, attrs in collector.tags if attrs.get("id")}
        looked_up = set(re.findall(r"\$\('([a-z][a-z0-9-]*)'\)", (TEMPLATES / "agent-map.js").read_text()))
        self.assertEqual([], sorted(looked_up - ids - {"map-viewport"}), "the page script asks for elements the page no longer has")


class ServedTests(ActionWorld):
    def test_the_sidebar_script_is_served_like_the_other_page_scripts_under_the_same_policy(self) -> None:
        from forgecommand.service import CONTENT_SECURITY_POLICY
        status, headers, body = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", "/assets/sidebar.js")
        self.assertEqual(200, status)
        self.assertEqual("application/javascript; charset=utf-8", headers["content-type"])
        self.assertEqual("no-store", headers["cache-control"])
        self.assertEqual(CONTENT_SECURITY_POLICY, headers["content-security-policy"])
        self.assertEqual((TEMPLATES / "sidebar.js").read_bytes(), body)
        self.assertNotIn(b"fct1", body)
        self.assertNotIn("set-cookie", headers)
        for path in ("/assets/sidebar.js?x=1", "/assets/Sidebar.js", "/assets/sidebar.js/x"):
            self.assertNotEqual(200, call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", path)[0], path)


# ---------------------------------------------------------------------------------------------------- under node
def run_node(case: unittest.TestCase, scenario: str) -> dict:
    binary = shutil.which("node")
    if binary is None:
        case.skipTest("node is not installed")
    body = (scenario.replace("'SHELL'", json.dumps(str(TEMPLATES / "shell.js"))).replace("'SIDEBAR'", json.dumps(str(TEMPLATES / "sidebar.js")))
            .replace("'THEME'", json.dumps(str(TEMPLATES / "theme.js"))))
    done = subprocess.run([binary, "-e", body], capture_output=True, text=True, timeout=60)
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


SIDEBAR_SESSION = r"""
const WHO=(extra)=>Object.assign(SESSION(ALL),{scopes:['read'],account:{name:'Ada',role:'operator',state:'ACTIVE'},sign_in:{kind:'password'},admin_page:{available:false},skills_page:{available:false}},extra||{});
const PROJECT=(n,extra)=>Object.assign({work_project_id:'pj-'+String(n).padStart(16,'0'),name:'Project '+n,state:'ACTIVE',role:'owner',pending_decisions:0,latest_seq:1,updated_at:'2026-10-26T09:30:00+00:00',created_at:'2026-10-26T09:00:00+00:00'},extra||{});
function go(routes,path){Object.keys(ids).forEach(k=>delete ids[k]);timers.length=0;fetches=[];posts.length=0;return boot(['SHELL','SIDEBAR'],path||'/work',Object.assign({'/api/v1/health-summary':OKHEALTH()},routes));}
const rows=()=>doc.getElementById('nav-project-list').children;
const anchors=()=>rows().filter(r=>r.className==='proj-row').map(r=>r.children[0]);      // (FC-32.1a: a project row is the link and its "more" button; the links are what these checks read)
const groupRows=label=>{const g=rows().find(r=>r.tag==='details'&&r.children[0].textContent.indexOf(label)===0);return g?{summary:g.children[0].textContent,open:g.open,rows:g.children.slice(1)}:null;};
const textOf=n=>n.textContent;
"""

NAV_SCENARIO = SHELL_DOM + SIDEBAR_SESSION + r"""
(async()=>{
  const out={};
  const links=()=>({admin:ids['tab-admin'].hidden,skills:ids['tab-skills'].hidden,map:ids['tab-agent-map'].hidden});
  // 1. an administrator who can read: every link is offered
  go({'/api/v1/session':WHO({admin_page:{available:true},skills_page:{available:true}}),'/api/v1/work-projects':{work_projects:[]}});await sleep(60);out.everything=links();
  // 2. a reader with no admin or skills page: only the Agent Map (the read scope) is offered
  go({'/api/v1/session':WHO(),'/api/v1/work-projects':{work_projects:[]}});await sleep(60);out.readerOnly=links();
  // 3. a token without the read scope sees none of the three
  go({'/api/v1/session':WHO({scopes:['work']}),'/api/v1/work-projects':{work_projects:[]}});await sleep(60);out.noRead=links();
  // 4. no sign-in at all: none of the three
  go({'/api/v1/session':response(401,{}),'/api/v1/health-summary':response(401,{}),'/api/v1/work-projects':response(401,{})});await sleep(60);out.signedOut=links();
  // 5. the link of the page you are on is never hidden, whatever the controller says
  Object.keys(ids).forEach(k=>delete ids[k]);
  doc.getElementById('tab-skills').setAttribute('aria-current','page');doc.getElementById('tab-admin').setAttribute('aria-current','page');doc.getElementById('tab-agent-map').setAttribute('aria-current','page');
  timers.length=0;fetches=[];
  boot(['SHELL','SIDEBAR'],'/skills',{'/api/v1/health-summary':OKHEALTH(),'/api/v1/session':WHO({scopes:['work']}),'/api/v1/work-projects':{work_projects:[]}});await sleep(60);out.current=links();
  // 6. FC-31.9 D5: on /admin, a reader the controller refuses Admin to does not see the Admin link, even though it is the page's own
  Object.keys(ids).forEach(k=>delete ids[k]);
  doc.getElementById('tab-admin').setAttribute('aria-current','page');
  timers.length=0;fetches=[];
  boot(['SHELL','SIDEBAR'],'/admin',{'/api/v1/health-summary':OKHEALTH(),'/api/v1/session':WHO({admin_page:{available:false,reason:'Only an administrator can use the admin page.'}}),'/api/v1/work-projects':{work_projects:[]}});await sleep(60);out.adminRefused=links();
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

MENU_SCENARIO = SHELL_DOM + SIDEBAR_SESSION + r"""
(async()=>{
  const out={};
  const focused=[];
  Object.keys(ids).forEach(k=>delete ids[k]);
  ['tab-work','menu-button'].forEach(id=>{doc.getElementById(id).focus=()=>focused.push(id);});
  const inner=new Node_('a');doc.getElementById('sidebar').append(inner);
  timers.length=0;fetches=[];
  boot(['SHELL','SIDEBAR'],'/work',{'/api/v1/health-summary':OKHEALTH(),'/api/v1/session':WHO(),'/api/v1/work-projects':{work_projects:[]}});await sleep(40);
  const button=doc.getElementById('menu-button');
  const state=()=>({expanded:button.getAttribute('aria-expanded'),label:button.getAttribute('aria-label'),nav:doc.body.getAttribute('data-nav')||null});
  const key=name=>(doc.listeners.keydown||[]).forEach(f=>f({key:name,preventDefault(){}}));
  const clickAt=target=>(doc.listeners.click||[]).forEach(f=>f({target}));
  key('Escape');out.escapeWhenClosed={nav:doc.body.getAttribute('data-nav')||null,focused:focused.slice()};
  button.click();out.opened=state();out.focusMovedIn=focused.slice();
  key('Escape');out.afterEscape=state();out.focusBack=focused.slice();
  focused.length=0;button.click();clickAt(inner);out.afterClickInside=state();
  clickAt(doc.getElementById('main'));out.afterClickOutside=state();out.focusAfterOutside=focused.slice();
  focused.length=0;button.click();button.click();out.toggledClosed=state();
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

PROJECTS_SCENARIO = SHELL_DOM + SIDEBAR_SESSION + r"""
(async()=>{
  const out={};
  const describe=()=>anchors().map(row=>({tag:row.tag,cls:row.className,href:row.getAttribute('href')||null,title:row.getAttribute('title')||null,
    text:all(row,x=>x.tag==='span'&&x.className==='label').map(textOf).join(''),state:all(row,x=>x.className.indexOf('proj-state ')===0).map(x=>x.className),
    words:row.children.filter(x=>x.className==='visually-hidden').map(textOf),badge:all(row,x=>x.className==='badge').map(textOf),markup:all(row,x=>x.tag==='b'||x.tag==='script'||x.tag==='img').length}));
  const noteOf=()=>rows().map(n=>({text:textOf(n),level:n.getAttribute('data-level')||null,tag:n.tag}));
  const asked=()=>fetches.filter(f=>f.url.startsWith('/api/v1/work-projects')).map(f=>f.url);
  // 1. projects: the state icon and word, the name as text (never markup), the badge when decisions are waiting
  go({'/api/v1/session':WHO(),'/api/v1/work-projects':{has_more:false,work_projects:[
    PROJECT(1,{name:'Docs <b>cleanup</b>',pending_decisions:2}),PROJECT(2,{state:'ARCHIVED'}),PROJECT(3,{state:'COMPLETED'}),PROJECT(4,{pending_decisions:1}),PROJECT(5,{state:'SOMETHING_NEW'}),PROJECT(6,{state:'ENDED',pending_decisions:3})]}});await sleep(80);
  out.list=describe();out.asked=asked();
  const archivedGroup=groupRows('Archived');out.archived={summary:archivedGroup.summary,open:archivedGroup.open,names:archivedGroup.rows.map(r=>all(r.children[0],x=>x.className==='label').map(textOf))};
  // 2. none yet: a plain sentence, never a blank
  go({'/api/v1/session':WHO(),'/api/v1/work-projects':{has_more:false,work_projects:[]}});await sleep(80);out.empty=noteOf();
  // 3. the read fails (a server error, then no answer at all): a plain sentence that says it is tried again
  go({'/api/v1/session':WHO(),'/api/v1/work-projects':response(500,{})});await sleep(80);out.serverError=noteOf();
  go({'/api/v1/session':WHO(),'/api/v1/work-projects':()=>{throw new Error('net');}});await sleep(80);out.noAnswer=noteOf();
  go({'/api/v1/session':WHO(),'/api/v1/work-projects':{work_projects:'nope'}});await sleep(80);out.unusable=noteOf();
  // 3b. no session at all because the controller did not answer: after the attempt the loading line is gone and a plain sentence says what happened
  go({'/api/v1/session':()=>{throw new Error('net');},'/api/v1/health-summary':()=>{throw new Error('net');}});await sleep(80);out.noSession=noteOf();
  // 3c. the safety bar script did not load, so nothing can be read: the sidebar says so at once instead of waiting
  Object.keys(ids).forEach(k=>delete ids[k]);timers.length=0;fetches=[];boot(['SIDEBAR'],'/work',{});await sleep(30);out.noShell=noteOf();
  // 4. not signed in: the list is not asked for, and the sidebar says why
  go({'/api/v1/session':response(401,{}),'/api/v1/health-summary':response(401,{}),'/api/v1/work-projects':response(401,{})});await sleep(80);out.signedOut=noteOf();out.signedOutAsked=asked();
  // 5. more than ten: the newest ten and a sentence that says so
  const many=[];for(let i=1;i<=11;i++)many.push(PROJECT(i));
  go({'/api/v1/session':WHO(),'/api/v1/work-projects':{has_more:true,work_projects:many}});await sleep(80);out.many={rows:rows().length,last:textOf(rows()[rows().length-1]),links:anchors().length};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""

USER_SCENARIO = SHELL_DOM + SIDEBAR_SESSION + r"""
(async()=>{
  const out={};
  const card=()=>({name:textOf(doc.getElementById('nav-user-name')),role:textOf(doc.getElementById('nav-user-role')),signOut:doc.getElementById('nav-sign-out').hidden});
  const routes={'/api/v1/work-projects':{work_projects:[]}};
  const assigned=[];
  go(Object.assign({'/api/v1/session':WHO({account:{name:'Ada <i>L</i>',role:'admin',state:'ACTIVE'}})},routes));await sleep(60);out.admin=card();
  go(Object.assign({'/api/v1/session':WHO()},routes));await sleep(60);out.operator=card();
  go(Object.assign({'/api/v1/session':WHO({account:null,sign_in:{kind:'token'},device:'Phone token'})},routes));await sleep(60);out.token=card();
  go(Object.assign({'/api/v1/session':WHO({account:{name:'Sam',role:'operator',state:'ACTIVE'},sign_in:{kind:'oidc'}})},routes));await sleep(60);out.oidc=card();
  go(Object.assign({'/api/v1/session':response(401,{}),'/api/v1/health-summary':response(401,{})},routes));await sleep(60);out.signedOut=card();
  // sign out: one POST to the sign-out route with the saved credential, the credential forgotten, then the sign-in page
  const w=go(Object.assign({'/api/v1/session':WHO()},routes));await sleep(60);
  w.location.assign=url=>assigned.push(url);w.sessionStorage.removeItem=k=>{delete store[k];};store['forgecommand.token']='fcs1.example';
  doc.getElementById('nav-sign-out').click();await sleep(60);
  out.signOut={posts:fetches.filter(f=>f.method==='POST').map(f=>f.url),assigned:assigned.slice(),token:store['forgecommand.token']||null};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class SidebarBehaviorTests(unittest.TestCase):
    def test_the_sidebar_offers_agent_map_skills_and_admin_by_the_same_rules_on_every_page(self) -> None:
        seen = run_node(self, NAV_SCENARIO)
        self.assertEqual({"admin": False, "skills": False, "map": False}, seen["everything"])
        self.assertEqual({"admin": True, "skills": True, "map": False}, seen["readerOnly"])
        self.assertEqual({"admin": True, "skills": True, "map": True}, seen["noRead"])
        self.assertEqual({"admin": True, "skills": True, "map": True}, seen["signedOut"])
        self.assertEqual({"admin": True, "skills": False, "map": False}, seen["current"])      # (the link of the page you are on stays; Admin is the exception when the controller refuses it, FC-31.9 D5)
        self.assertTrue(seen["adminRefused"]["admin"])      # (FC-31.9 D5: Admin refused by the controller: its link is hidden even on /admin)

    def test_the_menu_opens_and_closes_by_button_escape_and_click_outside_and_moves_focus(self) -> None:
        seen = run_node(self, MENU_SCENARIO)
        self.assertEqual({"nav": None, "focused": []}, seen["escapeWhenClosed"])                       # Escape does nothing while it is closed
        self.assertEqual({"expanded": "true", "label": "Close the menu", "nav": "open"}, seen["opened"])
        self.assertEqual(["tab-work"], seen["focusMovedIn"])                                          # focus moves into the sidebar
        self.assertEqual({"expanded": "false", "label": "Open the menu", "nav": "closed"}, seen["afterEscape"])
        self.assertEqual(["tab-work", "menu-button"], seen["focusBack"])                              # ... and back to the button
        self.assertEqual("open", seen["afterClickInside"]["nav"])                                     # a click inside the sidebar keeps it open
        self.assertEqual({"expanded": "false", "label": "Open the menu", "nav": "closed"}, seen["afterClickOutside"])
        self.assertEqual(["tab-work", "menu-button"], seen["focusAfterOutside"])
        self.assertEqual("closed", seen["toggledClosed"]["nav"])                                      # the button itself toggles

    def test_your_projects_shows_state_icon_word_badge_and_never_a_blank(self) -> None:
        seen = run_node(self, PROJECTS_SCENARIO)
        first, completed, waiting, unknown, ended_waiting = seen["list"]      # (FC-32.1a: the archived project is under the collapsed "Archived" heading, not in this list)
        self.assertEqual(["/api/v1/work-projects?limit=50", "/api/v1/work-projects?state=deleted&limit=20"], seen["asked"])
        self.assertEqual(("a", "proj", "/work/pj-0000000000000001"), (first["tag"], first["cls"], first["href"]))
        self.assertEqual("Docs <b>cleanup</b>", first["text"])                                          # the name is text, never markup
        self.assertEqual(0, sum(row["markup"] for row in seen["list"]))
        self.assertEqual((["proj-state proj-state-warn"], ["Waiting for you: "], ["2 decisions waiting"], "Waiting for you"), (first["state"], first["words"], first["badge"], first["title"]))
        self.assertEqual(("Archived (1)", False), (seen["archived"]["summary"], seen["archived"]["open"]))      # collapsed
        self.assertEqual([["Project 2"]], seen["archived"]["names"])
        self.assertEqual((["proj-state proj-state-neutral"], ["Completed: "]), (completed["state"], completed["words"]))
        self.assertEqual((["proj-state proj-state-warn"], ["Waiting for you: "], ["1 decision waiting"]), (waiting["state"], waiting["words"], waiting["badge"]))
        self.assertEqual((["proj-state proj-state-neutral"], ["Unknown state: "]), (unknown["state"], unknown["words"]))      # (a state it does not know is said, never guessed)
        # FC-31.0 repair 1: a decision waiting is said first whatever the project's state (here an ended one), with the exclamation mark, the word and the badge
        self.assertEqual((["proj-state proj-state-warn"], ["Waiting for you: "], ["3 decisions waiting"], "Waiting for you"), (ended_waiting["state"], ended_waiting["words"], ended_waiting["badge"], ended_waiting["title"]))
        self.assertEqual([{"text": "No projects yet. Start one with New project.", "level": None, "tag": "p"}], seen["empty"])
        failed = [{"text": "Your projects could not be loaded. They will be tried again.", "level": "error", "tag": "p"}]
        self.assertEqual(failed, seen["serverError"])
        self.assertEqual(failed, seen["noAnswer"])
        self.assertEqual(failed, seen["unusable"])
        self.assertEqual(failed, seen["noSession"])                                                  # (never "Loading your projects…" once an attempt has ended)
        self.assertEqual(failed, seen["noShell"])
        for key in ("empty", "serverError", "noAnswer", "unusable", "noSession", "noShell", "signedOut"):
            self.assertNotIn("Loading", seen[key][0]["text"], key)
        self.assertEqual([{"text": "Sign in to see your projects.", "level": None, "tag": "p"}], seen["signedOut"])
        self.assertEqual([], seen["signedOutAsked"])                                                # nothing is asked for without a sign-in
        self.assertEqual({"rows": 11, "links": 10}, {key: seen["many"][key] for key in ("rows", "links")})
        self.assertEqual("Showing your 10 most recent projects.", seen["many"]["last"])

    def test_the_person_and_sign_out(self) -> None:
        seen = run_node(self, USER_SCENARIO)
        self.assertEqual({"name": "Ada <i>L</i>", "role": "Administrator", "signOut": False}, seen["admin"])      # (text, not markup)
        self.assertEqual({"name": "Ada", "role": "Operator", "signOut": False}, seen["operator"])
        self.assertEqual({"name": "Phone token", "role": "Access token", "signOut": True}, seen["token"])          # an access token has no sign-out
        self.assertEqual({"name": "Sam", "role": "Operator", "signOut": False}, seen["oidc"])                       # (a single sign-in through an identity provider can be ended here too)
        self.assertEqual({"name": "Not signed in", "role": "Sign in to see your projects.", "signOut": True}, seen["signedOut"])
        self.assertEqual({"posts": ["/api/v1/sign-out"], "assigned": ["/sign-in"], "token": None}, seen["signOut"])

    def test_the_sidebar_script_builds_nothing_from_markup_and_asks_for_nothing_else(self) -> None:
        js = (TEMPLATES / "sidebar.js").read_text()
        for forbidden in ("eval(", "new Function", "document.write", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.cookie", "WebSocket", "EventSource", "XMLHttpRequest", "location.hash", "history.pushState", "forgecommand.theme"):
            self.assertNotIn(forbidden, js, forbidden)
        self.assertNotRegex(js, r"[?&]token=")
        self.assertEqual(["/api/v1/sign-out"], sorted(set(re.findall(r"fetch\('(/[^']+)'", js))))
        self.assertEqual(["/api/v1/decisions?state=PENDING&limit=100", "/api/v1/requests?waiting=review", "/api/v1/ui-layouts?page=sidebar-folders", "/api/v1/work-projects/", "/api/v1/work-projects?limit=", "/api/v1/work-projects?state=deleted&limit="], sorted(set(re.findall(r"get\('(/api/v1/[^'+]+)", js))))      # (FC-31.2: the second read points a project's badge at its newest pending decision; FC-32.1a: the deleted list and, for the sharing window, one project; FC-32.1b: the person's own folders)
        self.assertEqual(1, len(re.findall(r"method:'POST'", js)))
        self.assertEqual([], re.findall(r"method:'(?:PUT|PATCH|DELETE)'", js))
        for name in ("sidebar.js", "shell.js", "sign-in.js", "theme.js"):
            binary = shutil.which("node")
            if binary is None:
                self.skipTest("node is not installed")
            done = subprocess.run([binary, "--check", str(TEMPLATES / name)], capture_output=True, text=True, timeout=60)
            self.assertEqual(0, done.returncode, f"{name}: {done.stderr}")


SIGN_IN_TABS = PAGE_NODE + r"""
(async()=>{
  const out={};
  const shown=()=>({panels:['oidc-panel','password-panel','setup-panel','token-panel'].filter(id=>E(id).hidden===false),
    selected:['method-oidc','method-password','method-setup','method-token'].filter(id=>E(id).getAttribute('aria-selected')==='true'),
    focusable:['method-oidc','method-password','method-setup','method-token'].filter(id=>E(id).tabIndex===0)});
  const press=(id,key)=>(E(id).listeners.keydown||[]).forEach(f=>f({key,preventDefault(){}}));
  const focused=[];['method-password','method-setup','method-token','method-oidc'].forEach(id=>{E(id).focus=()=>focused.push(id);});
  const fresh=()=>{E('method-password').setAttribute('aria-selected','true');['method-oidc','method-setup','method-token'].forEach(id=>E(id).setAttribute('aria-selected','false'));   // (the page's markup, which this fake page does not read)
    E('method-oidc').hidden=true;E('oidc-panel').hidden=true;E('password-panel').hidden=false;E('setup-panel').hidden=true;E('token-panel').hidden=true;};
  // 1. the way in is a tab; choosing one shows its panel and hides the others
  let w=makeWindow();fresh();boot(process.argv[1],w,{});
  E('method-setup').click();out.setup=shown();
  E('method-token').click();out.token=shown();
  E('method-password').click();out.password=shown();
  // 2. the arrow keys move between the tabs that are shown (the provider's tab is hidden here), and Home and End jump
  press('method-password','ArrowRight');out.right=shown();out.focusRight=focused.slice();
  press('method-setup','ArrowRight');out.right2=shown();
  press('method-token','ArrowRight');out.wrap=shown();
  press('method-password','ArrowLeft');out.left=shown();
  press('method-password','End');out.end=shown();
  press('method-token','Home');out.home=shown();
  // 3. a setup link opens the Setup code tab with the code filled in
  w=makeWindow({hash:'#setup=ABCD-EFGH-JKLM-NPQR-STUV'});fresh();boot(process.argv[1],w,{});
  out.link={shown:shown(),code:E('setup-code').value};E('setup-code').value='';
  // 4. an identity provider that is set up gets its own tab, first and selected; the other ways stay one tab away
  w=makeWindow();fresh();
  boot(process.argv[1],w,{'/api/v1/sign-in/oidc/start':{configured:true,label:'Example SSO'}});await sleep(40);
  out.provider={shown:shown(),tab:E('method-oidc').hidden,label:E('oidc-label').textContent};
  E('method-password').click();out.provider_then_password=shown();
  // 5. no identity provider: its tab and panel stay hidden
  w=makeWindow();fresh();boot(process.argv[1],w,{});await sleep(40);
  out.none={tab:E('method-oidc').hidden,panel:E('oidc-panel').hidden};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class SignInTabsTests(unittest.TestCase):
    def test_the_ways_to_sign_in_are_tabs_that_show_one_panel_at_a_time(self) -> None:
        seen = run_node_page(self, SIGN_IN_TABS)
        self.assertEqual({"panels": ["setup-panel"], "selected": ["method-setup"], "focusable": ["method-setup"]}, seen["setup"])
        self.assertEqual({"panels": ["token-panel"], "selected": ["method-token"], "focusable": ["method-token"]}, seen["token"])
        self.assertEqual({"panels": ["password-panel"], "selected": ["method-password"], "focusable": ["method-password"]}, seen["password"])
        self.assertEqual("method-setup", seen["right"]["selected"][0])
        self.assertEqual(["method-setup"], seen["focusRight"])
        self.assertEqual("method-token", seen["right2"]["selected"][0])
        self.assertEqual("method-password", seen["wrap"]["selected"][0])                         # past the last tab wraps to the first one shown
        self.assertEqual("method-token", seen["left"]["selected"][0])
        self.assertEqual("method-token", seen["end"]["selected"][0])
        self.assertEqual("method-password", seen["home"]["selected"][0])
        self.assertEqual(["setup-panel"], seen["link"]["shown"]["panels"])                      # a setup link lands on the Setup code tab
        self.assertEqual("ABCD-EFGH-JKLM-NPQR-STUV", seen["link"]["code"])
        self.assertEqual(["oidc-panel"], seen["provider"]["shown"]["panels"])
        self.assertEqual((False, "Example SSO"), (seen["provider"]["tab"], seen["provider"]["label"]))
        self.assertEqual(["password-panel"], seen["provider_then_password"]["panels"])
        self.assertEqual({"tab": True, "panel": True}, seen["none"])


def run_node_page(case: unittest.TestCase, scenario: str) -> dict:
    binary = shutil.which("node")
    if binary is None:
        case.skipTest("node is not installed")
    done = subprocess.run([binary, "-e", scenario, str(TEMPLATES / "sign-in.js")], capture_output=True, text=True, timeout=60)
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


if __name__ == "__main__":
    unittest.main()
