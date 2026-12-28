"""FC-37.6c2 (D-113): after a refused sign-in or a change of person, nothing of the first person stays on screen; the sidebar's words on a 403 tell the truth.

C1 a refused credential veils the personal lists (``data-refused`` on the page root, only after a person was seen on this load), leaves the token form, and the sidebar says ``Not signed in`` with no
project rows.  C2 the same person's new token lifts it with no reload.  C3 another person's token reloads once.  C4 a replaced credential is read at once.  C5 a failed read changes nothing.  C6 a first
visit shows nothing veiled.  C7 a 403 is not a 401.  C8 the mutations: each guard removed must fail a test.  The pages run on the small DOM of ``tests/modal_world.py`` (the real served page and scripts;
it has no stylesheet, so the veil is tested as the attribute plus the rule in ``dashboard.css`` and the ``data-personal`` mark on the four pages).
"""
from __future__ import annotations

import unittest
from importlib.resources import files
from unittest import mock

from tests import fast_fixtures
from tests.composed_pages import page_text
from tests.modal_world import run_scenario
from tests.test_modal_sheets import ACCOUNT, ADMIN, MAP, REVIEW, STATUS, WORK

TEMPLATES = files("forgecommand").joinpath("templates")
PROJECT = "pj-" + "1" * 16


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# MODE: alice (as the page boots), bob (another person), refused (401 everywhere), forbid (403 everywhere), disabled (403 account_disabled on health), down (no answer), narrow (session ok, health 403)
PRE = r"""
let RELOADS=0,MODE='alice';win.location.reload=()=>{RELOADS+=1;};win.marker='first';
const WRAP=()=>{const inner=ROUTES;ROUTES=async(url,method,body)=>{
  const sess=url.startsWith('/api/v1/session'),health=url.startsWith('/api/v1/health-summary');
  if(MODE==='refused')return [401,{error:'unauthorized'}];
  if(MODE==='forbid')return [403,{error:'forbidden'}];
  if(MODE==='down')throw new Error('network');
  if(MODE==='disabled'&&health)return [403,{error:'account_disabled'}];
  if(MODE==='narrow'&&health)return [403,{error:'forbidden'}];
  const r=await inner(url,method,body);
  if(MODE==='bob'&&sess&&r)return [200,Object.assign({},r[1],{principal_id:'p-bob',account:{name:'Bob',role:'operator',state:'active'}})];
  return r;};};
const refresh=async()=>{$('refresh').click();await sleep(350);};
const view=()=>({refused:doc.documentElement.hasAttribute('data-refused'),personal:!!$('main')&&$('main').hasAttribute('data-personal'),form:$('token-panel')?!$('token-panel').hidden:null,
  user:$('nav-user-name').textContent,role:$('nav-user-role').textContent,list:$('nav-project-list').textContent,bar:$('bar-state').textContent,reloads:RELOADS});
"""

PAGES = {
    "status": ("status.html", "/status", STATUS),
    "review": ("review.html", "/review/rq-0123456789abcdef", REVIEW),
    "work": ("dashboard.html", "/work", WORK),
    "project": ("dashboard.html", "/work/" + PROJECT, WORK),
    "map": ("agent-map.html", "/agent-map", MAP),
    "admin": ("admin.html", "/admin", ADMIN),
    "account": ("account.html", "/account", ACCOUNT),
}
PROJECT_ROUTE = "if(url.startsWith('/api/v1/work-projects/'+'%s'))return [200,{work_project:Object.assign({},PJ,{work_project_id:'%s'})}];" % (PROJECT, PROJECT)


def go(case: unittest.TestCase, key: str, steps: str, *, start: str = "", shell_patch=None, sidebar_patch=None, dashboard_patch=None, html=None) -> dict:
    page, path, boot = PAGES[key]
    if key == "project":
        boot = boot.replace("ROUTES=(url,method,body)=>{", "ROUTES=(url,method,body)=>{" + PROJECT_ROUTE, 1)
    boot = boot.replace("boot([", "WRAP();boot([", 1)
    scenario = PRE + start + boot + "\n" + steps
    if html is None:
        return run_scenario(case, page, path, scenario, timeout=120, shell_patch=shell_patch, sidebar_patch=sidebar_patch, dashboard_patch=dashboard_patch)
    with mock.patch("tests.modal_world.page_text", lambda name: html(page_text(name))):
        return run_scenario(case, page, path, scenario, timeout=120, shell_patch=shell_patch, sidebar_patch=sidebar_patch, dashboard_patch=dashboard_patch)


REFUSE = r"""
out.before=view();
MODE='refused';await refresh();await refresh();
out.during=view();
"""
SAME_PERSON = r"""
store['forgecommand.token']='tok-new';MODE='alice';await refresh();
out.after=view();out.marker=win.marker;
"""
OTHER_PERSON = r"""
store['forgecommand.token']='tok-bob';MODE='bob';await refresh();await refresh();
out.bob=view();out.marker=win.marker;
"""


def refusal_problems(out: dict, form: bool = True) -> list[str]:
    bad = []
    before, during = out["before"], out["during"]
    if before["refused"] or before["reloads"]:
        bad.append("veiled before any refusal")
    if not during["refused"]:
        bad.append("not veiled when refused")
    if not during["personal"]:
        bad.append("the page is not marked data-personal")
    if form and not during["form"]:
        bad.append("no token form")
    if during["user"] != "Not signed in":
        bad.append("sidebar name %r" % during["user"])
    if "Project 1" in during["list"]:
        bad.append("the project list stays")
    return bad


def person_problems(out: dict, most: int = 1) -> list[str]:
    bad = []
    if not 1 <= out["bob"]["reloads"] <= most:      # (the Work page has reloaded for a change of person since FC-31.5a, so there it may be asked twice in one breath: one load)
        bad.append("reloads %r" % out["bob"]["reloads"])
    if out["bob"]["user"] != "Bob":
        bad.append("name %r" % out["bob"]["user"])
    return bad


# only the health read is refused, so nothing else redraws the head: what the page shows is what the veil change alone does
HEAD_STEPS = r"""
const head=()=>({h1:doc.querySelector('.masthead h1').textContent,h1s:doc.querySelectorAll('.masthead h1').length,mode:$('mode-note').textContent,sub:$('page-sub').hidden,doc:doc.title});
{const inner=ROUTES;ROUTES=async(url,method,body)=>MODE==='health'&&url.startsWith('/api/v1/health-summary')?[401,{error:'unauthorized'}]:inner(url,method,body);}
await sleep(300);out.head0=head();
MODE='health';await refresh();await refresh();out.head1=head();
MODE='alice';await refresh();out.head2=head();
"""


class RefusedSignIn(unittest.TestCase):
    # ---- C1
    def test_c1_a_refused_credential_veils_the_lists_and_the_sidebar_says_not_signed_in(self) -> None:
        for key in ("status", "review", "work", "project", "map"):
            with self.subTest(page=key):
                out = go(self, key, REFUSE)
                self.assertEqual([], refusal_problems(out, form=key != "map"), out)
                if key == "map":
                    self.assertTrue(out["during"]["refused"])

    def test_c1_the_work_project_view_shows_the_form_on_a_401(self) -> None:
        out = go(self, "project", "out.before=view();await sleep(100);MODE='refused';$('refresh').click();await sleep(300);out.during=view();out.help=$('token-help').textContent;")
        self.assertTrue(out["during"]["form"], out)

    # ---- C2
    def test_c2_the_same_persons_new_token_lifts_the_veil_without_a_reload_and_keeps_typed_words(self) -> None:
        for key in ("status", "review", "work", "map"):
            with self.subTest(page=key):
                typed = "const box=$('msg-text');if(box)box.value='half-written words';" if key == "work" else ""
                out = go(self, key, typed + REFUSE + SAME_PERSON + ("out.words=$('msg-text').value;" if key == "work" else ""))
                self.assertTrue(out["during"]["refused"], out)
                self.assertFalse(out["after"]["refused"], out)
                self.assertEqual(0, out["after"]["reloads"], out)
                self.assertEqual("Ada", out["after"]["user"], out)
                if key == "work":
                    self.assertEqual("half-written words", out["words"])

    # ---- C3
    def test_c3_another_persons_token_reloads_the_page_once(self) -> None:
        for key in ("status", "review", "admin", "account"):
            with self.subTest(page=key):
                out = go(self, key, REFUSE + OTHER_PERSON)
                self.assertEqual([], person_problems(out), out)
                self.assertEqual("first", out["marker"])

    # ---- C4
    def test_c4_a_replaced_credential_is_read_at_once_and_another_person_reloads(self) -> None:
        for key in ("status", "work"):
            with self.subTest(page=key):
                out = go(self, key, "out.before=view();" + OTHER_PERSON)
                self.assertEqual([], person_problems(out, 2 if key == "work" else 1), out)
                self.assertFalse(out["bob"]["refused"])

    # ---- C5
    def test_c5_a_failed_read_veils_nothing_and_keeps_the_list(self) -> None:
        for key in ("status", "work", "map"):
            with self.subTest(page=key):
                out = go(self, key, "MODE='down';await refresh();await refresh();out.during=view();")
                self.assertFalse(out["during"]["refused"], out)
                self.assertEqual(0, out["during"]["reloads"])
                self.assertEqual("Ada", out["during"]["user"])
                self.assertIn("Project 1", out["during"]["list"])

    # ---- C6
    def test_c6_a_first_visit_with_no_credential_veils_nothing(self) -> None:
        for key in ("status", "review", "work"):
            with self.subTest(page=key):
                out = go(self, key, "await refresh();out.now=view();", start="delete store['forgecommand.token'];MODE='refused';")
                self.assertFalse(out["now"]["refused"], out)
                self.assertEqual(0, out["now"]["reloads"])
                self.assertEqual("Not signed in", out["now"]["user"])

    # ---- C7
    def test_c7_a_403_with_a_session_veils_nothing_and_keeps_the_name(self) -> None:
        out = go(self, "status", "MODE='narrow';await refresh();await refresh();out.now=view();")
        self.assertFalse(out["now"]["refused"], out)
        self.assertEqual("Ada", out["now"]["user"])

    def test_c7_a_disabled_account_is_refused_with_a_403_and_veils(self) -> None:
        out = go(self, "status", "MODE='disabled';await refresh();out.now=view();MODE='alice';await refresh();out.back=view();")
        self.assertTrue(out["now"]["refused"], out)
        self.assertFalse(out["back"]["refused"], out)

    def test_c7_a_403_on_both_says_not_allowed_here_in_the_sidebar_and_keeps_the_bar_words(self) -> None:
        out = go(self, "status", "await refresh();out.now=view();", start="MODE='forbid';")
        now = out["now"]
        self.assertEqual("Not allowed here", now["user"], out)
        self.assertEqual("This sign-in may not see this. Ask an administrator.", now["role"])
        self.assertEqual("This sign-in may not see projects here.", now["list"])
        self.assertIn("not allowed to read its state", now["bar"])
        self.assertFalse(now["refused"])

    def test_c7_a_403_on_the_project_list_replaces_a_list_drawn_before(self) -> None:
        out = go(self, "status", "out.before=view();MODE='forbid';await refresh();await sleep(300);out.now=view();")
        self.assertIn("Project 1", out["before"]["list"])
        self.assertEqual("This sign-in may not see projects here.", out["now"]["list"], out)

    def test_c7_a_narrow_credential_does_not_reread_the_projects_every_tick(self) -> None:
        reads = "FETCHES.filter(f=>f.url.startsWith('/api/v1/work-projects')).length"
        out = go(self, "status", "MODE='narrow';await refresh();out.first=%s;for(let i=0;i<4;i++)await refresh();out.later=%s;" % (reads, reads))
        self.assertEqual(out["first"], out["later"], out)

    def test_c7_docs_account_admin_and_skills_are_not_veiled_and_the_rule_is_in_the_stylesheet(self) -> None:
        for name in ("status", "review", "dashboard", "agent-map"):
            self.assertRegex(page_text(name + ".html"), r'<main id="main"[^>]*\sdata-personal', name)
        for name in ("docs", "account", "admin", "skills"):
            self.assertNotIn("data-personal", page_text(name + ".html"), name)
        css = TEMPLATES.joinpath("dashboard.css").read_text(encoding="utf-8")
        self.assertIn('html[data-refused] main[data-personal]>:not(#token-panel):not([role="status"]){display:none}', css)
        self.assertNotRegex(css, r"html\[data-refused\][^{]*\{[^}]*(?:visibility|opacity)")

    # ---- C8: each guard removed must fail a test
    def test_c8_without_the_credential_check_a_replaced_token_is_not_read(self) -> None:
        out = go(self, "status", OTHER_PERSON, shell_patch=[["||savedToken()!==S.readWith", ""]])
        self.assertNotEqual([], person_problems(out), out)

    def test_c8_without_the_reload_another_person_stays(self) -> None:
        out = go(self, "status", REFUSE + OTHER_PERSON, shell_patch=[["window.location.reload();", ""]])
        self.assertNotEqual([], person_problems(out), out)

    def test_c8_without_clearing_the_session_the_name_stays(self) -> None:
        out = go(self, "status", REFUSE, shell_patch=[["if(response.status===401)S.session=null;", ""]])
        self.assertIn("sidebar name 'Ada'", refusal_problems(out), out)

    def test_c8_without_data_personal_on_status_the_page_is_not_marked(self) -> None:
        out = go(self, "status", REFUSE, html=lambda text: text.replace(" data-personal", ""))
        self.assertIn("the page is not marked data-personal", refusal_problems(out), out)

    def test_c8_without_the_list_replacement_the_old_list_stays(self) -> None:
        out = go(self, "status", REFUSE, sidebar_patch=[["if(signedOut&&N.loaded)N.loaded=false;", ""]])
        self.assertIn("the project list stays", refusal_problems(out), out)

    def test_c8_without_the_not_allowed_words_the_sidebar_says_not_signed_in(self) -> None:
        out = go(self, "status", "await refresh();out.now=view();", start="MODE='forbid';", sidebar_patch=[["refused?'Not allowed here':signedOut", "signedOut"]])
        self.assertNotEqual("Not allowed here", out["now"]["user"], out)


    # ---- C9 (repair 2): the page head of the Work project view is plain while the credential is refused
    def test_c9_the_project_head_goes_plain_on_refusal_and_comes_back_when_the_veil_lifts(self) -> None:
        out = go(self, "project", HEAD_STEPS)
        before, during, after = out["head0"], out["head1"], out["head2"]
        self.assertNotIn(before["h1"], ("Work", "Project", ""), out)      # the project's own name was drawn first
        self.assertEqual(1, before["h1s"], out)
        self.assertIn("You can make changes here", before["mode"], out)
        self.assertEqual({"h1": "Work", "mode": "View only", "sub": True, "doc": "ForgeCommand: Work", "h1s": 1}, during, out)
        self.assertEqual(before, after, out)

    # ---- C8 (repair 2)
    def test_c8_without_the_plain_head_the_project_name_stays_on_a_refused_page(self) -> None:
        out = go(self, "project", HEAD_STEPS, dashboard_patch=[["veiled?'Work':HEAD.title", "HEAD.title"]])
        self.assertEqual("Project 1", out["head1"]["h1"], out)

    def test_c8_without_the_plain_tab_name_the_project_stays_in_the_page_title(self) -> None:
        out = go(self, "project", HEAD_STEPS, dashboard_patch=[["(veiled?'Work':HEAD.tab)", "HEAD.tab"]])
        self.assertIn("Project 1", out["head1"]["doc"], out)

    def test_c8_without_telling_the_page_the_veil_changed_the_project_head_stays(self) -> None:
        out = go(self, "project", HEAD_STEPS.replace("MODE='health';await refresh();await refresh();", "MODE='health';win.ForgeShell.refreshNow();await sleep(350);"), shell_patch=[["VEIL_LISTENERS.forEach(callback=>{try{callback();}catch(failure){}});", ""]])
        self.assertNotEqual("Work", out["head1"]["h1"], out)

    def test_c8_without_the_plain_mode_note_the_old_words_stay(self) -> None:
        out = go(self, "project", HEAD_STEPS, dashboard_patch=[["veiled?'View only':HEAD.mode", "HEAD.mode"]])
        self.assertIn("You can make changes here", out["head1"]["mode"], out)

    def test_c8_without_the_head_coming_back_the_plain_words_stay_after_the_veil_lifts(self) -> None:
        out = go(self, "project", HEAD_STEPS, dashboard_patch=[["veiled=document.documentElement.hasAttribute('data-refused');", "veiled=true;"]])
        self.assertNotEqual("Project 1", out["head2"]["h1"], out)


if __name__ == "__main__":
    unittest.main()
