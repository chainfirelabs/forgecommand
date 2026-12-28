"""L-WEB-b: web interface Lows UI-04..UI-14, UI-16..UI-18.  Most checks read the shipped templates; the Review list refresh runs the real review.js under node."""
from __future__ import annotations

import re
import unittest

from tests.test_admin_pages import run_node
from tests.test_review_list_actions import SCENARIO
from tests.test_request_pages import TEMPLATES
from tests.test_review_fixes import page_ids
from tests.test_review_fixes import run_node as run_page_node
from tests.zone_pin import pin_zone

CSS = (TEMPLATES / "dashboard.css").read_text(encoding="utf-8")
DASH_JS = (TEMPLATES / "dashboard.js").read_text(encoding="utf-8")
REVIEW_JS = (TEMPLATES / "review.js").read_text(encoding="utf-8")
SHELL_JS = (TEMPLATES / "shell.js").read_text(encoding="utf-8")
SKILLS_JS = (TEMPLATES / "skills.js").read_text(encoding="utf-8")
THEME_JS = (TEMPLATES / "theme.js").read_text(encoding="utf-8")


def html(name: str) -> str:
    return (TEMPLATES / name).read_text(encoding="utf-8")


class CssTests(unittest.TestCase):
    def test_ui04_a_bare_warning_class_has_a_colour_rule_outside_item(self) -> None:
        used = [n for n in ("admin.html", "dashboard.html", "environments.html") if re.search(r'class="warning[ "]', html(n))]
        self.assertTrue(used)
        self.assertRegex(CSS, r"(?:^|\})\s*\.warning\s*\{[^}]*color:var\(--warn-text\)")

    def test_ui07_the_activity_class_is_defined_once_at_top_level(self) -> None:
        self.assertEqual(1, len(re.findall(r"(?:^|\})\s*\.activity\s*\{", CSS)))
        self.assertNotIn('class="activity"', html("dashboard.html"))

    def test_ui09_coarse_pointers_get_44px_on_copy_file_buttons_and_start_options(self) -> None:
        blocks = re.findall(r"@media \(pointer:coarse\)\{(.*?)\}\s*\n", CSS + "\n")
        joined = "".join(blocks)
        for selector in (".msg-copy", ".msg-file button", ".start-options summary"):
            self.assertRegex(joined, re.escape(selector) + r"[^}]*min-block-size:44px")

    def test_ui10_a_document_hit_keeps_the_primary_text_colour(self) -> None:
        self.assertRegex(CSS, r"mark\.doc-hit\{[^}]*color:var\(--text\)")

    def test_ui18_every_var_has_a_definition_and_the_emergency_note_has_a_rule(self) -> None:
        root = re.search(r":root\{color-scheme[^}]*\}", CSS).group(0)
        defined = set(re.findall(r"(--[a-z0-9-]+):", root))
        for extra in re.findall(r"(?m)^\s*:root\{([^}]*)\}", CSS):
            defined |= set(re.findall(r"(--[a-z0-9-]+):", extra))
        for name in set(re.findall(r"var\((--[a-z0-9-]+)(?:,|\))", CSS)):
            if re.search(r"var\(" + name + r"\)", CSS):
                self.assertIn(name, defined, name)
        self.assertNotIn("--warning-text", CSS)
        self.assertIn(".emergency-note", CSS)
        self.assertNotIn("rgb(0 0 0 / .5)", CSS.split(":root{font-family")[1])


class DashboardScriptTests(unittest.TestCase):
    def test_ui05_a_failed_request_read_and_a_failed_project_sync_tell_the_shell(self) -> None:
        for marker in ("if(!Array.isArray(list)){ACT.failures+=1;", "}catch(error){\n    ACT.failures+=1;"):
            at = DASH_JS.index(marker) + len(marker)
            self.assertTrue(DASH_JS[at: at + 20].startswith("shellFailed();"), marker)

    def test_ui06_a_successful_project_sync_clears_the_failure_sentence(self) -> None:
        self.assertIn("P.syncNote", DASH_JS)
        body = DASH_JS.split("async function projectSync(full){")[1].split("function trackDock")[0]
        self.assertRegex(body, r"if\(!\(await readProject\(\)\)\)return;\s*clearSyncNote\(\);")


class ReviewAndShellTests(unittest.TestCase):
    def test_ui11_the_cancel_sheets_are_danger_buttons_and_the_dismiss_is_not_also_cancel(self) -> None:
        for fn in ("function cancelSheet", "function declareEndedSheet"):
            self.assertIn("danger:true", REVIEW_JS.split(fn)[1].split("\n}")[0], fn)
        self.assertIn("dismissLabel:'Keep the task'", REVIEW_JS)
        self.assertIn("$('sheet-confirm').className=spec.danger?'danger':''", REVIEW_JS)
        self.assertIn("controller.emergency_stop'?'danger'", SHELL_JS)

    def test_ui12_a_refused_action_says_what_to_do_in_plain_words(self) -> None:
        self.assertNotIn("This access token cannot do that.", SHELL_JS)
        self.assertNotIn("dashboard-actions preset", REVIEW_JS)
        self.assertNotIn("Opening the dashboard", (TEMPLATES / "sign-in.js").read_text(encoding="utf-8"))

    def test_ui14_the_token_panel_is_not_an_alert_and_token_fields_name_what_they_show(self) -> None:
        self.assertNotIn('id="issued-panel" class="sheet" role="alert"', html("admin.html"))
        for name in ("account.html", "admin.html", "review.html", "status.html", "sign-in.html", "dashboard.html"):
            text = html(name)
            self.assertNotRegex(text, r'<input id="token-input"[^>]*><button[^>]*aria-label="Show password"', name)
        self.assertIn("data-eye-name", THEME_JS)

    def test_ui16_a_stale_mode_says_checking_when_the_tab_comes_back(self) -> None:
        self.assertIn("Checking mode", SHELL_JS)


class EnvironmentTests(unittest.TestCase):
    def test_ui08_the_risk_choices_are_words(self) -> None:
        text = html("environments.html")
        self.assertNotIn("<option>LOW</option>", text)
        self.assertIn('<option value="LOW">Low risk</option>', text)


class RemainderTests(unittest.TestCase):
    """The L-WEB-a remainders: the guided setup command, a plan's expiry in words, the decision words."""

    def test_ho_web_03_setup_is_named_as_the_guided_command_and_parses(self) -> None:
        from tests.test_l_web_a_printed_commands import SRC, _structural_error
        for name in ("service.py", "restore_use_folder.py"):
            text = (SRC / name).read_text(encoding="utf-8")
            self.assertNotRegex(text, r"`forgecommand setup`", name)
        self.assertIsNone(_structural_error(["setup", "wizard"]))
        self.assertIn("`forgecommand setup wizard`", (SRC / "restore_use_folder.py").read_text(encoding="utf-8"))

    def test_ho_web_12_a_plans_expiry_is_a_date_and_minute_not_a_raw_time(self) -> None:
        from forgecommand import attention
        words = getattr(attention, "_expiry_words")  # noqa: B009 (a module-level helper under test)
        pin_zone(self)
        self.assertEqual("2026-11-29 9:05 AM EST", words("2026-11-29T14:05:33+00:00"))
        self.assertEqual("2026-11-29 9:05 AM EST", words("2026-11-29T15:05:33+01:00"))
        self.assertEqual("soon", words("soon"))

    def test_ho_web_14_decision_words_do_not_say_settled_somewhere_else(self) -> None:
        self.assertNotIn("somewhere else", DASH_JS.split("const DECISION_OUTCOME")[1][:4000])
        from forgecommand import decisions, project_messages
        import inspect
        for module in (decisions, project_messages):
            self.assertNotIn("settled somewhere else, so", inspect.getsource(module))
            self.assertNotIn("or settled somewhere else", inspect.getsource(module))


CARDS = r"""
(async()=>{const out={};
  const page=await boot('/review',{actions:ALL,views:()=>[view(RID),view(RID2)],reviews:{[RID]:review(RID,[task('T-1')]),[RID2]:review(RID2,[task('T-9')])},post:()=>response(200,{outcome:'SUCCEEDED',result:{}})});
  const before=page.stats().reviewReads;
  all(cardOf(RID),n=>n.tag==='button').find(b=>b.textContent==='Approve').click();await sleep(40);ids['sheet-confirm'].click();await sleep(200);
  out.before=before;out.after=page.stats().reviewReads;out.cards=cardList().length;out.buttons=names(cardOf(RID2));
  console.log(JSON.stringify(out));process.exit(0);})().catch(e=>{console.error(e&&e.stack||e);process.exit(1);});
"""


class ReviewListRefreshTests(unittest.TestCase):
    def test_ui17_a_decision_re_reads_only_the_decided_card(self) -> None:
        out = run_node(self, SCENARIO + CARDS, "review.js")
        self.assertEqual(2, out["before"])
        self.assertEqual(3, out["after"], "only the decided card is read again (2 first reads + 1)")
        self.assertEqual(2, out["cards"])
        self.assertIn("Approve", out["buttons"])


# AUTH-12: the sign-in page under node with the controller's remembered sign-in lifetime.  The rows are built as in sign-in.html (the box and its label in one row).
REMEMBER_OFFER = r"""
(async()=>{
  const out={};
  const DAYS=Number(process.env.REMEMBER_DAYS);
  Object.defineProperty(Node_.prototype,'parentElement',{get(){return this.parent;}});
  const rows={};
  for(const id of ['sign-in-remember','setup-remember']){
    const row=new Node_('div');const label=new Node_('label');label.textContent='Remember this device';
    row.append(doc.getElementById(id),label);row.querySelector=()=>label;rows[id]={row,label};
    doc.getElementById(id).checked=true;                                            // (as a browser may restore it, before the page has asked)
  }
  launch([F.signin],'/sign-in',(e)=>{
    if(e.url==='/api/v1/sign-in/oidc/start?check=true')return reply(200,{configured:false,remember_days:DAYS});
    if(e.url==='/api/v1/sign-in'&&e.method==='POST')return reply(401,{error:'unauthenticated',message:'That name and password were not accepted.'});
    return reply(404,{});
  });
  await sleep(30);
  out.checked=log.some(e=>e.url==='/api/v1/sign-in/oidc/start?check=true');
  out.hidden={signIn:rows['sign-in-remember'].row.hidden,setup:rows['setup-remember'].row.hidden};
  out.label=rows['sign-in-remember'].label.textContent;
  doc.getElementById('sign-in-name').value='Alex';doc.getElementById('sign-in-password').value='purple harbor lantern 47';
  (ids['password-form'].listeners.submit||[]).forEach(f=>f({preventDefault(){}}));await sleep(30);
  out.remember=log.filter(e=>e.url==='/api/v1/sign-in'&&e.method==='POST').map(e=>e.body.remember);
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class RememberOfferTests(unittest.TestCase):
    def offer(self, days: int) -> dict:
        return run_page_node(self, REMEMBER_OFFER, {"signin": "sign-in.js"}, page_ids("sign-in.html"), {"REMEMBER_DAYS": str(days)})

    def test_with_zero_days_the_box_is_hidden_and_a_sign_in_never_asks_to_be_remembered(self) -> None:
        seen = self.offer(0)
        self.assertTrue(seen["checked"])
        self.assertEqual({"signIn": True, "setup": True}, seen["hidden"])
        self.assertEqual([False], seen["remember"])                                         # one sign-in sent, and not remember=true although the box had been ticked

    def test_with_thirty_days_the_box_is_shown_with_its_lifetime_and_a_ticked_box_is_sent(self) -> None:
        seen = self.offer(30)
        self.assertEqual({"signIn": False, "setup": False}, seen["hidden"])
        self.assertEqual("Remember this device for 30 days", seen["label"])
        self.assertEqual([True], seen["remember"])


if __name__ == "__main__":
    unittest.main()
