"""The Admin page's confirmation sheets name only the factors the account has.

A code-only account sees the code field and words about the code. A password-only account sees the password field and words about the
password. An account with both, with neither, or one the page could not read keeps both fields and the words for both.
"""
from __future__ import annotations

import re
import unittest

from tests import fast_fixtures
from tests.test_request_pages import TEMPLATES
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node
from tests.test_checks_card_page import CARD
from tests.test_policy_admin_page import SECTIONS


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


PASSWORD_ONLY = "{password:{set:true},authenticator:'none'}"
CODE_ONLY = "{password:{set:false},authenticator:'active'}"
BOTH = "{password:{set:true},authenticator:'active'}"
NEITHER = "{password:{set:false},authenticator:'none'}"
UNREAD = "UNREAD"

START_TAIL = " Some sensitive ones do, such as importing a settings file or turning an adapter on. The session is tied to this device."
START = {
    "both": ("Type your password or your authenticator code to start the session. While it is active, each change is shown and confirmed, and most changes do not ask for your password or code again." + START_TAIL,
             "Select Review again, then type your password or code again.", "Type your password or your authenticator code to confirm that it is you. Nothing was changed.",
             "That password or code was not accepted. Nothing was changed, and you are still signed in (an authenticator code works once, so wait for the next one). Make sure your authenticator shows the code for ForgeCommand and this device's clock is right."),
    "password": ("Type your password to start the session. While it is active, each change is shown and confirmed, and most changes do not ask for your password again." + START_TAIL,
                 "Select Review again, then type your password again.", "Type your password to confirm that it is you. Nothing was changed.",
                 "That password was not accepted. Nothing was changed, and you are still signed in."),
    "code": ("Type your authenticator code to start the session. While it is active, each change is shown and confirmed, and most changes do not ask for your code again." + START_TAIL,
             "Select Review again, then type your code again.", "Type your authenticator code to confirm that it is you. Nothing was changed.",
             "That code was not accepted. Nothing was changed, and you are still signed in (an authenticator code works once, so wait for the next one). Make sure your authenticator shows the code for ForgeCommand and this device's clock is right."),
}

# (the one field left shown reads on its own: a code-only account is not told "if you use one")
LABELS = {
    "both": {"password": "Your password (to confirm that it is you)", "code": "Your authenticator code (if you use one)"},
    "password": {"password": "Your password (to confirm that it is you)", "code": "Your authenticator code (if you use one)"},
    "code": {"password": "Your password (to confirm that it is you)", "code": "Your authenticator code, to confirm that it is you"},
}

SESSION_SHEET = r"""
const wrapOf=id=>E('admin-fields').children.find(w=>all(w,n=>n.id===id).length>0);
let started=false;
boot({'/api/v1/admin/emergency/state':response(404,{}),
  '/api/v1/session':()=>ADMINSESSION({available:true,reason:null,needs_session:true,session:null}),
  '/api/v1/account':__ACCOUNT__,
  '/api/v1/admin/preview':PREVIEW('Start an admin session',['Admin session: none -> active on this device'],{confirm_label:'Start the session',step_up:{purpose:'admin.session.start',target:'session'}}),
  '/api/v1/admin/overview':()=>response(403,{message:'Start an admin session first'}),
  '/api/v1/step-up':()=>response(401,{schema_version:'1.0',error:'unauthenticated',message:'That password or code was not accepted.'})});
await sleep(80);
E('session-start').click();await sleep(120);
out.introBefore=said_('admin-sheet-intro');
E('admin-review').click();await sleep(120);
out.shown={password:!wrapOf('admin-field-password').hidden,code:!wrapOf('admin-field-code').hidden};
out.intro=said_('admin-sheet-intro');
out.labels={password:wrapOf('admin-field-password').children[0].textContent,code:wrapOf('admin-field-code').children[0].textContent};
__TYPE__
E('admin-confirm').click();await sleep(200);
out.error=said_('admin-sheet-error');
"""


class SessionStartSheet(unittest.TestCase):
    def play(self, account: str, typed: bool) -> dict:
        account_route = "response(404,{})" if account == UNREAD else account
        type_in = "field('admin-field-password').value='pw-1';field('admin-field-code').value='123456';" if typed else ""
        body = SESSION_SHEET.replace("__ACCOUNT__", account_route).replace("__TYPE__", type_in)
        return run_node(self, ADMIN_NODE + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def check(self, account: str, key: str, shown: dict) -> None:
        intro, again, empty, refused = START[key]
        seen = self.play(account, False)
        self.assertEqual(shown, seen["shown"])
        self.assertEqual(intro, seen["intro"])
        self.assertEqual(LABELS[key], seen["labels"])
        self.assertEqual(empty, seen["error"])
        seen = self.play(account, True)
        self.assertEqual(refused + " " + again, seen["error"])

    def test_a_code_only_account_sees_the_code_field_and_words_about_the_code(self) -> None:
        self.check(CODE_ONLY, "code", {"password": False, "code": True})

    def test_a_password_only_account_sees_the_password_field_and_words_about_the_password(self) -> None:
        self.check(PASSWORD_ONLY, "password", {"password": True, "code": False})

    def test_an_account_with_both_keeps_both_fields_and_the_words_for_both(self) -> None:
        self.check(BOTH, "both", {"password": True, "code": True})

    def test_an_account_with_neither_keeps_both_fields_and_the_words_for_both(self) -> None:
        self.check(NEITHER, "both", {"password": True, "code": True})

    def test_an_account_the_page_could_not_read_shows_both_fields_and_the_words_for_both(self) -> None:
        self.check(UNREAD, "both", {"password": True, "code": True})


CHECK_SHEET = r"""
const wrapOf=id=>E('admin-fields').children.find(w=>all(w,n=>n.id===id).length>0);
boot(ROUTE({'/api/v1/account':__ACCOUNT__,'/api/v1/step-up':()=>response(401,{error:{message:'bad'}})}));await sleep(120);
await click('Remove');
out.intro=said_('admin-sheet-intro');
E('admin-review').click();await sleep(120);
out.shown={password:!wrapOf('admin-field-password').hidden,code:!wrapOf('admin-field-code').hidden};
field('admin-field-password').value='nope';field('admin-field-code').value='123456';E('admin-confirm').click();await sleep(200);
out.error=said_('admin-sheet-error');
"""

CHECK_WORDS = {
    "both": ("then type your password or authenticator code and confirm.", "That password or code was not accepted. Nothing was changed, and you are still signed in (an authenticator code works once, so wait for the next one). Make sure your authenticator shows the code for ForgeCommand and this device's clock is right. Select Review again, then type your password or code again."),
    "password": ("then type your password and confirm.", "That password was not accepted. Nothing was changed, and you are still signed in. Select Review again, then type your password again."),
    "code": ("then type your authenticator code and confirm.", "That code was not accepted. Nothing was changed, and you are still signed in (an authenticator code works once, so wait for the next one). Make sure your authenticator shows the code for ForgeCommand and this device's clock is right. Select Review again, then type your code again."),
}


class ChecksSheet(unittest.TestCase):
    def play(self, account: str) -> dict:
        body = CHECK_SHEET.replace("__ACCOUNT__", account)
        return run_node(self, ADMIN_NODE + SECTIONS + CARD + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def check(self, account: str, key: str, shown: dict) -> None:
        seen = self.play(account)
        intro, error = CHECK_WORDS[key]
        self.assertEqual(shown, seen["shown"])
        self.assertIn(intro, seen["intro"])
        self.assertEqual(error, seen["error"])

    def test_a_code_only_account_is_asked_for_the_code(self) -> None:
        self.check("response(200," + CODE_ONLY + ")", "code", {"password": False, "code": True})

    def test_a_password_only_account_is_asked_for_the_password(self) -> None:
        self.check("response(200," + PASSWORD_ONLY + ")", "password", {"password": True, "code": False})

    def test_an_account_with_both_keeps_the_words_for_both(self) -> None:
        self.check("response(200," + BOTH + ")", "both", {"password": True, "code": True})

    def test_an_unread_account_keeps_the_words_for_both(self) -> None:
        self.check("response(404,{})", "both", {"password": True, "code": True})


IMPORT_SHEET = r"""
const wrapOf=id=>E('admin-fields').children.find(w=>all(w,n=>n.id===id).length>0);
const realParse=JSON.parse;JSON.parse=text=>text instanceof Blob?{}:realParse(text);      /* (the page sends the file itself as the request body, which the shared fetch stand-in would parse as JSON) */
const settingsFile=Object.assign(new Blob(['{"example_setting":1}']),{name:'example-settings.json'});
out.staged=[];
const staging=(url,method,body)=>{out.staged.push({url:url,purpose:log[log.length-1].headers['X-ForgeCommand-Upload-Purpose'],name:log[log.length-1].headers['X-ForgeCommand-Upload-Name']});return response(200,{upload_id:'up-example-1',sha256:'a'.repeat(64)});};
boot(ROUTES(Object.assign(JSON.parse(JSON.stringify(OVERVIEW)),{settings:{readable:true,problem:null,settings:[]}}),{'/api/v1/account':__ACCOUNT__,'/api/v1/uploads':staging,
  '/api/v1/admin/preview':PREVIEW('Import a settings file',['Setting example_setting: 0 -> 1'],{plan_digest:'c'.repeat(64),confirm_label:'Import the file'}),
  '/api/v1/step-up':()=>__PROOF__?response(200,{step_up:{proof:'proof-example-1'}}):response(401,{schema_version:'1.0',error:'unauthenticated',message:'That password or code was not accepted.'}),
  '/api/v1/intents':()=>response(412,{message:'stale'})}));
await sleep(150);
all(E('settings'),n=>n.tag==='button'&&n.textContent==='Import settings file')[0].click();await sleep(150);
out.intro=said_('admin-sheet-intro');
out.shown={password:!wrapOf('admin-field-password').hidden,code:!wrapOf('admin-field-code').hidden};
out.labels={password:wrapOf('admin-field-password').children[0].textContent,code:wrapOf('admin-field-code').children[0].textContent};
field('admin-field-file').files=[settingsFile];
E('admin-review').click();await sleep(200);
out.button=E('admin-confirm').textContent;
__TYPE__
E('admin-confirm').click();await sleep(200);
out.error=said_('admin-sheet-error');
"""

IMPORT_INTRO = "Choose a file made by forgecommand settings export. It is sent to the controller, checked with the same rules as the command line, and shown here as what would change. Nothing is written until you confirm with your "
CODE_ONCE_WORDS = " (an authenticator code works once, so wait for the next one). Make sure your authenticator shows the code for ForgeCommand and this device's clock is right."
IMPORT_WORDS = {
    "both": (IMPORT_INTRO + "password or code.", "Type your password (or the code from your authenticator) to confirm that it is you. Nothing was changed.",
             "That password or code was not accepted. Nothing was changed, and you are still signed in. Check them and try again" + CODE_ONCE_WORDS,
             "This changed since you looked. Type your password or code again, then select Review."),
    "password": (IMPORT_INTRO + "password.", "Type your password to confirm that it is you. Nothing was changed.",
                 "That password was not accepted. Nothing was changed, and you are still signed in. Check it and try again.",
                 "This changed since you looked. Type your password again, then select Review."),
    "code": (IMPORT_INTRO + "code.", "Type the code from your authenticator to confirm that it is you. Nothing was changed.",
             "That code was not accepted. Nothing was changed, and you are still signed in. Check it and try again" + CODE_ONCE_WORDS,
             "This changed since you looked. Type your code again, then select Review."),
}
IMPORT_LABELS = {
    "both": {"password": "Your password, to confirm that it is you", "code": "Or the code from your authenticator"},
    "password": {"password": "Your password, to confirm that it is you", "code": "Or the code from your authenticator"},
    "code": {"password": "Your password, to confirm that it is you", "code": "Your authenticator code, to confirm that it is you"},
}


class ImportSettingsSheet(unittest.TestCase):
    """The settings import sheet, driven with a made-up file that the page stages before the preview."""

    def play(self, account: str, mode: str) -> dict:
        account_route = "response(404,{})" if account == UNREAD else account
        type_in = "" if mode == "empty" else "field('admin-field-password').value='pw-1';field('admin-field-code').value='123456';"
        body = IMPORT_SHEET.replace("__ACCOUNT__", account_route).replace("__TYPE__", type_in).replace("__PROOF__", "true" if mode == "stale" else "false")
        return run_node(self, ADMIN_NODE + SECTIONS + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def check(self, account: str, key: str, shown: dict) -> None:
        intro, empty, refused, stale = IMPORT_WORDS[key]
        seen = self.play(account, "empty")
        self.assertEqual(shown, seen["shown"])
        self.assertEqual(intro, seen["intro"])
        self.assertEqual(IMPORT_LABELS[key], seen["labels"])
        self.assertEqual([{"url": "/api/v1/uploads", "purpose": "settings.import", "name": "example-settings.json"}], seen["staged"])
        self.assertEqual("Import the file", seen["button"])
        self.assertEqual(empty, seen["error"])
        self.assertEqual(refused, self.play(account, "refused")["error"])
        self.assertEqual(stale, self.play(account, "stale")["error"])

    def test_a_code_only_account_is_asked_for_the_code(self) -> None:
        self.check(CODE_ONLY, "code", {"password": False, "code": True})

    def test_a_password_only_account_is_asked_for_the_password(self) -> None:
        self.check(PASSWORD_ONLY, "password", {"password": True, "code": False})

    def test_an_account_with_both_keeps_the_words_for_both(self) -> None:
        self.check(BOTH, "both", {"password": True, "code": True})


CARD_SENTENCES = (
    ("review.js", "Approving here only records"),
    ("admin.js", "An approval lets an agent run one exact script"),
    ("admin.js", "Turning one on needs"),
    ("admin.js", "The programs the controller runs to verify a repository"),
    ("admin.js", "Apply a settings file made with forgecommand settings export"),
    ("admin.js", "You will see exactly what turning it on records"),
    ("admin.js", "You will see exactly what the restart records"),
    ("admin.js", "The commands the controller runs as checks are changed on the Checks card below"),
)


class CardSentencesNameNoFactor(unittest.TestCase):
    """Eight card sentences are drawn before the page reads the account, so they stay true for every account and name no factor."""

    def literal(self, name: str, anchor: str) -> str:
        source = (TEMPLATES / name).read_text(encoding="utf-8")
        found = [m.group(1) for m in re.finditer(r"'((?:[^'\\\n]|\\.)*)'", source) if anchor in m.group(1)]
        self.assertEqual(1, len(found), (name, anchor))
        return found[0]

    def test_the_four_cards_name_no_factor_and_say_it_is_the_person_confirming(self) -> None:
        for name, anchor in CARD_SENTENCES:
            text = self.literal(name, anchor)
            self.assertIsNone(re.search(r"\b(password|code|authenticator|proof)\b", text, re.IGNORECASE), (name, anchor))
            self.assertIn("it is you", text, (name, anchor))


if __name__ == "__main__":
    unittest.main()
