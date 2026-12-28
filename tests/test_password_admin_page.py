"""Stage 17a.4 (D-035): the Admin page's people and devices lists with password sign-in, run under node against a tiny fake DOM and a fake controller.

The controller decides everything (see test_password_admin).  Here the page is checked to say who has a password, an authenticator, a pending setup code and active sign-ins; to offer
Issue a setup code, Reset password and End all sign-ins only where they apply; to preview each change and send it bound to that preview; to show a setup code once, as text, a link
and a QR picture, and then remove it; and to list password sign-ins beside the tokens.
"""
from __future__ import annotations

import unittest

from tests import fast_fixtures
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


CREDENTIALS = r"""
const WITH=JSON.parse(JSON.stringify(OVERVIEW));
Object.assign(WITH.people[0],{password:true,password_set_at:'2026-10-10T10:00:00+00:00',authenticator:'none',setup_code:null,setup_code_expired:false,sessions:2});
Object.assign(WITH.people[1],{password:false,password_set_at:null,authenticator:'none',setup_code:{issued_at:'2026-10-10T10:00:00+00:00',expires_at:'2026-10-11T10:00:00+00:00'},setup_code_expired:false,sessions:0});
Object.assign(WITH.people[2],{password:false,password_set_at:null,authenticator:'none',setup_code:null,setup_code_expired:false,sessions:0});
WITH.sessions=[{session_id:'0123456789abcdef',account_id:'ac-1111111111111111',account:'Alex',device:'Firefox on Linux',address:'192.168.1.20',method:'password',remembered:false,signed_in_at:'2026-10-10T10:00:00+00:00',last_seen_at:'2026-10-10T10:30:00+00:00',expires_at:'2026-10-10T22:00:00+00:00',idle_limit_seconds:7200,principal:'session:0123456789abcdef',this_one:false,you:true},
  {session_id:'fedcba9876543210',account_id:'ac-1111111111111111',account:'Alex',device:'Chrome on Android',address:'192.168.1.31',method:'password+authenticator',remembered:true,signed_in_at:'2026-10-09T10:00:00+00:00',last_seen_at:'2026-10-10T09:00:00+00:00',expires_at:'2026-11-08T10:00:00+00:00',idle_limit_seconds:2592000,principal:'session:fedcba9876543210',this_one:false,you:false}];
const SETUP_ONCE={setup_code:'ABCD-EFGH-JKLM-NPQR-STUV',setup_code_link:'https://forge.example.test/sign-in#setup=ABCD-EFGH-JKLM-NPQR-STUV',qr_svg:'<svg xmlns="http://www.w3.org/2000/svg"></svg>',qr_encodes:'the sign-in link'};
const BASE=()=>({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':WITH});
"""


class PasswordPeopleTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, ADMIN_NODE + CREDENTIALS + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_each_person_says_how_they_sign_in_and_the_buttons_that_apply_are_offered(self) -> None:
        seen = self.scenario("""
          boot(BASE());await sleep(120);
          const textOf=n=>(n.textContent||'')+(n.kids||[]).map(textOf).join('');const card=name=>all(E('people'),n=>n.tag==='tr'&&all(n,h=>h.tag==='th'&&h.attrs.scope==='row'&&textOf(h).startsWith(name)).length>0)[0];
          out.alex={text:textOf(card('Alex')),buttons:buttons(card('Alex')).map(b=>b.textContent)};
          out.team={text:textOf(card('team-reviewer')),buttons:buttons(card('team-reviewer')).map(b=>b.textContent)};
          out.gone={text:textOf(card('Gone')),buttons:buttons(card('Gone')).map(b=>b.textContent)};
        """)
        self.assertIn("Password sign-in: password set · 2 active sign-ins", seen["alex"]["text"])
        self.assertIn("Password sign-in: no password yet · setup code waiting until", seen["team"]["text"])
        self.assertNotIn("Password sign-in", seen["gone"]["text"])
        self.assertEqual(["Issue a setup code", "Reset password", "End all sign-ins"], seen["alex"]["buttons"][:3])
        self.assertEqual(["Issue a setup code", "Reset password"], seen["team"]["buttons"][:2])                       # no sign-in to end
        self.assertEqual([], [label for label in seen["gone"]["buttons"] if label in {"Issue a setup code", "Reset password", "End all sign-ins"}])

    def test_the_page_still_works_against_a_controller_that_does_not_report_passwords(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':OVERVIEW});await sleep(120);
          out.text=said_('people');out.labels=buttons(E('people')).map(b=>b.textContent);
        """)
        self.assertNotIn("Password sign-in", seen["text"])
        self.assertNotIn("Issue a setup code", seen["labels"])
        self.assertIn("Rename", seen["labels"])

    def test_issuing_a_setup_code_is_previewed_sent_with_the_digest_and_shown_once_then_removed(self) -> None:
        seen = self.scenario("""
          boot(Object.assign(BASE(),{
            '/api/v1/admin/preview':(url)=>{out.previewUrl=decodeURIComponent(url);return PREVIEW('Issue a setup code for team-reviewer',['Setup code for team-reviewer: none → a new one','The code works once and for 24 hours.'],{confirm_label:'Issue the setup code'});},
            '/api/v1/intents':(url,method,body)=>{out.sent=body;return response(200,{outcome:'SUCCEEDED',result:{account:'team-reviewer',expires_at:'2026-10-11T10:00:00+00:00',sessions_ended:0,authenticator_cleared:false,secret_shown_once:true},once:SETUP_ONCE});}}));
          await sleep(120);
          const textOf=n=>(n.textContent||'')+(n.kids||[]).map(textOf).join('');const card=name=>all(E('people'),n=>n.tag==='tr'&&all(n,h=>h.tag==='th'&&h.attrs.scope==='row'&&textOf(h).startsWith(name)).length>0)[0];
          buttons(card('team-reviewer')).find(b=>b.textContent==='Issue a setup code').click();await sleep(80);
          out.sheet={title:said_('admin-sheet-title'),body:said_('admin-sheet-body'),confirm:said_('admin-confirm'),disabled:E('admin-confirm').disabled};
          E('admin-confirm').click();await sleep(150);
          const panel=E('issued-panel');
          out.issued={hidden:panel.hidden,title:said_('issued-title'),body:said_('issued-body'),warning:said_('issued-warning'),images:all(E('issued-body'),n=>n.tag==='img').length,buttons:buttons(E('issued-body')).map(b=>b.textContent)};
          E('issued-done').click();
          out.closed={hidden:panel.hidden,body:said_('issued-body'),everywhere:JSON.stringify(Object.values(ids).map(n=>n.textContent)).includes('ABCD-EFGH'),message:said_('admin-message')};
        """)
        self.assertIn("/api/v1/admin/preview?type=admin.account.issue_setup_code&target=ac-2222222222222222", seen["previewUrl"])
        self.assertIn('"origin":"https://forge.example.test"', seen["previewUrl"])                  # the page's own address, because the listener was started for it
        self.assertEqual(("Issue a setup code for team-reviewer", "Issue the setup code", False), (seen["sheet"]["title"], seen["sheet"]["confirm"], seen["sheet"]["disabled"]))
        self.assertEqual(("admin.account.issue_setup_code", "ac-2222222222222222", "f" * 64), (seen["sent"]["intent_type"], seen["sent"]["target"], seen["sent"]["precondition_digest"]))
        self.assertFalse(seen["issued"]["hidden"])
        self.assertEqual("Setup code for team-reviewer", seen["issued"]["title"])
        self.assertIn("ABCD-EFGH-JKLM-NPQR-STUV", seen["issued"]["body"])
        self.assertIn("https://forge.example.test/sign-in#setup=ABCD-EFGH-JKLM-NPQR-STUV", seen["issued"]["body"])
        self.assertIn("works once", seen["issued"]["body"])
        self.assertIn("only time the setup code is shown", seen["issued"]["warning"])
        self.assertEqual(1, seen["issued"]["images"])
        self.assertEqual(["Copy the code", "Copy the link"], seen["issued"]["buttons"])
        self.assertTrue(seen["closed"]["hidden"])
        self.assertEqual("", seen["closed"]["body"])
        self.assertFalse(seen["closed"]["everywhere"])                                                  # nowhere on the page after it is closed
        self.assertIn("no longer shown", seen["closed"]["message"])

    def test_reset_password_offers_to_clear_a_lost_authenticator_only_when_there_is_one(self) -> None:
        seen = self.scenario("""
          const O=JSON.parse(JSON.stringify(WITH));O.people[1].authenticator='active';
          boot(Object.assign(BASE(),{'/api/v1/admin/overview':O,
            '/api/v1/admin/preview':(url)=>{out.previews=(out.previews||[]).concat([decodeURIComponent(url)]);return PREVIEW('Reset the password of x',['Password of x: set → removed']);},
            '/api/v1/intents':(url,method,body)=>{out.sent=body;return response(200,{outcome:'SUCCEEDED',result:{account:'x',expires_at:'t',sessions_ended:1,authenticator_cleared:true},once:SETUP_ONCE});}}));
          await sleep(120);
          const textOf=n=>(n.textContent||'')+(n.kids||[]).map(textOf).join('');const card=name=>all(E('people'),n=>n.tag==='tr'&&all(n,h=>h.tag==='th'&&h.attrs.scope==='row'&&textOf(h).startsWith(name)).length>0)[0];
          buttons(card('Alex')).find(b=>b.textContent==='Reset password').click();await sleep(60);
          out.alexFields=all(E('admin-fields'),n=>n.tag==='label').map(n=>n.textContent);
          E('admin-cancel').click();
          buttons(card('team-reviewer')).find(b=>b.textContent==='Reset password').click();await sleep(30);
          out.teamFields=all(E('admin-fields'),n=>n.tag==='label').map(n=>n.textContent).filter(t=>t.includes('authenticator'));
          const boxes=all(E('admin-fields'),n=>n.tag==='input');boxes.forEach(n=>{n.checked=true;});
          E('admin-review').click();await sleep(80);
          out.previewUrl=out.previews[out.previews.length-1];
          E('admin-confirm').click();await sleep(150);
          out.shown=said_('issued-title');out.result=said_('issued-body');
        """)
        self.assertEqual([], [text for text in seen["alexFields"] if "authenticator" in text])
        self.assertTrue(any("Also clear their authenticator" in text for text in seen["teamFields"]))
        self.assertIn('"clear_authenticator":true', seen["previewUrl"])
        self.assertEqual(True, seen["sent"]["params"]["clear_authenticator"])
        self.assertEqual("admin.account.reset_password", seen["sent"]["intent_type"])
        self.assertEqual("Setup code for x", seen["shown"])
        self.assertIn("1 sign-in ended", seen["result"])
        self.assertIn("authenticator cleared", seen["result"])

    def test_password_sign_ins_are_listed_beside_the_tokens_and_can_be_ended(self) -> None:
        seen = self.scenario("""
          boot(Object.assign(BASE(),{'/api/v1/admin/preview':(url)=>{out.previewUrl=decodeURIComponent(url);return PREVIEW('End a sign-in of Alex',['Sign-in on Chrome on Android: signed in → ended']);},
            '/api/v1/intents':(url,method,body)=>{out.sent=body;return response(200,{outcome:'SUCCEEDED',result:{session_id:'fedcba9876543210',ended:true}});}}));
          await sleep(120);
          const cards=all(E('devices'),n=>n.className==='item'&&n.textContent.startsWith('Password sign-in'));
          out.cards=cards.map(c=>c.textContent);
          const other=cards.find(c=>c.textContent.includes('Chrome on Android'));
          buttons(other).find(b=>b.textContent==='End').click();await sleep(80);
          E('admin-confirm').click();await sleep(150);
        """)
        self.assertEqual(2, len(seen["cards"]))
        self.assertIn("Alex · password · the sign-in you are using", seen["cards"][0])
        self.assertIn("Alex · password and authenticator · remembered", seen["cards"][1])
        self.assertIn("From 192.168.1.31", seen["cards"][1])
        self.assertIn("type=admin.signin_session.end&target=fedcba9876543210", seen["previewUrl"])
        self.assertEqual(("admin.signin_session.end", "fedcba9876543210"), (seen["sent"]["intent_type"], seen["sent"]["target"]))

    def test_the_end_all_button_asks_the_controller_for_its_preview(self) -> None:
        seen = self.scenario("""
          boot(Object.assign(BASE(),{'/api/v1/admin/preview':(url)=>{out.previewUrl=decodeURIComponent(url);return PREVIEW('End every sign-in of Alex',['Sign-in sessions of Alex: 2 → 0'],{ends_your_session:true});}}));
          await sleep(120);
          const textOf=n=>(n.textContent||'')+(n.kids||[]).map(textOf).join('');const card=name=>all(E('people'),n=>n.tag==='tr'&&all(n,h=>h.tag==='th'&&h.attrs.scope==='row'&&textOf(h).startsWith(name)).length>0)[0];
          buttons(card('Alex')).find(b=>b.textContent==='End all sign-ins').click();await sleep(80);
          out.body=said_('admin-sheet-body');
        """)
        self.assertIn("admin.account.end_sessions&target=ac-1111111111111111", seen["previewUrl"])
        self.assertIn("This ends your admin session.", seen["body"])


if __name__ == "__main__":
    unittest.main()
