"""SOL-MAX H-05 h05g1: the Admin page's read-only "Certificates" card agrees with ``forgecommand certificates list``.

Python: the overview carries the very rows and states ``list_certificates`` returns (real OpenSSL in a temporary controller root); with no controller in this process, or when the
listing fails, the section says so in words and the rest of the overview is intact.  Node (the real admin.js, the real page markup and the shared card script against a fake
DOM): one row per certificate with the right pill per state, an expired or unreadable certificate raised under the collapsed header with its command, a pin pointing at
``replace``, ids only inside Technical details, Renew / Replace row buttons on the right rows only (h05g2c), and the unreadable view showing its sentence.  Each node test names the mutant it fails under.
"""
from __future__ import annotations

import re
import json
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import certificates_cli
from forgecommand.config import Settings
from forgecommand.enrollment import Enrollment
from forgecommand.machine_ca import MachineAuthority, MachineAuthorityError, database_has_issued, fingerprint_of
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.test_admin_pages import run_node
from tests.test_certificates_cli import CONFIG, HOST
from tests.test_collapsible_cards import admin_scenario
from tests.test_front_certificate import ADDRESS, make_request
from tests.test_request_pages import parse


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class OverviewAgreesWithTheCommand(AdminWorld):
    def setUp(self) -> None:
        super().setUp()
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        (self.root / "config").mkdir()
        (self.root / "config" / "controller.json").write_text(json.dumps(CONFIG))
        self.settings = Settings.from_root(self.root)
        state = Path(self.settings.database).parent
        authority = MachineAuthority(state)
        authority.ensure()
        authority.server_credentials(["worker.example.test"])
        authority.inference_client_credentials(HOST)
        authority.issue_front(make_request(), HOST, ADDRESS, 8443, "grant-1")
        trust = state / "inference-trust"
        trust.mkdir()
        (trust / f"{fingerprint_of(authority.certificate_pem())}.pem").write_text(authority.certificate_pem())
        (trust / ("0" * 64 + ".pem")).write_text("garbage")                       # an unreadable pin: UNREADABLE

    def install_controller(self) -> None:
        db = self.service.admin.db
        enrollment = Enrollment(db, MachineAuthority(Path(db.path).parent, has_issued=database_has_issued(db)))
        stub = SimpleNamespace(settings=self.settings, enrollment=enrollment)          # what the machines section reads from a controller
        self.service.admin.machine_controller = lambda: stub

    def test_the_overview_carries_the_rows_and_states_the_command_lists(self) -> None:
        self.install_controller()
        self.assertEqual(200, self.start_session()[0])
        status, body = self.overview("alex-phone")
        self.assertEqual(200, status, body)
        shown = body["certificates"]
        listed = certificates_cli.list_certificates(self.settings, now=datetime.now(UTC))
        self.assertTrue(shown["readable"])
        self.assertEqual(listed["certificates"], shown["certificates"])          # mutant: drop or reshape a row in certificates_overview -> unequal
        self.assertEqual(listed["needs_attention"], shown["needs_attention"])
        self.assertEqual(listed["next"], shown["next"])
        states = {row["id"]: row["state"] for row in shown["certificates"]}
        self.assertEqual("UNREADABLE", states["pin:" + "0" * 64])
        self.assertEqual("OK", states["listener"])
        self.assertGreaterEqual(len(states), 5)

    def test_without_a_controller_in_this_process_the_section_says_so_and_the_rest_of_the_overview_is_intact(self) -> None:
        self.service.admin.machine_controller = None
        self.assertEqual(200, self.start_session()[0])
        status, body = self.overview("alex-phone")
        self.assertEqual(200, status, body)
        self.assertFalse(body["certificates"]["readable"])
        self.assertEqual([], body["certificates"]["certificates"])
        self.assertIn("forgecommand certificates list", body["certificates"]["problem"])
        self.assertTrue(body["people"] and "machines" in body and "cloud" in body)          # mutant: let the missing controller raise -> no overview at all

    def test_a_listing_that_fails_gives_a_plain_sentence_and_the_rest_of_the_overview_is_intact(self) -> None:
        self.install_controller()
        self.assertEqual(200, self.start_session()[0])
        with patch.object(certificates_cli, "list_certificates", side_effect=MachineAuthorityError("the authority folder cannot be read")):
            status, body = self.overview("alex-phone")
        self.assertEqual(200, status, body)
        self.assertFalse(body["certificates"]["readable"])
        self.assertIn("the authority folder cannot be read", body["certificates"]["problem"])          # mutant: no try/except -> status 500
        self.assertTrue(body["people"])

    def test_a_controller_that_cannot_be_built_gives_a_plain_sentence_and_the_rest_of_the_overview_is_intact(self) -> None:
        def cannot_build() -> None:
            raise ValueError("the controller configuration is missing")
        self.service.admin.machine_controller = cannot_build
        self.assertEqual(200, self.start_session()[0])
        status, body = self.overview("alex-phone")
        self.assertEqual(200, status, body)
        self.assertFalse(body["certificates"]["readable"])
        self.assertEqual([], body["certificates"]["certificates"])
        self.assertIn("forgecommand certificates list", body["certificates"]["problem"])          # mutant: build the controller outside the try -> status 500
        self.assertTrue(body["people"] and "cloud" in body)


CERTS = r"""
const ROW=(id,what,state,over)=>Object.assign({id:id,what:what,path:'/state/'+id.replace(/:/g,'-')+'.pem',subject:'CN=example',sha256:'ab'.repeat(32),not_after:'2027-03-01T00:00:00+00:00',days_left:120,state:state,note:null},over||{});
const LISTENER=ROW('listener','the controller\'s worker listener certificate','OK');
const CLIENT=ROW('inference-client:model-host','the controller\'s client certificate for model-host','RENEW SOON',{days_left:9});
const CA=ROW('machine-ca','the machine authority','OK',{days_left:3000});
const MISSING=ROW('front:model-host','the certificate of model-host','NOT CREATED YET',{not_after:null,days_left:null,sha256:null,subject:null,note:'not created yet'});
const DEAD=ROW('listener','the controller\'s worker listener certificate','EXPIRED',{days_left:-4,not_after:'2026-11-05T00:00:00+00:00'});
const PIN=ROW('pin:'+'0'.repeat(64),'a certificate this controller trusts for a model server (a pin)','UNREADABLE',{not_after:null,days_left:null,sha256:null,subject:null,note:'could not be read: /state/inference-trust/x.pem. Nothing was skipped; inspect or replace that file.',used_by:['10.42.0.9:8443 (example-endpoint)']});
const VIEW=(rows,extra)=>Object.assign({readable:true,problem:null,as_of:'2026-11-09T10:00:00+00:00',certificates:rows,
  needs_attention:rows.filter(r=>['RENEW SOON','EXPIRED','UNREADABLE'].includes(r.state)).map(r=>r.id),next:[]},extra||{});
const WITH=(view)=>Object.assign({},FULL,{certificates:view});
const cardState=()=>stateOf(E('card-certificates'));
const dataRows=()=>all(E('certificates'),n=>n.tag==='tr').filter(tr=>all(tr,n=>n.tag==='td'&&n.attrs['data-label']).length===4);
const pillOf=tr=>{const p=all(tr,n=>/(^| )pill( |$)/.test(n.className||''))[0];return p?{cls:p.className,word:p.kids[1].textContent}:null;};
"""


class TheCard(unittest.TestCase):
    def run_card(self, body: str) -> dict:
        return run_node(self, admin_scenario(CERTS + body), "admin.js")

    def test_the_card_follows_connected_machines_and_is_a_real_card(self) -> None:
        html, collector = parse("admin.html")
        cards = re.findall(r'<section id="card-([a-z-]+)"', html)
        # FC-31.9 D2: Certificates is the last card of the Sign-in tab (provider, signins, emergency-status, certificates)
        panel = re.search(r'<div id="apanel-sign-in"[^>]*>(.*?)\n        </div>', html, re.S)
        self.assertIsNotNone(panel, "the Sign-in tab panel")
        in_tab = re.findall(r'<section id="card-([a-z-]+)"', panel.group(1))
        self.assertEqual(["provider", "signins", "emergency-status", "certificates"], in_tab)          # mutant: card placed elsewhere
        self.assertEqual(cards.index("emergency-status") + 1, cards.index("certificates"))
        ids = {attrs["id"] for _tag, attrs in collector.tags if attrs.get("id")}
        for needed in ("card-certificates-body", "card-certificates-summary", "card-certificates-attention", "certificates"):
            self.assertIn(needed, ids, needed)
        self.assertIn("Renew or replace with the buttons shown, or with the commands at the workstation.", html)

    def test_one_row_per_certificate_with_the_right_pill_per_state_and_buttons_only_on_the_rows_that_take_one(self) -> None:
        seen = self.run_card("""
          boot(ROUTES(WITH(VIEW([LISTENER,CLIENT,MISSING,PIN,CA]))));await sleep(150);
          out.rows=dataRows().map(tr=>({name:all(tr,n=>n.tag==='td')[0].textContent,pill:pillOf(tr),days:all(tr,n=>n.tag==='td')[2].textContent,expires:all(tr,n=>n.tag==='td')[1].textContent}));
          out.buttons=buttons(E('card-certificates-body')).map(b=>b.textContent);
          out.headers=all(E('certificates'),n=>n.tag==='th').map(n=>n.textContent);
          out.summary=cardState();
        """)
        # mutant: the tone table maps RENEW SOON to 'ok' (or EXPIRED/UNREADABLE to anything but 'err') -> the class below differs
        by = {row["name"]: row for row in seen["rows"]}
        self.assertEqual(5, len(seen["rows"]))
        self.assertEqual(("pill ok", "OK"), (by["the controller's worker listener certificate"]["pill"]["cls"], by["the controller's worker listener certificate"]["pill"]["word"]))
        client = by["the controller's client certificate for model-host"]
        self.assertEqual(("pill warn", "RENEW SOON", "9", "2027-03-01"), (client["pill"]["cls"], client["pill"]["word"], client["days"], client["expires"]))
        missing = by["the certificate of model-host"]
        self.assertEqual(("pill", "NOT CREATED YET", "—", "—"), (missing["pill"]["cls"], missing["pill"]["word"], missing["days"], missing["expires"]))
        pin = by["a certificate this controller trusts for a model server (a pin)"]
        self.assertEqual(("pill err", "UNREADABLE"), (pin["pill"]["cls"], pin["pill"]["word"]))
        self.assertEqual(["Certificate", "Expires", "Days left", "State"], seen["headers"])
        self.assertEqual(["Renew", "Renew", "Replace"], seen["buttons"])         # mutant: a button on a row it does not belong to, or none at all (the real session action list never names admin.* intents) -> differs
        self.assertEqual("5 certificates · 2 need attention", seen["summary"]["summary"])
        self.assertEqual("red", seen["summary"]["level"])

    RIGHTS = """const open=(list,rows)=>boot(ROUTES(WITH(VIEW(rows))));          /* the real session's actions never name admin.* intents, so no right is granted here */"""

    def test_renew_is_on_the_listener_and_client_rows_only_and_replace_on_pin_rows_only(self) -> None:
        seen = self.run_card(self.RIGHTS + """
          open(['admin.certificates.renew','admin.certificates.replace'],[LISTENER,CLIENT,PIN,CA,MISSING]);await sleep(150);
          const per=tr=>buttons(tr).map(b=>b.textContent);
          out.per=all(E('certificates'),n=>n.tag==='tr').filter(t=>all(t,n=>n.tag==='td'&&!n.attrs['data-label']).length===1).map(t=>({id:(t.textContent.match(/Id(listener|inference-client:[a-z-]+|pin:0+|machine-ca|front:[a-z-]+)/)||[])[1],buttons:per(t)}));
        """)
        # mutant: Renew on every row, or Replace on every row, or a button on machine-ca / front: -> the map below differs
        self.assertEqual({"listener": ["Renew"], "inference-client:model-host": ["Renew"], "pin:" + "0" * 64: ["Replace"], "machine-ca": [], "front:model-host": []},
                         {row["id"]: row["buttons"] for row in seen["per"]})

    def test_clicking_renew_previews_then_sends_the_renew_intent_for_that_row(self) -> None:
        seen = self.run_card(self.RIGHTS + """
          open(['admin.certificates.renew'],[CLIENT,LISTENER]);await sleep(150);
          const mine=buttons(E('certificates')).find(b=>b.textContent==='Renew');
          mine.click();await sleep(60);
          out.title=E('admin-sheet-title').textContent;out.fields=all(E('admin-fields'),n=>n.tag==='input').length;
        """)
        self.assertIn("Renew the controller's client certificate for model-host", seen["title"])           # mutant: the sheet is opened for the wrong row
        self.assertEqual(0, seen["fields"])

    def test_renew_and_replace_send_the_right_intent_target_and_params(self) -> None:
        seen = self.run_card(self.RIGHTS + """
          const sent=[];
          const routes=ROUTES(WITH(VIEW([CLIENT,PIN])));
          routes['/api/v1/admin/preview']=url=>{sent.push(decodeURIComponent(url.split('/preview?')[1]));return response(200,PREVIEW('Certificate',['A change']));};
          routes['/api/v1/intents']=(url,method,body)=>{sent.push(JSON.stringify([body.intent_type,body.target,body.params]));return response(200,{outcome:'SUCCEEDED',result:{}});};
          const w=boot(routes);await sleep(150);
          buttons(E('certificates')).find(b=>b.textContent==='Renew').click();await sleep(80);E('admin-confirm').click();await sleep(120);
          buttons(E('certificates')).find(b=>b.textContent==='Replace').click();await sleep(30);
          field('admin-field-fingerprint').value='  '+'cd'.repeat(32)+' ';
          E('admin-review').click();await sleep(80);E('admin-confirm').click();await sleep(120);
          out.sent=sent;
        """)
        # mutant: Replace sends the row's own fingerprint (or no params), Renew sends the wrong target, or the typed value is not trimmed -> the entries differ
        pin = "pin:" + "0" * 64
        self.assertEqual(["type=admin.certificates.renew&target=inference-client:model-host&params={}",
                          '["admin.certificates.renew","inference-client:model-host",{}]',
                          f"type=admin.certificates.replace&target={pin}&params=" + json.dumps({"fingerprint": "cd" * 32}, separators=(",", ":")),
                          json.dumps(["admin.certificates.replace", pin, {"fingerprint": "cd" * 32}], separators=(",", ":"))], seen["sent"])

    def test_an_empty_fingerprint_is_refused_in_plain_words_and_nothing_is_sent(self) -> None:
        seen = self.run_card(self.RIGHTS + """
          const sent=[];
          const routes=ROUTES(WITH(VIEW([PIN])));
          routes['/api/v1/admin/preview']=url=>{sent.push(url);return response(200,PREVIEW('Certificate',['A change']));};
          const w=boot(routes);await sleep(150);
          buttons(E('certificates')).find(b=>b.textContent==='Replace').click();await sleep(30);
          E('admin-review').click();await sleep(60);
          out.error=E('admin-sheet-error').textContent;out.sent=sent.length;out.intro=E('admin-sheet-intro').textContent;
        """)
        # mutant: the empty check is removed -> a preview is requested and the error is empty
        self.assertEqual(("Enter the SHA-256 fingerprint the server now presents.", 0), (seen["error"], seen["sent"]))
        self.assertIn("forgecommand certificates replace", seen["intro"])

    def test_the_summary_is_amber_when_only_renew_soon_and_quiet_when_nothing_needs_attention(self) -> None:
        seen = self.run_card("""
          boot(ROUTES(WITH(VIEW([LISTENER,CLIENT]))));await sleep(150);out.soon=cardState();out.soonSlot=E('card-certificates-attention').hidden;
          boot(ROUTES(WITH(VIEW([LISTENER,CA]))));await sleep(150);out.fine=cardState();
        """)
        self.assertEqual(("2 certificates · 1 need attention", "amber"), (seen["soon"]["summary"], seen["soon"]["level"]))      # mutant: red for RENEW SOON
        self.assertTrue(seen["soonSlot"])                                       # renew soon is shown in the table, not raised
        self.assertEqual("2 certificates · none need attention", seen["fine"]["summary"])
        self.assertEqual("none", seen["fine"]["level"])

    def test_an_expired_certificate_is_raised_under_the_collapsed_header_naming_it_and_the_renew_command(self) -> None:
        seen = self.run_card("""
          boot(ROUTES(WITH(VIEW([DEAD,CA],{next:['Renew a controller-issued certificate with: forgecommand certificates renew listener --plan']}))));await sleep(150);
          const slot=E('card-certificates-attention');
          out.slot={hidden:slot.hidden,text:slot.textContent};out.bodyHidden=E('card-certificates-body').hidden;out.next=E('certificates').textContent;
        """)
        # mutant: remove needsYou(item) in renderCertificates -> the slot stays hidden and empty
        self.assertFalse(seen["slot"]["hidden"])
        self.assertIn("the controller's worker listener certificate has expired.", seen["slot"]["text"])
        self.assertIn("forgecommand certificates renew listener --plan", seen["slot"]["text"])
        self.assertTrue(seen["bodyHidden"])
        self.assertIn("Renew a controller-issued certificate with: forgecommand certificates renew listener --plan", seen["next"])      # the CLI's own next line is shown

    def test_a_pin_row_points_to_replace_and_never_to_renew(self) -> None:
        seen = self.run_card("""
          boot(ROUTES(WITH(VIEW([PIN]))));await sleep(150);
          out.slot=E('card-certificates-attention').textContent;out.table=E('certificates').textContent;
        """)
        # mutant: certificateCommand returns the renew command for every id -> 'replace' is missing
        self.assertIn("forgecommand certificates replace pin:" + "0" * 64 + " --plan", seen["slot"])
        self.assertNotIn("certificates renew pin:", seen["slot"] + seen["table"])
        self.assertIn("cannot be read", seen["slot"])
        self.assertIn("Nothing was skipped", seen["table"])                       # the row's own note is a visible line

    def test_ids_live_only_inside_technical_details(self) -> None:
        seen = self.run_card("""
          boot(ROUTES(WITH(VIEW([CLIENT,PIN]))));await sleep(150);
          out.visible=all(E('certificates'),n=>n.tag==='td'&&n.attrs['data-label']).map(n=>n.textContent).join('|');
          const tech=all(E('certificates'),n=>/(^| )tech( |$)/.test(n.className||''));
          out.tech=tech.map(n=>n.textContent).join('|');out.techKeys=tech.length;
        """)
        # mutant: write row.id into the Certificate cell -> the id shows in the visible cells
        for identifier in ("inference-client:model-host", "pin:" + "0" * 64, "ab" * 32):
            self.assertNotIn(identifier, seen["visible"])
            self.assertIn(identifier, seen["tech"])
        for label in ("Id", "Subject", "Fingerprint (SHA-256)", "File", "Used by"):
            self.assertIn(label, seen["tech"])
        self.assertIn("10.42.0.9:8443 (example-endpoint)", seen["tech"])
        self.assertEqual(2, seen["techKeys"])

    def test_an_unreadable_view_or_a_missing_one_shows_its_sentence_not_an_empty_table(self) -> None:
        seen = self.run_card("""
          boot(ROUTES(WITH({readable:false,problem:'The certificates are not available here because the controller is not running in this process. Run forgecommand certificates list at the workstation.',certificates:[],needs_attention:[],next:[]})));await sleep(150);
          out.bad={text:E('certificates').textContent,state:cardState(),rows:dataRows().length};
          boot(ROUTES(FULL));await sleep(150);
          out.none={text:E('certificates').textContent,state:cardState()};
        """)
        # mutant: render ignores view.problem (or draws an empty table for readable:false) -> the sentence is missing
        self.assertIn("Run forgecommand certificates list at the workstation.", seen["bad"]["text"])
        self.assertEqual(("could not be read", "amber", 0), (seen["bad"]["state"]["summary"], seen["bad"]["state"]["level"], seen["bad"]["rows"]))
        self.assertEqual(("not available", "The certificates are not available."), (seen["none"]["state"]["summary"], seen["none"]["text"]))


if __name__ == "__main__":
    unittest.main()


class OverviewWithAClusterPin(OverviewAgreesWithTheCommand):
    def test_the_overview_builds_and_agrees_when_a_cluster_pin_row_is_present(self) -> None:
        from tests.test_certificates_cli import cluster_certificate
        from forgecommand.database import Database
        from forgecommand.kube_cluster import ClusterStore
        from forgecommand.kube_config import parse_config
        from tests.test_kube_config import tls_body
        pem, digest = cluster_certificate(lived=30, left=300)
        database = Database(Path(self.settings.database))
        database.migrate()
        ClusterStore(database).add("example-cluster", parse_config(tls_body(tls={"pin_sha256": digest, "certificate_pem": pem}, address="10.42.0.9")), actor="admin", reason="test")
        self.install_controller()
        self.assertEqual(200, self.start_session()[0])
        status, body = self.overview("alex-phone")
        self.assertEqual(200, status, body)
        shown = body["certificates"]
        self.assertTrue(shown["readable"])
        self.assertIn(f"cluster-pin:example-cluster:v1:{digest}", [row["id"] for row in shown["certificates"]])
        self.assertEqual(certificates_cli.list_certificates(self.settings, now=datetime.now(UTC))["certificates"], shown["certificates"])
