"""Stage 17a.5 (D-028, D-035): the Admin page's identity provider section and the new-project default, run under node against a tiny fake DOM and a fake controller.

The controller decides everything (see test_oidc_settings).  Here the page is checked to say in words whether a provider is set up, to show where the secret is read from but never
a secret, to offer Set up, Test sign-in and Turn off only where they apply, to preview each change and send it bound to that preview with the settings version it was based on, to
report a test step by step, and to show provider accounts without the password actions.
"""
from __future__ import annotations

import unittest

from tests import fast_fixtures
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


PROVIDER = r"""
const CONFIG={issuer:'https://id.example.test',client_id:'forgecommand',client_secret_source:'systemd:forgecommand-oidc',ca_file:null,scopes:['openid','email','profile','groups'],groups_claim:'groups',
  admin_groups:['forge-admins'],operator_groups:['forge-operators','forge-staff'],label:'Example ID',extra_hosts:[]};
const PROVIDER_OFF={configured:false,readable:true,version:3,people:0,config:null,redirect_address:'https://forge.example.test/sign-in',command:'forgecommand sign-in oidc configure'};
const PROVIDER_ON=Object.assign({},PROVIDER_OFF,{configured:true,people:2,config:CONFIG});
const CLOUDVIEW=(over)=>Object.assign({version:3,readable:true,problem:null,state:'off',line:'Cloud connections: off',connections:'off',air_gapped_lock:false,new_projects_default:'local',changed_at:null,changed_by:null,
  repositories:[],granted_repositories:0,can_remove_lock:false,lock_removal:'x',how_to_remove_lock:'forgecommand settings set cloud.air_gapped_lock false'},over||{});
const withProvider=(provider,over)=>Object.assign({},OVERVIEW,{cloud:CLOUDVIEW(),sign_in_provider:provider},over||{});
const BASE=(overview)=>({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':overview});
const labels=id=>buttons(ids[id]).map(b=>b.textContent);
const top=()=>({set:E('provider-set').hidden,setLabel:E('provider-set').textContent,test:E('provider-test').hidden,off:E('provider-off').hidden});
"""


class ProviderSectionTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, ADMIN_NODE + PROVIDER + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_off_says_so_in_words_and_sends_the_administrator_to_the_workstation(self) -> None:
        seen = self.scenario("""
          boot(BASE(withProvider(PROVIDER_OFF)));await sleep(120);
          out.text=said_('provider');out.top=top();
        """)
        self.assertIn("Off. People sign in with a password or an access token. Nothing about an identity provider is assumed.", seen["text"])
        self.assertIn("Register this return address with the provider: https://forge.example.test/sign-in", seen["text"])
        self.assertIn("Password and access-token sign-in keep working either way", seen["text"])
        self.assertIn("set only at the workstation (forgecommand sign-in oidc configure)", seen["text"])
        self.assertEqual({"set": True, "test": True, "off": True}, {key: seen["top"][key] for key in ("set", "test", "off")})                 # no button: setting it up is not done from here

    def test_on_names_the_provider_the_secret_source_and_the_groups_but_no_secret(self) -> None:
        seen = self.scenario("""
          boot(BASE(withProvider(PROVIDER_ON)));await sleep(120);
          out.text=said_('provider');out.top=top();
        """)
        for words in ('On: the sign-in page shows "Sign in with Example ID"', "2 people have signed in through it", "Provider: https://id.example.test · the client secret is never stored or shown",
                      "Technical details", "Client idforgecommand", "Client secret read fromsystemd:forgecommand-oidc",      # (FC-31.6f3: behind Technical details, label and value as text) "Admin groups: forge-admins", "Operator groups: forge-operators, forge-staff",
                      "People in neither are refused"):
            self.assertIn(words, seen["text"])
        self.assertEqual({"set": False, "setLabel": "Change", "test": False, "off": False}, seen["top"])
        self.assertIn("set only at the workstation", seen["text"])

    def test_an_older_controller_or_unreadable_settings_show_the_section_plainly(self) -> None:
        seen = self.scenario("""
          boot(BASE(Object.assign({},OVERVIEW,{cloud:CLOUDVIEW()})));await sleep(120);
          out.older={text:said_('provider'),top:top()};
          boot(BASE(withProvider(Object.assign({},PROVIDER_OFF,{readable:false}))));await sleep(120);
          out.unreadable=said_('provider');
        """)
        self.assertIn("The sign-in settings are not available.", seen["older"]["text"])
        self.assertEqual({"set": True, "test": True, "off": True}, {key: seen["older"]["top"][key] for key in ("set", "test", "off")})            # nothing to press
        self.assertIn("could not be read, so sign-in with an identity provider is off", seen["unreadable"])

    def test_change_previews_then_sends_only_what_this_page_may_change_bound_to_the_preview_and_the_version(self) -> None:
        seen = self.scenario("""
          boot(Object.assign(BASE(withProvider(PROVIDER_ON)),{
            '/api/v1/admin/preview':(url)=>{out.previewUrl=decodeURIComponent(url);return PREVIEW('Change sign-in with Renamed ID',['Button label: Example ID → Renamed ID','Before it is saved, the controller tests it.'],{confirm_label:'Test and save'});},
            '/api/v1/intents':(url,method,body)=>{out.sent=body;return response(200,{outcome:'SUCCEEDED',result:{version:4,was_version:3,changed:['sign_in.oidc'],unchanged:false,sessions_ended:0}});}}));
          await sleep(120);
          E('provider-set').click();await sleep(30);
          out.fields=all(E('admin-fields'),n=>n.tag==='input').map(n=>n.id);
          out.labelled=all(E('admin-fields'),n=>n.tag==='label').map(n=>n.htmlFor);
          out.labels=all(E('admin-fields'),n=>n.tag==='label').map(n=>n.textContent).join(' | ');
          const values={label:'Renamed ID',admin_groups:'forge-admins, forge-ops',operator_groups:'forge-operators',groups_claim:'',scopes:'',extra_hosts:''};
          Object.keys(values).forEach(k=>{field('admin-field-'+k).value=values[k];});
          out.confirmBeforeReview=E('admin-confirm').disabled;
          E('admin-review').click();await sleep(60);
          out.sheet={title:said_('admin-sheet-title'),body:said_('admin-sheet-body'),confirm:said_('admin-confirm'),disabled:E('admin-confirm').disabled};
          E('admin-confirm').click();await sleep(150);
          out.message=said_('admin-message');
        """)
        self.assertEqual(["admin-field-" + key for key in ("label", "admin_groups", "operator_groups", "groups_claim", "scopes", "extra_hosts")], seen["fields"])
        self.assertEqual(seen["fields"], seen["labelled"])
        for hidden in ("issuer", "client id", "secret", "CA file"):
            self.assertNotIn(hidden, seen["labels"])                                                    # where the secret goes is not asked for here
        self.assertTrue(seen["confirmBeforeReview"])
        self.assertEqual(("Change sign-in with the identity provider", "Test and save", False), (seen["sheet"]["title"], seen["sheet"]["confirm"], seen["sheet"]["disabled"]))
        self.assertIn("Change sign-in with Renamed ID", seen["sheet"]["body"])                         # the controller's own preview is shown before anything is sent
        self.assertIn("/api/v1/admin/preview?type=admin.signin.set_oidc&target=sign_in&params=", seen["previewUrl"])
        for hidden in ('"issuer"', '"client_id"', '"client_secret_source"', '"ca_file"'):
            self.assertNotIn(hidden, seen["previewUrl"])
        sent = seen["sent"]
        self.assertEqual(("admin.signin.set_oidc", "sign_in", "f" * 64), (sent["intent_type"], sent["target"], sent["precondition_digest"]))
        self.assertEqual({"label": "Renamed ID", "admin_groups": ["forge-admins", "forge-ops"], "operator_groups": ["forge-operators"], "based_on": 3}, sent["params"])       # empty fields are not sent; lists are lists
        self.assertIn("saved", seen["message"])

    def test_change_starts_from_what_is_saved(self) -> None:
        seen = self.scenario("""
          boot(BASE(withProvider(PROVIDER_ON)));await sleep(120);
          E('provider-set').click();await sleep(30);
          out.values=Object.fromEntries(all(E('admin-fields'),n=>n.tag==='input').map(n=>[n.id.replace('admin-field-',''),n.value]));
        """)
        self.assertEqual(("forge-operators, forge-staff", "Example ID", "forge-admins", "groups"),
                         (seen["values"]["operator_groups"], seen["values"]["label"], seen["values"]["admin_groups"], seen["values"]["groups_claim"]))

    def test_test_sign_in_reports_each_step_and_sends_no_version(self) -> None:
        seen = self.scenario("""
          boot(Object.assign(BASE(withProvider(PROVIDER_ON)),{
            '/api/v1/admin/preview':(url)=>{out.previewUrl=decodeURIComponent(url);return PREVIEW('Test sign-in with Example ID',['The controller will contact id.example.test over TLS.','Nothing is saved and nobody is signed in.'],{confirm_label:'Run the test'});},
            '/api/v1/intents':(url,method,body)=>{out.sent=body;return response(200,{outcome:'SUCCEEDED',result:{ok:false,summary:'The provider refused this client (invalid_client). Check the client id and the client secret.',
              steps:[{name:'The setting',ok:true,message:'Sign in with Example ID.'},{name:'Client secret',ok:true,message:'The client secret was read.'},{name:'Token exchange',ok:false,message:'The provider refused this client (invalid_client).'}],redirect_address:null}});}}));
          await sleep(120);
          E('provider-test').click();await sleep(30);
          E('admin-review').click();await sleep(60);E('admin-confirm').click();await sleep(150);
          out.message=said_('admin-message');
        """)
        self.assertIn("type=admin.signin.test_oidc&target=sign_in", seen["previewUrl"])
        self.assertEqual(("admin.signin.test_oidc", "f" * 64), (seen["sent"]["intent_type"], seen["sent"]["precondition_digest"]))
        self.assertNotIn("based_on", seen["sent"]["params"])
        self.assertIn("The test did not pass.", seen["message"])
        self.assertIn("OK: The setting - Sign in with Example ID.", seen["message"])
        self.assertIn("Problem: Token exchange - The provider refused this client (invalid_client).", seen["message"])

    def test_turn_off_is_previewed_and_sent_with_the_version(self) -> None:
        seen = self.scenario("""
          boot(Object.assign(BASE(withProvider(PROVIDER_ON)),{
            '/api/v1/admin/preview':(url)=>{out.previewUrl=decodeURIComponent(url);return PREVIEW('Turn off sign-in with the identity provider',['Everyone signed in through the identity provider is signed out.'],{confirm_label:'Turn it off'});},
            '/api/v1/intents':(url,method,body)=>{out.sent=body;return response(200,{outcome:'SUCCEEDED',result:{version:4,sessions_ended:2}});}}));
          await sleep(120);
          E('provider-off').click();await sleep(80);
          out.sheet={title:said_('admin-sheet-title'),body:said_('admin-sheet-body'),confirm:said_('admin-confirm')};
          E('admin-confirm').click();await sleep(150);
        """)
        self.assertIn("type=admin.signin.disable_oidc&target=sign_in&params=", seen["previewUrl"])
        self.assertEqual(("Turn off sign-in with the identity provider", "Turn it off"), (seen["sheet"]["title"], seen["sheet"]["confirm"]))
        self.assertEqual(({"based_on": 3}, "admin.signin.disable_oidc"), (seen["sent"]["params"], seen["sent"]["intent_type"]))


class PeopleAndDefaultTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, ADMIN_NODE + PROVIDER + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_a_provider_account_has_no_password_actions_and_no_role_change(self) -> None:
        seen = self.scenario("""
          const WITH=JSON.parse(JSON.stringify(withProvider(PROVIDER_ON)));
          WITH.people.push({account_id:'ac-4444444444444444',name:'team-sam',role:'operator',state:'active',removed:false,created_at:'t',devices:[],last_admin:false,provider:true,
            password:false,password_set_at:null,authenticator:'none',setup_code:null,setup_code_expired:false,sessions:1});
          WITH.people[0].password=true;WITH.people[0].provider=false;WITH.people[0].sessions=0;WITH.people[0].setup_code=null;WITH.people[0].authenticator='none';
          WITH.sessions=[{session_id:'0123456789abcdef',account_id:'ac-4444444444444444',account:'team-sam',device:'Firefox on Linux',address:'192.168.1.20',method:'oidc',remembered:false,
            signed_in_at:'2026-10-10T10:00:00+00:00',last_seen_at:'2026-10-10T10:30:00+00:00',expires_at:'2026-10-10T22:00:00+00:00',idle_limit_seconds:7200,you:false}];
          boot(BASE(WITH));await sleep(120);
          const textOf=n=>(n.textContent||'')+(n.kids||[]).map(textOf).join('');const card=name=>all(E('people'),n=>n.tag==='tr'&&all(n,h=>h.tag==='th'&&h.attrs.scope==='row'&&textOf(h).startsWith(name)).length>0)[0];
          out.sam={text:textOf(card('team-sam')),buttons:buttons(card('team-sam')).map(b=>b.textContent)};
          out.alex={buttons:buttons(card('Alex')).map(b=>b.textContent)};
          out.devices=said_('devices');
        """)
        self.assertIn("Signs in through the identity provider: no password, and the role comes from their groups there at every sign-in.", seen["sam"]["text"])
        self.assertNotIn("Password sign-in", seen["sam"]["text"])
        self.assertEqual([], [label for label in seen["sam"]["buttons"] if label in {"Issue a setup code", "Reset password", "Make an administrator", "Make an operator"}])
        self.assertIn("Disable", seen["sam"]["buttons"])                                           # Block / disable still applies
        self.assertIn("Make an operator", seen["alex"]["buttons"])
        self.assertIn("Identity provider sign-in", seen["devices"])
        self.assertIn("team-sam · identity provider", seen["devices"])

    def test_the_new_project_default_is_shown_and_changed_with_a_preview(self) -> None:
        seen = self.scenario("""
          boot(Object.assign(BASE(withProvider(PROVIDER_OFF)),{
            '/api/v1/admin/preview':(url)=>{out.previewUrl=decodeURIComponent(url);return PREVIEW('Pre-select cloud planning and review for new projects',['New projects on the request form: local → cloud'],{confirm_label:'Pre-select cloud'});},
            '/api/v1/intents':(url,method,body)=>{out.sent=body;return response(200,{outcome:'SUCCEEDED',result:{version:4}});}}));
          await sleep(120);
          out.text=said_('cloud');out.buttons=labels('cloud');
          const button=buttons(E('cloud')).find(b=>b.textContent==='Pre-select cloud');
          button.click();await sleep(80);
          out.sheet=said_('admin-sheet-title');
          E('admin-confirm').click();await sleep(150);
        """)
        self.assertIn("Cloud is not pre-selected: a new project uses cloud planning and review only when the person chooses it.", seen["text"])
        self.assertIn("Pre-select cloud", seen["buttons"])
        self.assertIn("type=admin.cloud.set_new_projects_default&target=cloud", seen["previewUrl"])
        self.assertIn('"value":"cloud"', seen["previewUrl"])
        self.assertIn('"based_on":3', seen["previewUrl"])
        self.assertEqual(("admin.cloud.set_new_projects_default", {"value": "cloud", "based_on": 3}), (seen["sent"]["intent_type"], seen["sent"]["params"]))

    def test_with_cloud_pre_selected_the_page_offers_to_stop(self) -> None:
        seen = self.scenario("""
          boot(BASE(withProvider(PROVIDER_OFF,{cloud:CLOUDVIEW({new_projects_default:'cloud'})})));await sleep(120);
          out.text=said_('cloud');out.buttons=labels('cloud');
        """)
        self.assertIn("Cloud planning and review is pre-selected for a new project", seen["text"])
        self.assertIn("Stop pre-selecting cloud", seen["buttons"])


if __name__ == "__main__":
    unittest.main()
