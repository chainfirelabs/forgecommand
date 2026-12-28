"""Stage 17b.2 (D-040): the Admin page's Keys section, run under node against a tiny fake DOM and a fake controller.

The controller decides everything (see test_key_admin_entry).  Here the page is checked to show every key's name, source, hosts, status, version, stated expiry and users and never a value;
to offer Add a key and Rotate only when the controller says entry is available; to make the value and the proof code write-only fields (password type, autocomplete off, never pre-filled);
to keep them out of every address and every preview; to send them only in the body of the confirming request; and to clear them as soon as it was sent.
"""
from __future__ import annotations

import json
import unittest

from tests import fast_fixtures
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node

SEEDED = "sk-test-SEEDED-0123456789abcdef"
CODE = "654321"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


KEYS = r"""
const KEYVIEW=(available,proof)=>({keys:[
  {name:'hosted-one',source:'encrypted',source_ref:{},hosts:['api.example.test'],expires_on:'2027-01-31',version:'e0123456789ab',pending_version:null,refused:false,refused_at:null,users:['the connection `hosted-a`'],status:'ok',status_words:'the stored key `hosted-one` is in order',days_left:200,fix:null},
  {name:'old-key',source:'systemd',source_ref:{},hosts:['other.example.test','api.example.test'],expires_on:null,version:'f0123456789ab',pending_version:null,refused:true,refused_at:'t',users:[],status:'refused',status_words:'the provider refused the stored key `old-key`',days_left:null,fix:'forgecommand secrets rotate old-key'}],
  admin_entry:available,store:null,settings_version:3,readable:true,problem:null,
  entry:{enabled:available,proof:proof,available:available,attempts_left:5,limit:5,how_to_turn_on:'forgecommand settings set keys.admin_entry on',note:available?'Keys can be added and rotated on this page.':'Keys are entered at the workstation (forgecommand secrets add or rotate).'}});
const WITHKEYS=(available,proof)=>Object.assign(JSON.parse(JSON.stringify(OVERVIEW)),{keys:KEYVIEW(available,proof),
  models:{version:3,readable:true,problem:null,connections:[{id:'hosted-a',kind:'hosted-api',label:'hosted-a',api:'openai-chat',base_url:'https://api.example.test/v1',model:'model-one',key:'hosted-one',cloud_route:true,description:'hosted-a (hosted-a): a hosted API (openai-chat) at api.example.test, model model-one, key `hosted-one` (version e0123456789ab); a cloud route',used_by:[],program_set:false,host:'api.example.test',key_version:'e0123456789ab'}],
    max_connections:20,kinds:[{kind:'local-model',words:'x',cloud_route:false,efforts:[]},{kind:'hosted-api',words:'A hosted API called with a stored key: a cloud route',cloud_route:true,efforts:[],apis:[{api:'openai-chat',words:'a chat-completions API',efforts:['low','high']},{api:'google-gemini',words:'a generate-content API',efforts:[]}]}],endpoints:[],changed_at:null,changed_by:null,executable_words:'x'}});
const ROUTES=(overview,extra)=>Object.assign({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':overview},extra||{});
"""


class KeysPanelTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, ADMIN_NODE + KEYS + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_every_key_is_listed_in_words_and_no_value_is_in_the_page(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITHKEYS(false,null)));await sleep(120);
          out.keys=said_('keys');out.add=E('keys-add').hidden;out.buttons=buttons(E('keys')).map(b=>b.textContent);
        """)
        self.assertIn("hosted-one", seen["keys"])
        self.assertIn("Kept encrypted in the controller's database", seen["keys"])
        self.assertIn("may be sent only to api.example.test", seen["keys"])
        self.assertIn("stated expiry 2027-01-31", seen["keys"])
        self.assertIn("used by: the connection `hosted-a`", seen["keys"])
        self.assertIn("the provider refused the stored key `old-key`. Next: forgecommand secrets rotate old-key", seen["keys"])
        self.assertIn("A systemd credential of the controller's service", seen["keys"])
        self.assertIn("Keys are entered at the workstation", seen["keys"])
        self.assertTrue(seen["add"])                                 # nothing to add or rotate here while the workstation has not allowed it
        self.assertEqual([], seen["buttons"])
        self.assertNotIn(SEEDED, json.dumps(seen))

    def test_add_and_rotate_are_offered_only_when_the_controller_says_entry_is_available(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITHKEYS(true,'authenticator-code')));await sleep(120);
          out.add=E('keys-add').hidden;out.buttons=buttons(E('keys')).map(b=>b.textContent);
        """)
        self.assertFalse(seen["add"])
        self.assertEqual(["Replace", "Remove", "Replace", "Remove"], seen["buttons"])

    def test_the_value_and_the_code_are_write_only_never_in_an_address_or_a_preview_and_sent_once_in_the_body_then_cleared(self) -> None:
        seen = self.scenario(f"""
          const SECRET='{SEEDED}',CODE='{CODE}';
          boot(ROUTES(WITHKEYS(true,'authenticator-code'),{{
            '/api/v1/admin/preview':(url)=>{{return PREVIEW('Add the stored key hosted-two',['Add the stored key `hosted-two`: source encrypted.','It may be sent only to: api.example.test.'],{{confirm_label:'Add the key'}});}},
            '/api/v1/intents':(url,method,body)=>response(200,{{outcome:'SUCCEEDED',result:{{key:{{name:'hosted-two'}},presence:'authenticator-code'}}}})}}));
          await sleep(120);
          E('keys-add').click();await sleep(40);
          const f=id=>field('admin-field-'+id);
          out.types={{value:f('value').type,code:f('code').type,name:f('name').type,source:f('source').tag,value_auto:f('value').autocomplete,code_auto:f('code').autocomplete,
            value_attrs:f('value').attrs,prefilled:f('value').value}};
          f('name').value='hosted-two';f('hosts').value='api.example.test';f('value').value=SECRET;f('code').value=CODE;
          E('admin-review').click();await sleep(120);
          out.preview=log.filter(c=>c.url.indexOf('/admin/preview')>=0).map(c=>decodeURIComponent(c.url));
          out.confirmDisabled=E('admin-confirm').disabled;
          E('admin-confirm').click();await sleep(150);
          out.posts=log.filter(c=>c.method==='POST').map(c=>c.body);
          out.cleared={{value:f('value')?f('value').value:'(gone)',code:f('code')?f('code').value:'(gone)'}};
          out.allUrls=log.map(c=>c.url);
          out.page=JSON.stringify(Object.values(ids).map(n=>n.textContent));
          out.message=said_('admin-message');
        """)
        self.assertEqual(("password", "password", "text", "select", "off", "off"), (seen["types"]["value"], seen["types"]["code"], seen["types"]["name"], seen["types"]["source"],
                                                                                    seen["types"]["value_auto"], seen["types"]["code_auto"]))
        self.assertEqual("", seen["types"]["prefilled"])
        self.assertEqual("off", seen["types"]["value_attrs"]["autocapitalize"])
        self.assertTrue(seen["preview"])
        for url in seen["allUrls"] + seen["preview"]:
            self.assertNotIn(SEEDED, url)
            self.assertNotIn(CODE, url)
        self.assertFalse(seen["confirmDisabled"])
        (posted,) = seen["posts"]
        self.assertEqual("admin.keys.add", posted["intent_type"])
        self.assertEqual({"value": SEEDED, "code": CODE, "source": "encrypted", "hosts": ["api.example.test"]}, posted["params"])
        self.assertEqual("f" * 64, posted["precondition_digest"])
        self.assertEqual({"value": "", "code": ""}, seen["cleared"])
        self.assertNotIn(SEEDED, seen["page"])
        self.assertNotIn(CODE, seen["page"])
        self.assertIn("The key is stored. Its value is not shown anywhere.", seen["message"])

    def test_a_single_sign_on_administrator_has_no_code_field_and_a_rotation_sends_only_what_changed(self) -> None:
        seen = self.scenario(f"""
          const SECRET='{SEEDED}';
          boot(ROUTES(WITHKEYS(true,'recent-sign-in'),{{
            '/api/v1/admin/preview':(url)=>PREVIEW('Rotate the stored key hosted-one',['Put a new value in the stored key.'],{{confirm_label:'Rotate the key'}}),
            '/api/v1/intents':(url,method,body)=>response(200,{{outcome:'SUCCEEDED',result:{{key:{{name:'hosted-one'}}}}}})}}));
          await sleep(120);
          buttons(E('keys')).find(b=>true).click();await sleep(40);
          const ids_=all(E('admin-fields'),n=>n.id&&n.id.indexOf('admin-field-')===0).map(n=>n.id);
          out.fields=ids_;
          field('admin-field-value').value=SECRET;
          E('admin-review').click();await sleep(120);
          E('admin-confirm').click();await sleep(150);
          out.posts=log.filter(c=>c.method==='POST').map(c=>c.body);
          out.urls=log.map(c=>c.url);
        """)
        self.assertEqual(["admin-field-value", "admin-field-hosts", "admin-field-expires_on"], seen["fields"])
        (posted,) = seen["posts"]
        self.assertEqual("admin.keys.rotate", posted["intent_type"])
        self.assertEqual("hosted-one", posted["target"])
        self.assertEqual({"value": SEEDED}, posted["params"])               # the hosts and the expiry did not change: only the value is sent
        for url in seen["urls"]:
            self.assertNotIn(SEEDED, url)

    def test_remove_asks_for_the_code_sends_it_only_in_the_body_and_clears_it(self) -> None:
        seen = self.scenario(f"""
          const CODE='{CODE}';
          boot(ROUTES(WITHKEYS(true,'authenticator-code'),{{
            '/api/v1/admin/preview':(url)=>PREVIEW('Remove the stored key hosted-one',['Remove the stored key.'],{{confirm_label:'Remove the key'}}),
            '/api/v1/intents':(url,method,body)=>response(200,{{outcome:'SUCCEEDED',result:{{key:{{name:'hosted-one',removed:true}}}}}})}}));
          await sleep(120);
          buttons(E('keys'))[1].click();await sleep(40);
          out.title=E('admin-sheet-title').textContent;
          out.fields=all(E('admin-fields'),n=>n.id&&n.id.indexOf('admin-field-')===0).map(n=>({{id:n.id,type:n.type,autocomplete:n.autocomplete}}));
          field('admin-field-code').value=CODE;
          E('admin-review').click();await sleep(120);
          out.confirmLabel=E('admin-confirm').textContent;
          E('admin-confirm').click();await sleep(150);
          out.posts=log.filter(c=>c.method==='POST').map(c=>c.body);
          out.urls=log.map(c=>c.url);
          out.cleared=field('admin-field-code')?field('admin-field-code').value:'';
        """)
        self.assertEqual("Remove the key hosted-one", seen["title"])
        self.assertEqual([{"id": "admin-field-code", "type": "password", "autocomplete": "off"}], seen["fields"])
        self.assertEqual("Remove the key", seen["confirmLabel"])
        (posted,) = seen["posts"]
        self.assertEqual(("admin.keys.remove", "hosted-one", {"code": CODE}), (posted["intent_type"], posted["target"], posted["params"]))
        for url in seen["urls"]:
            self.assertNotIn(CODE, url)
        self.assertEqual("", seen["cleared"])

    def test_a_failed_remove_is_worded_for_what_the_sheet_has(self) -> None:
        seen = self.scenario(f"""
          const CODE='{CODE}';
          let answer=response(409,{{error:{{message:'The stored key is used by the connection x.'}}}});
          boot(ROUTES(WITHKEYS(true,'authenticator-code'),{{
            '/api/v1/admin/preview':(url)=>PREVIEW('Remove the stored key hosted-one',['Remove the stored key.'],{{confirm_label:'Remove the key'}}),
            '/api/v1/intents':(url,method,body)=>answer}}));
          await sleep(120);
          buttons(E('keys'))[1].click();await sleep(40);
          field('admin-field-code').value=CODE;
          E('admin-review').click();await sleep(120);
          E('admin-confirm').click();await sleep(150);
          out.code=said_('admin-sheet-error');
        """)
        self.assertIn("Type the code again, then select Review.", seen["code"])
        self.assertNotIn("Type the value", seen["code"])
        seen = self.scenario("""
          boot(ROUTES(WITHKEYS(true,'recent-sign-in'),{
            '/api/v1/admin/preview':(url)=>PREVIEW('Remove the stored key hosted-one',['Remove the stored key.'],{confirm_label:'Remove the key'}),
            '/api/v1/intents':(url,method,body)=>response(409,{error:{message:'The stored key is used by the connection x.'}})}));
          await sleep(120);
          buttons(E('keys'))[1].click();await sleep(40);
          out.fields=all(E('admin-fields'),n=>n.id&&n.id.indexOf('admin-field-')===0).map(n=>n.id);
          E('admin-review').click();await sleep(120);
          E('admin-confirm').click();await sleep(150);
          out.sso=said_('admin-sheet-error');
        """)
        self.assertEqual([], seen["fields"])
        self.assertIn("Select Review again.", seen["sso"])
        for words in ("Type the value", "the code"):
            self.assertNotIn(words, seen["sso"].replace("The stored key is used by the connection x.", ""))

    def test_s2_after_any_failed_answer_the_value_and_code_must_be_typed_and_reviewed_again(self) -> None:
        seen = self.scenario(f"""
          const SECRET='{SEEDED}',CODE='{CODE}';
          let answer=response(409,{{error:{{message:'The code was not accepted.'}}}});
          boot(ROUTES(WITHKEYS(true,'authenticator-code'),{{
            '/api/v1/admin/preview':(url)=>PREVIEW('Add the stored key hosted-two',['Add'],{{confirm_label:'Add the key'}}),
            '/api/v1/intents':(url,method,body)=>answer}}));
          await sleep(120);
          const f=id=>field('admin-field-'+id);
          const fill=()=>{{f('name').value='hosted-two';f('hosts').value='api.example.test';f('value').value=SECRET;f('code').value=CODE;}};
          E('keys-add').click();await sleep(40);fill();
          E('admin-review').click();await sleep(120);
          E('admin-confirm').click();await sleep(150);
          out.afterRefusal={{confirmDisabled:E('admin-confirm').disabled,error:said_('admin-sheet-error'),value:f('value').value,code:f('code').value}};
          const sends=()=>log.filter(c=>c.method==='POST'&&c.url.indexOf('/intents')>=0).length;
          out.sendsAfterRefusal=sends();
          E('admin-confirm').click();await sleep(80);
          out.sendsAfterSecondConfirm=sends();                                        // (confirming again sends nothing: the wiped value would be an empty request)
          answer=response(412,{{error:{{message:'changed'}}}});
          fill();E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          out.after412={{confirmDisabled:E('admin-confirm').disabled,error:said_('admin-sheet-error')}};
        """)
        self.assertTrue(seen["afterRefusal"]["confirmDisabled"])
        self.assertIn("The code was not accepted.", seen["afterRefusal"]["error"])
        self.assertIn("Type the value and the code again, then select Review.", seen["afterRefusal"]["error"])
        self.assertEqual({"value": "", "code": ""}, {"value": seen["afterRefusal"]["value"], "code": seen["afterRefusal"]["code"]})
        self.assertEqual(seen["sendsAfterRefusal"], seen["sendsAfterSecondConfirm"])
        self.assertTrue(seen["after412"]["confirmDisabled"])
        self.assertIn("Type the value and the code again", seen["after412"]["error"])

    def test_b1_b2_the_page_adds_only_keys_it_has_the_value_of_and_cannot_widen_a_systemd_keys_hosts(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITHKEYS(true,'authenticator-code')));await sleep(120);
          E('keys-add').click();await sleep(40);
          out.sources=all(field('admin-field-source'),n=>n.tag==='option').map(o=>o.value);
          const f=id=>field('admin-field-'+id);
          f('name').value='x-key';f('hosts').value='evil.test';f('code').value='123456';
          E('admin-review').click();await sleep(80);
          out.noValue=said_('admin-sheet-error');
          out.previews=log.filter(c=>c.url.indexOf('/admin/preview')>=0).length;
          out.closeAdd=true;
        """)
        self.assertEqual(["encrypted", "openbao"], seen["sources"])
        self.assertIn("Type the key's value", seen["noValue"])
        self.assertEqual(0, seen["previews"], "nothing is previewed, let alone sent, without a typed value")
        rotated = self.scenario("""
          boot(ROUTES(WITHKEYS(true,'authenticator-code')));await sleep(120);
          const rotate=buttons(E('keys'));
          rotate[2].click();await sleep(40);                                   // old-key is a systemd credential (its Replace button: each key has Replace then Remove)
          out.fields=all(E('admin-fields'),n=>n.id&&n.id.indexOf('admin-field-')===0).map(n=>n.id);
        """)
        self.assertEqual(["admin-field-expires_on", "admin-field-code"], rotated["fields"], "no value and no hosts field for a systemd key: its hosts change at the workstation only")

    def test_a_hosted_api_connection_is_added_by_choosing_an_existing_key(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITHKEYS(false,null),{
            '/api/v1/admin/preview':(url)=>PREVIEW('Add the model connection hosted-2',['Add the connection'],{confirm_label:'Add the connection'}),
            '/api/v1/intents':(url,method,body)=>response(200,{outcome:'SUCCEEDED',result:{}})}));
          await sleep(120);
          out.visible=E('models-add-hosted').hidden;
          E('models-add-hosted').click();await sleep(40);
          const f=id=>field('admin-field-'+id);
          out.keyOptions=f('key').kids.map(o=>o.value);out.apis=f('api').kids.map(o=>o.value);
          f('id').value='hosted-2';f('base_url').value='https://api.example.test/v1';f('model').value='model-one';f('key').value='hosted-one';
          E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          out.posts=log.filter(c=>c.method==='POST').map(c=>c.body);
          out.models=said_('models');
        """)
        self.assertFalse(seen["visible"])
        self.assertEqual(["hosted-one", "old-key"], seen["keyOptions"])
        self.assertEqual(["openai-chat", "google-gemini"], seen["apis"])
        (posted,) = seen["posts"]
        self.assertEqual("admin.models.add", posted["intent_type"])
        self.assertEqual({"kind": "hosted-api", "api": "openai-chat", "base_url": "https://api.example.test/v1", "model": "model-one", "key": "hosted-one", "based_on": 3}, posted["params"])
        self.assertIn("A hosted API (openai-chat) at api.example.test", seen["models"])
        self.assertNotIn("Its program", seen["models"])                                       # a hosted API has no program


if __name__ == "__main__":
    unittest.main()
