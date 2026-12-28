"""Stage 17a.3 (D-027, D-028): the Cloud section of the Admin page and the "local only" marker on request cards, run under node against a tiny fake DOM.

The controller refuses what a person may not do (see test_cloud_intents); here the pages are checked to say the state in words, offer only what applies, ask the
controller for a preview and send each change bound to that preview and to the settings version the person looked at, and to mark local-only requests.
"""
from __future__ import annotations

import unittest

from tests import fast_fixtures
from tests.test_account_pages import DASHBOARD, SESSION_ACTING, run_node as run_dashboard
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


CLOUD = r"""
const CLOUD=(over)=>Object.assign({version:0,readable:true,problem:null,state:'off',line:'Cloud connections: off',connections:'off',air_gapped_lock:false,changed_at:null,changed_by:null,
  repositories:[{repository_id:'example/forgecommand',granted:false,active:false,words:'local only',since:null,by:null},{repository_id:'acme/second',granted:true,active:false,words:'granted, inactive: cloud connections are off',since:'t',by:'Alex'}],
  granted_repositories:1,can_remove_lock:false,lock_removal:'The air-gapped lock can be removed only at the workstation command line or by the emergency administrator, not from an admin device.',
  how_to_remove_lock:'forgecommand settings set cloud.air_gapped_lock false'},over||{});
const withCloud=(over,mode)=>Object.assign({},OVERVIEW,{mode:mode||'token',cloud:CLOUD(over)});
const labels=id=>buttons(ids[id]).map(b=>b.textContent);
"""


class AdminCloudSectionTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, ADMIN_NODE + CLOUD + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_the_section_says_the_state_in_words_and_offers_the_changes_that_apply(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':withCloud()});
          await sleep(120);
          out.text=said_('cloud');out.buttons=labels('cloud');
          out.topButtons={grant:E('cloud-grant').hidden,revoke:E('cloud-revoke').hidden};
        """)
        self.assertIn("Cloud connections: off", seen["text"])
        self.assertNotIn("settings version", seen["text"])
        self.assertIn("Off.", seen["text"])
        self.assertIn("Nothing is inferred from the configuration file", seen["text"])
        self.assertIn("example/forgecommand: local only", seen["text"])
        self.assertIn("acme/second: granted, inactive: cloud connections are off", seen["text"])
        self.assertIn("Turn cloud connections on", seen["buttons"])
        self.assertIn("Turn the lock on", seen["buttons"])
        self.assertEqual(1, seen["buttons"].count("Grant cloud access"))
        self.assertEqual(1, seen["buttons"].count("Make local-only"))
        self.assertNotIn("Remove the lock", seen["buttons"])
        self.assertEqual({"grant": False, "revoke": False}, seen["topButtons"])

    def test_turning_connections_on_is_previewed_and_sent_with_the_digest_and_the_version_looked_at(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':withCloud({version:3}),
            '/api/v1/admin/preview':(url)=>{out.previewUrl=decodeURIComponent(url);return PREVIEW('Turn cloud connections on',['Cloud connections (agent command-line tools and hosted APIs): off → on'],{confirm_label:'Turn cloud connections on'});},
            '/api/v1/intents':(url,method,body)=>{out.sent=body;return response(200,{outcome:'SUCCEEDED',result:{version:4}});}});
          await sleep(120);
          buttons(ids.cloud).find(b=>b.textContent==='Turn cloud connections on').click();await sleep(60);
          out.sheet={title:said_('admin-sheet-title'),body:said_('admin-sheet-body'),confirm:said_('admin-confirm'),disabled:E('admin-confirm').disabled};
          E('admin-confirm').click();await sleep(120);
          out.message=said_('admin-message');
        """)
        self.assertIn("admin.cloud.set_connections", seen["previewUrl"])
        self.assertIn('"value":"on"', seen["previewUrl"])
        self.assertIn('"based_on":3', seen["previewUrl"])
        self.assertEqual("Turn cloud connections on", seen["sheet"]["title"])
        self.assertIn("off → on", seen["sheet"]["body"])
        self.assertFalse(seen["sheet"]["disabled"])
        self.assertEqual(("admin.cloud.set_connections", "cloud", "f" * 64, {"value": "on", "based_on": 3}),
                         (seen["sent"]["intent_type"], seen["sent"]["target"], seen["sent"]["precondition_digest"], seen["sent"]["params"]))
        self.assertIn("Repositories stay local-only until each is granted", seen["message"])

    def test_with_the_lock_on_connections_cannot_be_turned_on_and_an_admin_device_is_told_how_to_remove_it(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),
            '/api/v1/admin/overview':withCloud({version:2,state:'locked',line:'Cloud connections: locked off (air-gapped)',air_gapped_lock:true})});
          await sleep(120);
          out.text=said_('cloud');out.buttons=labels('cloud');
        """)
        self.assertIn("locked off (air-gapped)", seen["text"])
        self.assertIn("They cannot be turned on while the air-gapped lock is on.", seen["text"])
        self.assertIn("only on the workstation command line or by the emergency administrator, not from an admin device", seen["text"])
        self.assertIn("forgecommand settings set cloud.air_gapped_lock false", seen["text"])
        self.assertNotIn("Turn cloud connections on", seen["buttons"])
        self.assertNotIn("Remove the lock", seen["buttons"])
        self.assertNotIn("Turn the lock on", seen["buttons"])

    def test_the_emergency_session_can_remove_the_lock_but_has_no_grant_buttons(self) -> None:
        seen = self.scenario("""
          const O=withCloud({version:2,state:'locked',line:'Cloud connections: locked off (air-gapped)',air_gapped_lock:true,can_remove_lock:true},'emergency');
          boot({'/api/v1/admin/emergency/state':{schema_version:'1.0',emergency:{set_up:true,spent:false}},
            '/api/v1/admin/emergency/sign-in':response(200,{session:'S'.repeat(43),idle_limit_seconds:900}),'/api/v1/admin/overview':O,
            '/api/v1/admin/preview':(url)=>{out.previewUrl=decodeURIComponent(url);return PREVIEW('Remove the air-gapped lock',['Air-gapped lock: on → off']);}});
          await sleep(60);
          E('emergency-input').value='ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23-4567';
          trigger(E('emergency-form'),'submit');await sleep(120);
          out.buttons=labels('cloud');out.text=said_('cloud');out.top={grant:E('cloud-grant').hidden,revoke:E('cloud-revoke').hidden};
          buttons(ids.cloud).find(b=>b.textContent==='Remove the lock').click();await sleep(60);
        """)
        self.assertIn("Remove the lock", seen["buttons"])
        self.assertNotIn("Grant cloud access", seen["buttons"])
        self.assertNotIn("Make local-only", seen["buttons"])
        self.assertEqual({"grant": True, "revoke": True}, seen["top"])
        self.assertIn("not by the emergency administrator", seen["text"])
        self.assertIn("admin.cloud.set_lock", seen["previewUrl"])
        self.assertIn('"value":false', seen["previewUrl"])

    def test_granting_several_repositories_is_one_confirmation_for_one_change(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':withCloud({connections:'on',state:'on',line:'Cloud connections: on, 1 repository may use them',
              repositories:[{repository_id:'example/forgecommand',granted:false,active:false,words:'local only'},{repository_id:'acme/second',granted:false,active:false,words:'local only'},{repository_id:'acme/third',granted:true,active:true,words:'granted cloud access'}]}),
            '/api/v1/admin/preview':(url)=>{out.previewUrl=decodeURIComponent(url);return PREVIEW('Let repositories use cloud connections',['example/forgecommand: local only → may use cloud connections','acme/second: local only → may use cloud connections'],{confirm_label:'Grant cloud access'});},
            '/api/v1/intents':(url,method,body)=>{out.sent=body;return response(200,{outcome:'SUCCEEDED',result:{}});}});
          await sleep(120);
          E('cloud-grant').click();await sleep(30);
          out.offered=all(E('admin-fields'),n=>n.tag==='label').map(n=>n.textContent);
          all(E('admin-fields'),n=>n.tag==='input').forEach(n=>{n.checked=true;});
          E('admin-review').click();await sleep(80);
          out.confirm=said_('admin-confirm');
          E('admin-confirm').click();await sleep(120);
          out.message=said_('admin-message');
        """)
        self.assertEqual(3, len(seen["offered"]))                                          # the label of the field plus the two repositories that are not granted yet
        self.assertIn("Grant cloud access", seen["confirm"])
        self.assertEqual("cloud.grant", seen["sent"]["intent_type"])
        self.assertEqual(["example/forgecommand", "acme/second"], seen["sent"]["params"]["repositories"])
        self.assertIn("cloud.grant", seen["previewUrl"])
        self.assertEqual("The repositories were granted cloud access.", seen["message"])

    def test_with_nothing_to_grant_the_dialog_says_so_in_words_and_offers_no_dead_end_form(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':withCloud({connections:'on',state:'on',line:'Cloud connections: on, 2 repositories may use them',
              repositories:[{repository_id:'example/forgecommand',granted:true,active:true,words:'granted cloud access'},{repository_id:'acme/second',granted:true,active:true,words:'granted cloud access'}]})});
          await sleep(120);
          E('cloud-grant').click();await sleep(30);
          out.title=said_('admin-sheet-title');out.intro=said_('admin-sheet-intro');out.inputs=all(E('admin-fields'),n=>n.tag==='input').length;
          out.reviewHidden=E('admin-review').hidden;out.confirmDisabled=E('admin-confirm').disabled;out.error=E('admin-sheet-error').hidden;out.sheetOpen=!E('admin-sheet').hidden;
          E('cloud-revoke').click();await sleep(30);
          out.revokeInputs=all(E('admin-fields'),n=>n.tag==='input').length;out.revokeIntro=said_('admin-sheet-intro');
        """)
        self.assertEqual("Grant cloud access to repositories", seen["title"])
        self.assertEqual("Every registered repository already has cloud access. New projects get it when their request is submitted with cloud planning selected.", seen["intro"])
        self.assertEqual(0, seen["inputs"])
        self.assertTrue(seen["reviewHidden"] and seen["confirmDisabled"] and seen["sheetOpen"])
        self.assertNotIn("Choose at least one", seen["intro"])
        self.assertEqual(2, seen["revokeInputs"])                                             # revoking still lists the two granted repositories as checkboxes

    def test_with_nothing_to_revoke_the_dialog_says_so_and_ungranted_repositories_are_listed_as_checkboxes(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':withCloud({connections:'on',state:'on',line:'Cloud connections: on, 0 repositories may use them',
              repositories:[{repository_id:'example/forgecommand',granted:false,active:false,words:'local only'},{repository_id:'acme/second',granted:false,active:false,words:'local only'}]})});
          await sleep(120);
          E('cloud-revoke').click();await sleep(30);
          out.revokeIntro=said_('admin-sheet-intro');out.revokeInputs=all(E('admin-fields'),n=>n.tag==='input').length;
          E('cloud-grant').click();await sleep(30);
          const boxes=all(E('admin-fields'),n=>n.tag==='input');
          out.boxes=boxes.map(n=>({type:n.type,value:n.value,id:n.id}));out.labels=all(E('admin-fields'),n=>n.tag==='label').map(n=>n.textContent);
          out.intro=said_('admin-sheet-intro');out.reviewHidden=E('admin-review').hidden;
        """)
        self.assertEqual("No registered repository has cloud access, so there is nothing to make local-only.", seen["revokeIntro"])
        self.assertEqual(0, seen["revokeInputs"])
        self.assertEqual([("checkbox", "example/forgecommand"), ("checkbox", "acme/second")], [(box["type"], box["value"]) for box in seen["boxes"]])
        self.assertTrue(all(box["id"] for box in seen["boxes"]))                              # each checkbox has an id its label points at, so it works at phone width
        self.assertEqual(3, len(seen["labels"]))
        self.assertFalse(seen["reviewHidden"])

    def test_an_unreadable_record_is_shown_as_a_warning_and_offers_no_change(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),
            '/api/v1/admin/overview':withCloud({readable:false,problem:'the stored settings (version 2) cannot be trusted: the stored settings do not match their digest',state:'unreadable',line:'Cloud connections: off (the cloud settings could not be read)'})});
          await sleep(120);
          out.text=said_('cloud');out.buttons=labels('cloud');
        """)
        self.assertIn("cannot be trusted", seen["text"])
        self.assertNotIn("Turn cloud connections on", seen["buttons"])
        self.assertNotIn("Turn the lock on", seen["buttons"])

    def test_an_older_controller_without_the_section_says_so_instead_of_breaking(self) -> None:
        seen = self.scenario("""
          boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':OVERVIEW});
          await sleep(120);
          out.text=said_('cloud');out.sections=E('admin-sections').hidden;
        """)
        self.assertIn("not available", seen["text"])
        self.assertFalse(seen["sections"])


class RequestCardTests(unittest.TestCase):
    def test_a_card_for_a_repository_that_may_not_use_cloud_connections_says_local_only(self) -> None:
        extra = ("const views=[Object.assign({},base,{request_id:'rq-1111111111111111',text:'Local card',state:'WORKING',state_label:'Working',local_only:true,"
                 "local_only_words:'planning and review use the local route, or a person (cloud connections are off)',tasks:[]}),"
                 "Object.assign({},base,{request_id:'rq-2222222222222222',text:'Cloud card',state:'WORKING',state_label:'Working',local_only:false,tasks:[]}),")
        seen = run_dashboard(self, DASHBOARD.replace("const views=[", extra, 1).replace("['Mine to confirm',", "['Local card','Cloud card','Mine to confirm',", 1), SESSION_BODY=SESSION_ACTING)
        self.assertIn("Local only · planning and review use the local route, or a person (cloud connections are off)", seen["Local card"]["text"])
        self.assertNotIn("Local only", seen["Cloud card"]["text"])
        self.assertNotIn("Local only", seen["Mine to confirm"]["text"])         # an older controller's card has no marker and shows none


if __name__ == "__main__":
    unittest.main()
