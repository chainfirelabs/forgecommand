"""Stage 17b.3a (D-028, D-041): the Admin page's Groups, Policies and Limits sections, run under node against a tiny fake DOM and a fake controller.

The controller decides everything (see test_policy_admin_intents for what it refuses).  Here the page is checked to show each section in words and offer only what applies, to send
every change as a field-level intent bound to the version it looked at and to its preview, to show the controller's refusals (the workstation-only ones carry the exact command) and
every weakened rule in the confirmation sheet, to chunk long lists so that a preview's parameters stay short, and never to show a check's program or arguments.
"""
from __future__ import annotations

import json
import unittest

from tests import fast_fixtures
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node
from tests.test_request_pages import TEMPLATES


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


SECTIONS = r"""
const GROUPS=(apply)=>({readable:true,problem:null,can_apply:apply,words:'A group names several repositories for a change. It grants nobody anything.',levels:['read','edit','review','approve'],level_words:{},max_members:200,
  repositories:['example/one','example/two','example/three'],
  groups:[{group_id:'example-group',label:'Example group',members:['example/one','example/two'],created_at:'t',created_by:'alex',changed_at:'t',pools:['example-pool'],assignments:['example/two'],
      actions:[{action_id:2,action_type:'SHARE_GRANTED',detail:{},members:['example/one','example/two'],at:'2026-10-12T10:00:00+00:00',by:'alex',words:'shared with team-reviewer at the edit level'}]},
    {group_id:'example-empty',label:'Empty group',members:[],created_at:'t',created_by:'alex',changed_at:'t',pools:[],assignments:[],actions:[]}]});
const RULE=(name,action,count,delays)=>({failure_class:name,action:action,max_retries:count,delays:delays});
const POLICIES=()=>({readable:true,problem:null,versions:{policies:3,retry:2,capacity:4},digests:{},
  policies:{version:3,label:'controller-3',changed_at:'2026-10-12T10:00:00+00:00',changed_by:'alex-phone',reason:'changed on the admin page',source:'admin-page',
    profiles:[{id:'example-strict',gate:{enabled:true,block_at:'high',words:'on, blocks at high',valid:true,note:null},requirements:{human_approval_high:true,restricted_parallelism:false,human_approval:true},permissions:{controller_can_push:false,self_merge:false},operating_profile:'example-limits-v1',review_policy:null,min_qualification_kind:null,repositories:['example/one'],valid:true,effective_digest:'d'.repeat(64)},
      {id:'example-open',requirements:{human_approval_high:false},permissions:{controller_can_push:true,self_merge:false},operating_profile:null,review_policy:null,min_qualification_kind:null,repositories:[],valid:true,effective_digest:'e'.repeat(64)}],
    operating_profiles:[{id:'example-limits-v1',version:'1',description:null,allowlists:{machine:['local','elsewhere']},limits:{attempt_limit:2},requirements:{human_approval:true},permissions:{},retry:{},review_mode:null,verification:null,min_qualification_kind:null,used_by:['example-strict']},
      {id:'example-spare-v1',version:'1',description:null,allowlists:{},limits:{},requirements:{},permissions:{},retry:{},review_mode:null,verification:null,min_qualification_kind:null,used_by:[]}],
    check_names:['example/check','example/other-check'],review_policies:[{id:'example-review',version:'2',valid:true,used_by:['example-strict'],rules:[
      {position:1,rule_id:'high-risk',mode:'CROSS_MODEL',risk:['HIGH','CRITICAL'],task_kinds:null,repositories:['example/one'],max_changed_files:null,max_changed_bytes:null,reviewer_role:'review',min_tier:'standard'},
      {position:2,rule_id:'rest',mode:'DETERMINISTIC_ONLY',risk:null,task_kinds:null,repositories:null,max_changed_files:50,max_changed_bytes:null,reviewer_role:null,min_tier:null}]},
    {id:'example-spare',version:'1',valid:true,used_by:[],rules:[{position:1,rule_id:'legacy-default',mode:'CROSS_MODEL',risk:['LOW','MEDIUM'],task_kinds:null,repositories:null,max_changed_files:null,max_changed_bytes:null,reviewer_role:'review',min_tier:null}]}]},
  retry:{version:2,label:'controller-2',changed_at:'t',changed_by:'alex',rules:[RULE('TIMEOUT','RETRY',2,[60,300]),RULE('UNKNOWN_FAILURE','APPROVAL_REQUIRED',0,[])]},
  capacity:{version:4,changed_at:'t',changed_by:'alex',pools:[]},
  history:[{document:'policies',version:3,changed_at:'2026-10-12T10:00:00+00:00',changed_by:'alex-phone',source:'admin-page',reason:'changed on the admin page',changes:['Profile example-strict: human_approval off → on.']},
    {document:'retry',version:2,changed_at:'2026-10-11T10:00:00+00:00',changed_by:'local:uid:1000',source:'workstation',reason:'a retry change',changes:['Retry rule TIMEOUT: RETRY up to 3 time(s) → RETRY up to 2 time(s).']}],
  workstation_only:{authority_flags:['workers_can_push','controller_can_push','self_merge'],also:['human_approval_high','the check catalog'],import:'forgecommand policy import policies.json',set:'forgecommand policy set …',limits:'forgecommand limits set-pool …'},
  flags:{requirements:['human_approval','human_approval_high','restricted_parallelism'],permissions:['workers_can_push','controller_can_push','self_merge'],operating_permissions:['workers_can_push','controller_can_push','self_merge','publish'],
    gate_levels:['low','medium','high','critical'],allowlist_dimensions:['provider','model','runtime','machine'],limits:['runtime_limit_seconds','turn_limit','context_limit','attempt_limit'],failure_classes:['TIMEOUT','UNKNOWN_FAILURE'],actions:['RETRY','DEFER','FAIL','APPROVAL_REQUIRED'],qualification_kinds:['QUICK','STANDARD','EXTENDED'],review_modes:['NO_MODEL_REVIEW','DETERMINISTIC_ONLY','SAME_MODEL_INDEPENDENT','CROSS_MODEL'],verification_depths:['STANDARD','FULL'],review_risks:['LOW','MEDIUM','HIGH','CRITICAL'],review_tiers:['basic','standard','advanced'],review_roles:['review']},
  repositories:[{repository_id:'example/one',profile:'example-strict',assignment:null},{repository_id:'example/two',profile:'example-open',assignment:{version:1,via_group:'example-group',assigned_at:'2026-10-12T09:00:00+00:00',assigned_by:'alex'}}]});
const LIMITS=()=>({readable:true,problem:null,version:4,changed_at:'t',changed_by:'alex',state:'VALID',groups:['example-group','example-empty'],repositories:['example/one','example/two','example/three'],
  pools:[{pool_id:'example-pool',selector:{group:['example-group']},group_by:[],limit:2,unit:'slots',on_unknown:'refuse',words:'work in the current members of the group example-group',in_use:1}],
  read_only:{worker_limit:2,inference_slots:2,machines:[{machine_id:'remote-one',configured_concurrency:4}],how_to_change:{worker_limit:'Run: forgecommand setup setting worker_limit --set VALUE, then confirm it with the digest it prints.',machine_concurrency:'Change the machine manifest at the workstation and import it again.'}},
  words:'A pool limits how many slots work may use together.'});
const WITH=(apply)=>Object.assign(JSON.parse(JSON.stringify(OVERVIEW)),{groups:GROUPS(apply!==false),policies:POLICIES(),limits:LIMITS()});
const ROUTES=(overview,extra)=>Object.assign({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':overview},extra||{});
const OK=(body)=>({'/api/v1/admin/preview':(url)=>PREVIEW('Preview',['It will change.'],{confirm_label:'Do it'}),'/api/v1/intents':(url,method,b)=>response(200,{outcome:'SUCCEEDED',result:body||{}})});
const bodies=()=>log.filter(c=>c.method==='POST').map(c=>c.body);
const previews=()=>log.filter(c=>c.url.indexOf('/admin/preview')>=0).map(c=>{const q=new URLSearchParams(c.url.split('?')[1]);return {type:q.get('type'),target:q.get('target'),params:JSON.parse(q.get('params')||'{}')};});
const optionsOf=id=>all(field(id),n=>n.tag==='option').map(o=>o.value);
"""


class SectionTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, ADMIN_NODE + SECTIONS + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    # ---- groups
    def test_the_groups_section_says_what_a_group_is_and_offers_only_what_applies(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(true)));await sleep(120);
          out.groups=said_('groups');out.create=E('groups-create').hidden;
          const cards=ids['groups'].children;
          out.first=buttons(cards[1]).map(b=>b.textContent);out.second=buttons(cards[2]).map(b=>b.textContent);
        """)
        self.assertIn("It grants nobody anything", seen["groups"])
        self.assertIn("Example group2 members: example/one, example/two", seen["groups"])      # (FC-31.6f3: the name alone; the id is behind Technical details)
        self.assertNotIn("Example group (example-group)", seen["groups"])
        self.assertIn("Group idexample-group", seen["groups"])
        self.assertIn("2 members: example/one, example/two", seen["groups"])
        self.assertIn("Limited together by the capacity pool(s): example-pool.", seen["groups"])
        self.assertIn("A policy profile was assigned to example/two through this group.", seen["groups"])
        self.assertIn("shared with team-reviewer at the edit level", seen["groups"])
        self.assertIn("0 members. Add repositories to use it.", seen["groups"])
        self.assertFalse(seen["create"])
        self.assertEqual(["Add repositories", "Remove repositories", "Rename", "Share the members", "Stop sharing", "Grant cloud access", "Make local-only", "Assign a policy profile", "Delete"], seen["first"])
        self.assertEqual(["Add repositories", "Remove repositories", "Rename", "Delete"], seen["second"], "an empty group has nothing to apply")

    def test_the_emergency_administrator_is_not_offered_what_it_cannot_do(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(false)));await sleep(120);
          out.first=buttons(ids['groups'].children[1]).map(b=>b.textContent);
        """)
        self.assertEqual(["Add repositories", "Remove repositories", "Rename", "Assign a policy profile", "Delete"], seen["first"])

    def test_creating_a_group_previews_confirms_and_sends_the_label(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(true),OK()));await sleep(120);
          E('groups-create').click();await sleep(40);
          field('admin-field-id').value='example-new';field('admin-field-label').value='Example new';
          E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          out.previews=previews();out.posts=bodies();out.message=said_('admin-message');
        """)
        self.assertEqual([{"type": "admin.groups.create", "target": "example-new", "params": {"label": "Example new"}}], seen["previews"])
        (posted,) = seen["posts"]
        self.assertEqual(("admin.groups.create", "example-new", {"label": "Example new"}, "f" * 64), (posted["intent_type"], posted["target"], posted["params"], posted["precondition_digest"]))
        self.assertIn("The group was created", seen["message"])

    def test_adding_many_repositories_is_sent_in_short_requests(self) -> None:
        seen = self.scenario("""
          const many=[];for(let i=0;i<120;i+=1)many.push('example/repository-number-'+i);
          const view=WITH(true);view.groups.groups[0].members=[];view.groups.repositories=many;
          boot(ROUTES(view,OK()));await sleep(120);
          buttons(ids['groups'].children[1])[0].click();await sleep(40);
          all(field('admin-field-repositories'),n=>n.tag==='input').forEach(box=>{box.checked=true;});
          E('admin-review').click();await sleep(300);
          out.previews=previews();out.confirm=E('admin-confirm').textContent;
          E('admin-confirm').click();await sleep(400);
          out.posts=bodies().length;out.sizes=previews().map(p=>JSON.stringify(p.params).length);
        """)
        self.assertGreater(len(seen["previews"]), 2)
        self.assertEqual({"admin.groups.add_members"}, {item["type"] for item in seen["previews"]})
        self.assertEqual(120, sum(len(item["params"]["repositories"]) for item in seen["previews"]))
        self.assertTrue(all(size < 1500 for size in seen["sizes"]), seen["sizes"])
        self.assertEqual(len(seen["previews"]), seen["posts"])
        self.assertTrue(seen["confirm"].startswith("Confirm all"))

    def test_sharing_a_groups_members_and_the_cloud_actions_send_the_group_and_say_who_they_reach(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(true),OK()));await sleep(120);
          const row=name=>buttons(ids['groups'].children[1]).find(b=>b.textContent===name);
          row('Share the members').click();await sleep(40);
          out.intro=said_('admin-sheet-intro');
          field('admin-field-account').value='team-reviewer';field('admin-field-level').value='edit';
          E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          row('Make local-only').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          row('Stop sharing').click();await sleep(40);field('admin-field-account').value='team-reviewer';E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          out.previews=previews();
        """)
        self.assertIn("2 repositories that are members now", seen["intro"])
        self.assertIn("A repository added later is not shared", seen["intro"])
        self.assertEqual([("admin.groups.share", "example-group", {"to": "team-reviewer", "level": "edit"}), ("admin.groups.cloud", "example-group", {"grant": False}),
                          ("admin.groups.unshare", "example-group", {"to": "team-reviewer"})], [(item["type"], item["target"], item["params"]) for item in seen["previews"]])

    # ---- policies
    def test_the_policies_section_shows_the_versions_the_workstation_only_changes_and_check_names_without_programs(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(true)));await sleep(120);
          out.policies=said_('policies');out.buttons=buttons(ids['policies']).map(b=>b.textContent);out.page=JSON.stringify(Object.values(ids).map(n=>n.textContent));
          out.operatingHidden=E('policies-operating').hidden;
        """)
        text = seen["policies"]
        self.assertIn("Policies: version 3, changed", text)
        self.assertIn("by alex-phone (admin-page): changed on the admin page", text)
        self.assertIn("Retry rules: version 2. Capacity pools: version 4.", text)
        self.assertIn("A new version applies to new work", text)
        self.assertNotIn("applies to new work only", text)
        self.assertIn("A new version applies to new work, and a retry also takes it. Work that already started keeps the policy it was judged under, with exceptions.", text)
        self.assertIn("The shared retry rules: when work fails, their newest version decides what happens, also for work that already started.", text)
        self.assertIn("Only the workstation can: grant workers_can_push, controller_can_push, self_merge; turn off human approval of high-risk work", text)
        self.assertIn("changed on the Checks card below, after you confirm that it is you", text)
        self.assertIn("forgecommand policy import policies.json", text)
        self.assertIn("Checks the controller runs (names only): example/check, example/other-check.", text)
        self.assertIn("Policy profile example-strict", text)
        self.assertIn("Requires: human_approval_high, human_approval. Grants: none.", text)
        self.assertIn("Uses the operating profile example-limits-v1. Used by example/one.", text)
        self.assertIn("Grants: controller_can_push.", text)
        self.assertIn("Operating profile example-limits-v1", text)
        self.assertIn("Allowed: machine local, elsewhere. Limits: attempt_limit 2.", text)
        self.assertIn("TIMEOUT: RETRY, up to 2 time(s), waiting 60, 300 s", text)
        self.assertIn("example/two: example-open (assigned through the group example-group)", text)
        self.assertIn("Policies version 3,", text)
        self.assertIn("Profile example-strict: human_approval off → on.", text)
        self.assertFalse(seen["operatingHidden"])
        for secret in ("argv", "/bin/", "hunter2"):
            self.assertNotIn(secret, seen["page"])

    def test_every_policy_done_message_says_a_retry_takes_the_new_version_too(self) -> None:
        source = (TEMPLATES / "admin.js").read_text()
        self.assertEqual(source.count("New work and retries use the new version."), 9)
        self.assertNotIn("New work uses the new version.", source)
        self.assertIn("The profile applies to new work, and a retry also takes it. Work that already started keeps the policy it was judged under, except for review.", source)

    def test_the_pool_sheet_says_one_slot_not_1_slots(self) -> None:
        source = (TEMPLATES / "admin.js").read_text()
        self.assertIn("function poolUnit(pool){return pool.limit===1&&pool.unit==='slots'?'slot':pool.unit;}", source)
        self.assertIn("' at a time. Raising it is listed as a weaker rule.", source)
        # the pool card heading and body say "1 slot" too, not only the sheet (W6 capture, R27-ADMIN-WORDING)
        self.assertNotIn("pool.limit+' '+pool.unit", source)
        self.assertEqual(3, source.count("pool.limit+' '+poolUnit(pool)"))

    def test_the_remove_pool_sheet_says_other_limits_still_apply(self) -> None:
        source = (TEMPLATES / "admin.js").read_text()
        self.assertIn("This pool no longer limits that work together. The remaining pools and the worker limit still apply to it. This is listed as a weaker rule.", source)
        self.assertIn("No pool limits that work together any more. The worker limit and each model\\'s slots still apply. This is listed as a weaker rule.", source)
        self.assertNotIn("Other pools and the worker limit still apply.", source)
        self.assertNotIn("Nothing limits that work together any more.", source)

    def test_the_remove_pool_sheet_says_the_previews_two_cases(self) -> None:
        seen = self.scenario("""
          const two=WITH(true);two.limits.pools.push(Object.assign({},two.limits.pools[0],{pool_id:'example-second'}));
          boot(ROUTES(two,OK()));await sleep(120);
          const card=ids['limits'].children.find(c=>c.children[0]&&c.children[0].textContent==='example-pool');
          buttons(card).find(b=>b.textContent==='Remove').click();await sleep(40);
          out.many=said_('admin-sheet-intro');
        """)
        self.assertEqual("This pool no longer limits that work together. The remaining pools and the worker limit still apply to it. This is listed as a weaker rule.", seen["many"])
        seen = self.scenario("""
          boot(ROUTES(WITH(true),OK()));await sleep(120);
          const card=ids['limits'].children.find(c=>c.children[0]&&c.children[0].textContent==='example-pool');
          buttons(card).find(b=>b.textContent==='Remove').click();await sleep(40);
          out.last=said_('admin-sheet-intro');
        """)
        self.assertEqual("No pool limits that work together any more. The worker limit and each model's slots still apply. This is listed as a weaker rule.", seen["last"])

    def test_the_revoke_sheet_matches_the_plan_template_guide(self) -> None:
        source = (TEMPLATES / "admin.js").read_text()
        self.assertIn("Revoking stops the automation from submitting jobs under it, and a job whose plan is not yet confirmed will not be confirmed under it. Work whose plan was already confirmed is not canceled.", source)
        self.assertNotIn("Revoking stops it at once.", source)

    def test_the_weakening_line_uses_a_colon_not_a_dash(self) -> None:
        self.assertNotIn("This weakens a rule —", (TEMPLATES.parent / "policy_rules.py").read_text())

    def test_every_sheet_intro_has_a_gap_before_its_first_field(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        self.assertIn('.sheet>p.quiet[id$="-intro"]{margin-block-end:.75rem}', css)

    def test_only_a_profile_nobody_uses_can_be_deleted_from_the_page(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(true)));await sleep(120);
          const cards=ids['policies'].children;
          out.cards=cards.map(c=>({title:c.children[0]?c.children[0].textContent:'',buttons:buttons(c).map(b=>b.textContent)}));
        """)
        titles = {card["title"]: card["buttons"] for card in seen["cards"]}
        self.assertNotIn("Delete", titles["Policy profile example-strict"])
        self.assertIn("Delete", titles["Policy profile example-open"])
        self.assertNotIn("Delete", titles["Operating profile example-limits-v1"])
        self.assertIn("Delete", titles["Operating profile example-spare-v1"])
        self.assertEqual(["Change a flag", "Change the gate", "Change options", "Copy as a new profile"], titles["Policy profile example-strict"])
        self.assertEqual(["Change an allowlist", "Change a limit", "Change a flag", "Change options", "Retry rules", "Copy as a new profile"], titles["Operating profile example-limits-v1"])

    # ---- P8-04a2: the options forms
    def test_a_policy_profiles_options_send_one_option_at_a_time(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(true),OK()));await sleep(120);
          const card=ids['policies'].children.find(c=>c.children[0]&&c.children[0].textContent==='Policy profile example-strict');
          const open=()=>buttons(card).find(b=>b.textContent==='Change options').click();
          open();await sleep(40);out.operating=all(field('admin-field-operating'),n=>n.tag==='option').map(o=>o.value);
          field('admin-field-what').value='min_qualification_kind';field('admin-field-kind').value='EXTENDED';
          E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          open();await sleep(40);field('admin-field-what').value='operating';field('admin-field-operating').value='';
          E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          out.previews=previews();
        """)
        self.assertEqual(["", "example-limits-v1", "example-spare-v1"], seen["operating"])
        self.assertEqual([("admin.policy.set_profile_option", "example-strict", {"based_on": 3, "min_qualification_kind": "EXTENDED"}),
                          ("admin.policy.set_profile_option", "example-strict", {"based_on": 3, "operating": None})], [(i["type"], i["target"], i["params"]) for i in seen["previews"]])

    # ---- P8-04c2: review policies
    def test_review_policies_are_listed_with_their_rules_and_offer_only_what_applies(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(true),OK()));await sleep(120);
          const cards=ids['policies'].children.map(c=>({title:c.children[0]?c.children[0].textContent:'',buttons:buttons(c).map(b=>b.textContent),text:c.textContent}));
          out.cards=cards.filter(c=>c.title.indexOf('Review polic')===0);
        """)
        by_title = {card["title"]: card for card in seen["cards"]}
        self.assertEqual(["Create a review policy"], by_title["Review policies"]["buttons"])
        used, spare = by_title["Review policy example-review"], by_title["Review policy example-spare"]
        self.assertEqual(["Add or change a rule", "Remove a rule"], used["buttons"], "a policy in use cannot be deleted")
        self.assertEqual(["Add or change a rule", "Remove a rule", "Delete"], spare["buttons"])
        self.assertIn("Used by example-strict", used["text"])
        self.assertIn("1. high-risk: CROSS_MODEL; for HIGH, CRITICAL risk", used["text"])
        self.assertIn("2. rest: DETERMINISTIC_ONLY; for any risk; up to 50 changed files", used["text"])

    def test_each_review_policy_button_sends_its_intent_against_the_policies_version(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(true),OK()));await sleep(120);
          const card=t=>ids['policies'].children.find(c=>c.children[0]&&c.children[0].textContent===t);
          const click=async(c,label)=>{buttons(c).find(b=>b.textContent===label).click();await sleep(40);};
          const send=async()=>{E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);};
          await click(card('Review policies'),'Create a review policy');out.copies=optionsOf('admin-field-copy');
          field('admin-field-id').value='example-new';await send();
          await click(card('Review policies'),'Create a review policy');field('admin-field-id').value='example-copy';field('admin-field-copy').value='example-review';await send();
          await click(card('Review policy example-spare'),'Delete');await sleep(120);E('admin-confirm').click();await sleep(150);
          await click(card('Review policy example-review'),'Add or change a rule');out.modes=optionsOf('admin-field-mode');
          field('admin-field-rule_id').value='extra';field('admin-field-mode').value='CROSS_MODEL';field('admin-field-risk').value='high, critical';field('admin-field-task_kinds').value='any';
          field('admin-field-max_changed_files').value='20';field('admin-field-min_tier').value='advanced';field('admin-field-position').value='2';await send();
          await click(card('Review policy example-review'),'Add or change a rule');
          field('admin-field-rule_id').value='rest';field('admin-field-position').value='1';field('admin-field-min_tier').value='__clear';await send();
          await click(card('Review policy example-review'),'Add or change a rule');field('admin-field-rule_id').value='rest';E('admin-review').click();await sleep(120);out.empty=said_('admin-sheet-error');
          E('admin-cancel')&&E('admin-cancel').click();
          await click(card('Review policy example-review'),'Remove a rule');field('admin-field-rule_id').value='rest';await send();
          out.previews=previews();
        """)
        self.assertEqual(["", "example-review", "example-spare"], seen["copies"])
        self.assertEqual(["__keep", "__clear", "NO_MODEL_REVIEW", "DETERMINISTIC_ONLY", "SAME_MODEL_INDEPENDENT", "CROSS_MODEL"], seen["modes"])
        self.assertEqual([("admin.policy.create_review_policy", "example-new", {"based_on": 3}),
                          ("admin.policy.create_review_policy", "example-copy", {"based_on": 3, "copy": "example-review"}),
                          ("admin.policy.delete_review_policy", "example-spare", {"based_on": 3}),
                          ("admin.policy.set_review_rule", "example-review", {"based_on": 3, "rule_id": "extra", "mode": "CROSS_MODEL", "position": 2, "risk": ["HIGH", "CRITICAL"],
                                                                                "task_kinds": None, "max_changed_files": 20, "min_tier": "advanced"}),
                          ("admin.policy.set_review_rule", "example-review", {"based_on": 3, "rule_id": "rest", "position": 1, "min_tier": None}),
                          ("admin.policy.set_review_rule", "example-review", {"based_on": 3, "rule_id": "rest", "remove": True})],
                         [(i["type"], i["target"], i["params"]) for i in seen["previews"]])
        self.assertIn("Say what to add or change in the rule", seen["empty"])

    def test_a_policy_profile_can_choose_a_review_policy_or_the_built_in_default(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(true),OK()));await sleep(120);
          const card=ids['policies'].children.find(c=>c.children[0]&&c.children[0].textContent==='Policy profile example-strict');
          out.line=card.textContent;
          const open=()=>buttons(card).find(b=>b.textContent==='Change options').click();
          open();await sleep(40);out.choices=optionsOf('admin-field-review_policy');
          field('admin-field-what').value='review_policy';field('admin-field-review_policy').value='example-review';
          E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          open();await sleep(40);field('admin-field-what').value='review_policy';field('admin-field-review_policy').value='';
          E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          out.previews=previews();
        """)
        self.assertEqual(["", "example-review", "example-spare"], seen["choices"])
        self.assertIn("Review policy: the built-in default", seen["line"])
        self.assertEqual([("admin.policy.set_profile_option", "example-strict", {"based_on": 3, "review_policy": "example-review"}),
                          ("admin.policy.set_profile_option", "example-strict", {"based_on": 3, "review_policy": None})], [(i["type"], i["target"], i["params"]) for i in seen["previews"]])

    def test_an_operating_profiles_options_send_only_what_was_chosen_and_null_clears(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(true),OK()));await sleep(120);
          const card=ids['policies'].children.find(c=>c.children[0]&&c.children[0].textContent==='Operating profile example-limits-v1');
          buttons(card).find(b=>b.textContent==='Change options').click();await sleep(40);
          field('admin-field-minimum_review').value='CROSS_MODEL';field('admin-field-verification_depth').value='__clear';
          E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          buttons(card).find(b=>b.textContent==='Change options').click();await sleep(40);
          E('admin-review').click();await sleep(120);out.message=said_('admin-message');
          out.previews=previews();
        """)
        self.assertEqual([("admin.policy.set_operating_option", "example-limits-v1", {"based_on": 3, "minimum_review": "CROSS_MODEL", "verification_depth": None})],
                         [(i["type"], i["target"], i["params"]) for i in seen["previews"]])

    def test_an_operating_profiles_retry_rule_is_added_changed_or_removed_against_the_policies_version(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(true),OK()));await sleep(120);
          const card=ids['policies'].children.find(c=>c.children[0]&&c.children[0].textContent==='Operating profile example-limits-v1');
          const open=()=>buttons(card).find(b=>b.textContent==='Retry rules').click();
          open();await sleep(40);field('admin-field-failure_class').value='TIMEOUT';field('admin-field-max_retries').value='1';field('admin-field-action').value='FAIL';
          E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          open();await sleep(40);field('admin-field-failure_class').value='TIMEOUT';field('admin-field-how').value='remove';
          E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          out.previews=previews();
        """)
        self.assertEqual([("admin.policy.set_retry", "TIMEOUT", {"based_on": 3, "operating": "example-limits-v1", "max_retries": 1, "action": "FAIL"}),
                          ("admin.policy.set_retry", "TIMEOUT", {"based_on": 3, "operating": "example-limits-v1", "remove": True})], [(i["type"], i["target"], i["params"]) for i in seen["previews"]])

    def test_a_pool_says_what_happens_when_a_claims_group_is_unknown(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(true),OK()));await sleep(120);
          const card=ids['limits'].children.find(c=>c.children[0]&&c.children[0].textContent==='example-pool');
          buttons(card).find(b=>b.textContent==='Change the limit').click();await sleep(40);
          out.labels=all(field('admin-field-on_unknown'),n=>n.tag==='option').map(o=>o.textContent);
          field('admin-field-on_unknown').value='match';
          E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          E('limits-add')&&E('limits-add').click();
          out.previews=previews();
        """)
        self.assertEqual(["Refuse the claim (safe)", "Count it in this pool anyway"], seen["labels"])
        self.assertEqual([("admin.limits.set_pool", "example-pool", {"based_on": 4, "limit": 2, "on_unknown": "match"})], [(i["type"], i["target"], i["params"]) for i in seen["previews"][:1]])

    def test_a_flag_change_names_the_workstation_only_flags_and_sends_the_version_it_looked_at(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(true),OK()));await sleep(120);
          const card=ids['policies'].children.find(c=>c.children[0]&&c.children[0].textContent==='Policy profile example-strict');
          buttons(card)[0].click();await sleep(40);
          out.labels=all(field('admin-field-flag'),n=>n.tag==='option').map(o=>o.textContent);
          field('admin-field-flag').value='restricted_parallelism';field('admin-field-value').value='false';
          E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          out.previews=previews();out.posts=bodies();
        """)
        self.assertIn("workers_can_push (workstation only)", seen["labels"])
        self.assertIn("human_approval_high (workstation only)", seen["labels"])
        self.assertIn("restricted_parallelism", seen["labels"])
        self.assertEqual([{"type": "admin.policy.set_flag", "target": "example-strict", "params": {"based_on": 3, "layer": "policy", "flag": "restricted_parallelism", "value": False}}], seen["previews"])
        self.assertEqual("f" * 64, seen["posts"][0]["precondition_digest"])

    def test_every_weakened_rule_is_shown_in_the_sheet_and_the_workstation_refusal_carries_the_exact_command(self) -> None:
        seen = self.scenario("""
          let mode='weak';
          boot(ROUTES(WITH(true),{'/api/v1/admin/preview':(url)=>mode==='weak'
              ?PREVIEW('Change a policy flag',['Profile example-strict: restricted_parallelism on → off'],{warnings:['This weakens a rule in profile example-strict: the requirement restricted_parallelism is turned off.','This weakens a rule in repository example/one: the requirement restricted_parallelism is turned off.'],confirm_label:'Change the flag'})
              :response(403,{error:'forbidden',message:'This change can be made only at the workstation, never from the Admin page. At the workstation run: forgecommand policy set flag example-strict workers_can_push true'}),
            '/api/v1/intents':response(200,{outcome:'SUCCEEDED',result:{}})}));
          await sleep(120);
          const card=ids['policies'].children.find(c=>c.children[0]&&c.children[0].textContent==='Policy profile example-strict');
          buttons(card)[0].click();await sleep(40);
          field('admin-field-flag').value='restricted_parallelism';field('admin-field-value').value='false';
          E('admin-review').click();await sleep(120);
          out.sheet=said_('admin-sheet-body');out.disabled=E('admin-confirm').disabled;
          mode='workstation';
          field('admin-field-flag').value='workers_can_push';field('admin-field-value').value='true';
          E('admin-review').click();await sleep(120);
          out.error=said_('admin-sheet-error');out.disabled2=E('admin-confirm').disabled;out.posts=bodies().length;
        """)
        self.assertIn("This weakens a rule in profile example-strict: the requirement restricted_parallelism is turned off.", seen["sheet"])
        self.assertIn("repository example/one", seen["sheet"])
        self.assertFalse(seen["disabled"])
        self.assertIn("At the workstation run: forgecommand policy set flag example-strict workers_can_push true", seen["error"])
        self.assertEqual(0, seen["posts"], "a refused change is never sent")

    def test_allowlists_are_changed_one_name_at_a_time_and_a_limit_can_be_removed(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(true),OK()));await sleep(120);
          const card=ids['policies'].children.find(c=>c.children[0]&&c.children[0].textContent==='Operating profile example-limits-v1');
          buttons(card)[0].click();await sleep(40);
          field('admin-field-dimension').value='machine';field('admin-field-how').value='add';field('admin-field-name').value='third';
          E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          buttons(card)[0].click();await sleep(40);
          field('admin-field-how').value='remove';E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          buttons(card)[0].click();await sleep(40);
          field('admin-field-how').value='add';field('admin-field-name').value='';E('admin-review').click();await sleep(80);
          out.needName=said_('admin-sheet-error');closeSheetForTest();
          buttons(card)[1].click();await sleep(40);
          field('admin-field-limit').value='attempt_limit';field('admin-field-value').value='';E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          buttons(card)[1].click();await sleep(40);
          field('admin-field-value').value='twelve';E('admin-review').click();await sleep(80);
          out.notNumber=said_('admin-sheet-error');
          out.previews=previews();
          function closeSheetForTest(){E('admin-cancel').click();}
        """)
        self.assertEqual([("admin.policy.set_allowlist", "example-limits-v1", {"based_on": 3, "dimension": "machine", "add": "third"}),
                          ("admin.policy.set_allowlist", "example-limits-v1", {"based_on": 3, "dimension": "machine", "values": None}),
                          ("admin.policy.set_limit", "example-limits-v1", {"based_on": 3, "limit": "attempt_limit", "value": None})],
                         [(item["type"], item["target"], item["params"]) for item in seen["previews"]])
        self.assertEqual("Type the name.", seen["needName"])
        self.assertEqual("A limit is a whole number, such as 3.", seen["notNumber"])

    def test_the_retry_sheets_say_what_the_number_and_the_action_mean(self) -> None:
        """R22-ADMIN-TRUTH: the behavior behind these words is pinned in tests/test_admin_policy_words.py."""
        seen = self.scenario("""
          boot(ROUTES(WITH(true),OK()));await sleep(120);
          const card=title=>ids['policies'].children.find(c=>c.children[0]&&c.children[0].textContent===title);
          out.card=card('Retry rules').textContent;
          buttons(card('Retry rules'))[0].click();await sleep(40);
          out.intro=said_('admin-sheet-intro');out.fields=said_('admin-fields');
          E('admin-cancel').click();await sleep(40);
          buttons(card('Operating profile example-limits-v1')).find(b=>b.textContent==='Retry rules').click();await sleep(40);
          out.operating=said_('admin-fields');
        """)
        self.assertIn("Retries are counted for the whole task, whatever kind of failure caused them.", seen["card"])
        self.assertIn("The newest rule is read when work fails, so a change also reaches work that already started.", seen["intro"])
        self.assertIn("Automatic retries a task may have, counting failures of every kind (a whole number; used with RETRY and DEFER)", seen["fields"])
        self.assertIn("What happens on this kind of failure (RETRY and DEFER try again until the task has had that many retries, then it fails)", seen["fields"])
        self.assertIn("Automatic retries a task may have, counting failures of every kind (a whole number; empty to leave as it is)", seen["operating"])
        self.assertIn("What happens on this kind of failure (the more cautious of this and the shared rule applies)", seen["operating"])
        for words in (seen["fields"], seen["operating"]):
            self.assertNotIn("When the retries are used up, or instead of them", words)

    def test_the_review_rule_sheet_says_that_high_and_critical_changes_go_to_a_person(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(true),OK()));await sleep(120);
          const card=ids['policies'].children.find(c=>c.children[0]&&c.children[0].textContent==='Review policy example-review');
          buttons(card).find(b=>b.textContent==='Add or change a rule').click();await sleep(40);
          out.fields=said_('admin-fields');
        """)
        self.assertIn("These rules never review a HIGH or CRITICAL change automatically: a person decides on it, whatever a rule says.", seen["fields"])

    def test_history_counts_versions_and_says_that_assigning_a_profile_is_not_listed(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(true)));await sleep(120);
          out.history=ids['policies'].children.find(c=>c.children[0]&&c.children[0].textContent==='History').textContent;
        """)
        self.assertIn("Giving a repository a profile makes no new version, so it is not listed here.", seen["history"])
        script = (TEMPLATES / "admin.js").read_text(encoding="utf-8")      # (the card summary is drawn by the shared card script, which this harness does not load)
        self.assertIn("card('History',plural(Math.min(10,(view.history||[]).length),'version','versions'))", script)

    def test_a_retry_rule_sends_only_what_changed_and_says_when_nothing_did(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(true),OK()));await sleep(120);
          const card=ids['policies'].children.find(c=>c.children[0]&&c.children[0].textContent==='Retry rules');
          buttons(card)[0].click();await sleep(40);
          out.intro=said_('admin-sheet-intro');
          E('admin-review').click();await sleep(80);out.same=said_('admin-sheet-error');
          field('admin-field-max_retries').value='1';field('admin-field-delays').value='30';field('admin-field-action').value='DEFER';
          E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          out.previews=previews();
        """)
        self.assertIn("Now: RETRY, up to 2 time(s), waiting 60, 300 seconds.", seen["intro"])
        self.assertEqual("Nothing is different from what it is now.", seen["same"])
        self.assertEqual([("admin.policy.set_retry", "TIMEOUT", {"based_on": 2, "max_retries": 1, "delays": [30], "action": "DEFER"})], [(item["type"], item["target"], item["params"]) for item in seen["previews"]])

    def test_profiles_are_copied_created_and_assigned(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(true),OK()));await sleep(120);
          const find=title=>ids['policies'].children.find(c=>c.children[0]&&c.children[0].textContent===title);
          buttons(find('Policy profile example-open'))[3].click();await sleep(40);
          field('admin-field-id').value='example-copy-v2';field('admin-field-operating').value='example-limits-v1';E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          buttons(find('Operating profile example-limits-v1'))[5].click();await sleep(40);
          field('admin-field-id').value='example-limits-v2';E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          E('policies-operating').click();await sleep(40);field('admin-field-id').value='example-new-v1';E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          const repos=find('Which policy profile each repository uses');
          buttons(repos)[0].click();await sleep(40);field('admin-field-profile').value='example-open';E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          buttons(ids['groups'].children[1]).find(b=>b.textContent==='Assign a policy profile').click();await sleep(40);
          out.groupIntro=said_('admin-sheet-intro');out.profiles=optionsOf('admin-field-profile');
          field('admin-field-profile').value='example-strict';E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          buttons(find('Policy profile example-open'))[4].click();await sleep(120);E('admin-confirm').click();await sleep(150);
          out.previews=previews();
        """)
        self.assertEqual([("admin.policy.create_profile", "example-copy-v2", {"based_on": 3, "layer": "policy", "source": "example-open", "operating": "example-limits-v1"}),
                          ("admin.policy.create_profile", "example-limits-v2", {"based_on": 3, "layer": "operating", "source": "example-limits-v1"}),
                          ("admin.policy.create_profile", "example-new-v1", {"based_on": 3, "layer": "operating"}),
                          ("admin.repos.set_profile", "example/one", {"based_on": 3, "profile": "example-open"}),
                          ("admin.repos.set_profile", "group:example-group", {"based_on": 3, "profile": "example-strict"}),
                          ("admin.policy.delete_profile", "example-open", {"based_on": 3, "layer": "policy"})], [(item["type"], item["target"], item["params"]) for item in seen["previews"]])
        self.assertIn("2 repositories that are members now", seen["groupIntro"])
        self.assertEqual(["example-strict", "example-open"], seen["profiles"])

    def test_an_unreadable_section_says_so_and_offers_nothing(self) -> None:
        seen = self.scenario("""
          const view=WITH(true);
          view.policies={readable:false,problem:'The stored policies cannot be trusted.',versions:{}};view.limits={readable:false,problem:'The stored policies cannot be trusted.'};view.groups={readable:false,problem:'The groups could not be read.',groups:[]};
          boot(ROUTES(view));await sleep(120);
          out.policies=said_('policies');out.limits=said_('limits');out.groups=said_('groups');
          out.hidden=[E('policies-operating').hidden,E('limits-add').hidden,E('groups-create').hidden];
        """)
        self.assertIn("The stored policies cannot be trusted.", seen["policies"])
        self.assertIn("The stored policies cannot be trusted.", seen["limits"])
        self.assertIn("The groups could not be read.", seen["groups"])
        self.assertEqual([True, True, True], seen["hidden"])

    def test_an_older_controller_without_the_sections_leaves_the_rest_of_the_page_working(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(JSON.parse(JSON.stringify(OVERVIEW))));await sleep(120);
          out.policies=said_('policies');out.groups=said_('groups');out.limits=said_('limits');out.people=said_('people');
        """)
        self.assertIn("The policies are not available.", seen["policies"])
        self.assertIn("The repository groups are not available.", seen["groups"])
        self.assertIn("The limits are not available.", seen["limits"])
        self.assertIn("Alex", seen["people"])

    # ---- limits
    def test_the_limits_section_lists_pools_with_their_use_and_the_limits_changed_elsewhere(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(true),OK()));await sleep(120);
          out.limits=said_('limits');out.buttons=buttons(ids['limits']).map(b=>b.textContent);
        """)
        text = seen["limits"]
        self.assertIn("1 pool (version 4", text)
        self.assertIn("At most 2 slots for work in the current members of the group example-group (1 in use).", text)
        self.assertIn("Worker limit: 2. Model server slots: 2.", text)
        self.assertIn("Machine remote-one: 4 at a time.", text)
        self.assertIn("forgecommand setup setting worker_limit --set VALUE", text)
        self.assertEqual(["Change the limit", "Remove"], seen["buttons"])

    def test_pools_are_added_changed_and_removed_with_the_version_they_were_looked_at(self) -> None:
        seen = self.scenario("""
          boot(ROUTES(WITH(true),OK()));await sleep(120);
          E('limits-add').click();await sleep(40);
          out.scopes=optionsOf('admin-field-scope');out.groups=optionsOf('admin-field-group');
          field('admin-field-id').value='example-new-pool';field('admin-field-scope').value='group';field('admin-field-group').value='example-group';field('admin-field-limit').value='3';
          E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          E('limits-add').click();await sleep(40);field('admin-field-id').value='example-all';field('admin-field-scope').value='all';field('admin-field-limit').value='1';
          E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          E('limits-add').click();await sleep(40);field('admin-field-id').value='x';field('admin-field-limit').value='many';
          E('admin-review').click();await sleep(80);out.notNumber=said_('admin-sheet-error');E('admin-cancel').click();
          const buttonsOf=()=>buttons(ids['limits']);
          buttonsOf()[0].click();await sleep(40);field('admin-field-limit').value='5';E('admin-review').click();await sleep(120);E('admin-confirm').click();await sleep(150);
          buttonsOf()[1].click();await sleep(120);E('admin-confirm').click();await sleep(150);
          out.previews=previews();
        """)
        self.assertEqual(["all", "repository", "group"], seen["scopes"])
        self.assertEqual(["example-group", "example-empty"], seen["groups"])
        self.assertEqual("A limit is a whole number, such as 3.", seen["notNumber"])
        self.assertEqual([("admin.limits.set_pool", "example-new-pool", {"based_on": 4, "scope": "group", "limit": 3, "on_unknown": "refuse", "value": "example-group"}),
                          ("admin.limits.set_pool", "example-all", {"based_on": 4, "scope": "all", "on_unknown": "refuse", "limit": 1}),
                          ("admin.limits.set_pool", "example-pool", {"based_on": 4, "limit": 5}), ("admin.limits.remove_pool", "example-pool", {"based_on": 4})],
                         [(item["type"], item["target"], item["params"]) for item in seen["previews"]])


if __name__ == "__main__":
    unittest.main()
