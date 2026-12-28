"""FC-43e2: the Fleet section's "prepare to change a model" controls (fleet.js, shown on Admin).

Checked under node with the real admin.js and fleet.js: Prepare only for a viewer who may act and only with no hold; Cancel only with a hold; "Safe to swap" only at
zero running and a PREPARING_CHANGE hold; the commands shown are the ones cli.py really has; a viewer who cannot act sees the state and a line why; a failed read
says what was not shown and why; a refusal is shown in plain words.
"""
from __future__ import annotations

import re
import unittest

from tests.test_fleet_admin_card import FLEET, NODE
from tests.test_admin_pages import run_node
from tests.test_request_pages import TEMPLATES

FLEET2 = r"""
const HOLD=(code,words)=>({reason_code:code,words:words,source:'person',set_at:'2026-01-02T03:04:05Z'});
const BODY=(hold,running)=>({data:{activation_head:{event_type:'ACTIVATED',fleet_id:'fleet-a',manifest_digest:'a'.repeat(64),deployment_profile_id:'p',recorded_at:'2026-01-02T03:04:05Z',
  endpoints:[{endpoint_id:'local-primary',capability_id:'cap-a',tier:1,slots:1,roles:['worker'],hold:hold,running:running}]},activation_heads:[{event_type:'ACTIVATED',fleet_id:'fleet-a'}],qualifications:[]},meta:{}});
const PREP=HOLD('PREPARING_CHANGE','held while you change its model');
const section=()=>E('fleet');
const labels=()=>buttons(section()).map(b=>b.textContent);
"""


class PreparePageTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, NODE + FLEET + FLEET2 + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_buttons_follow_the_hold_and_what_the_viewer_may_do(self) -> None:
        seen = self.scenario("""
          ALLOWED=['fleet.prepare_change','fleet.release_hold'];
          boot(ROUTES(RQ(NONE),BODY(null,0)));await sleep(120);out.free=labels();out.freeText=said_('fleet');
          boot(ROUTES(RQ(NONE),BODY(PREP,0)));await sleep(120);out.held=labels();
          ALLOWED=['fleet.prepare_change'];boot(ROUTES(RQ(NONE),BODY(PREP,0)));await sleep(120);out.heldPrepareOnly=labels();
          ALLOWED=['fleet.release_hold'];boot(ROUTES(RQ(NONE),BODY(null,0)));await sleep(120);out.freeReleaseOnly=labels();
          ALLOWED=['fleet.release_hold'];boot(ROUTES(RQ(NONE),BODY(HOLD('MODEL_CHANGE_DETECTED',"the model server's identity changed"),0)));await sleep(120);out.other=labels();
        """)
        self.assertEqual(["Prepare to change the model"], seen["free"])
        self.assertEqual(["Cancel the change"], seen["held"])
        self.assertEqual([], seen["heldPrepareOnly"])
        self.assertEqual([], seen["freeReleaseOnly"])
        self.assertEqual(["Release the hold"], seen["other"])
        self.assertIn("local-primary", seen["freeText"])

    def test_safe_to_swap_only_at_zero_running_with_the_change_hold(self) -> None:
        seen = self.scenario("""
          ALLOWED=['fleet.prepare_change','fleet.release_hold'];
          boot(ROUTES(RQ(NONE),BODY(PREP,0)));await sleep(120);out.zero=said_('fleet');
          boot(ROUTES(RQ(NONE),BODY(PREP,1)));await sleep(120);out.one=said_('fleet');
          boot(ROUTES(RQ(NONE),BODY(null,0)));await sleep(120);out.none=said_('fleet');
          boot(ROUTES(RQ(NONE),BODY(HOLD('MODEL_CHANGE_DETECTED','the model server\\'s identity changed'),0)));await sleep(120);out.other=said_('fleet');
        """)
        self.assertIn("Safe to swap", seen["zero"])
        self.assertNotIn("Safe to swap", seen["one"].replace("Not yet safe to swap", ""))
        self.assertIn("Not yet safe to swap: 1 job still running", seen["one"])
        self.assertNotIn("afe to swap", seen["none"])
        self.assertNotIn("afe to swap", seen["other"])
        self.assertIn("held while you change its model", seen["zero"])
        self.assertIn("the model server's identity changed", seen["other"])

    def test_running_now_says_how_many_jobs_run_on_machines_and_older_reads_still_render(self) -> None:
        seen = self.scenario("""
          const WITH=(here,there)=>{const body=BODY(null,here);if(there!==undefined)body.data.activation_head.endpoints[0].running_on_machines=there;return body;};
          boot(ROUTES(RQ(NONE),WITH(1,1)));await sleep(120);out.both=said_('fleet');
          boot(ROUTES(RQ(NONE),WITH(0,2)));await sleep(120);out.only=said_('fleet');
          boot(ROUTES(RQ(NONE),WITH(0,0)));await sleep(120);out.none=said_('fleet');
          boot(ROUTES(RQ(NONE),WITH(1,0)));await sleep(120);out.oneNone=said_('fleet');
          boot(ROUTES(RQ(NONE),WITH(2)));await sleep(120);out.older=said_('fleet');
          boot(ROUTES(RQ(NONE),WITH('n/a',3)));await sleep(120);out.unknown=said_('fleet');
        """)
        self.assertIn("Running now1 job here, 1 job on machines", seen["both"])
        self.assertIn("0 jobs here, 2 jobs on machines", seen["only"])
        self.assertIn("Running now0 jobs", seen["none"])       # no machines: the old words only
        self.assertNotIn("on machines", seen["none"])
        self.assertNotIn("jobs here", seen["none"])
        self.assertIn("Running now1 job", seen["oneNone"])
        self.assertNotIn("on machines", seen["oneNone"])
        self.assertNotIn("job here", seen["oneNone"])
        self.assertIn("2 jobs", seen["older"])
        self.assertNotIn("on machines", seen["older"])
        self.assertIn("Unknown", seen["unknown"])
        self.assertNotIn("on machines", seen["unknown"])

    def test_commands_shown_are_real_cli_commands(self) -> None:
        seen = self.scenario("""
          ALLOWED=['fleet.prepare_change','fleet.release_hold','fleet.requalify'];
          boot(ROUTES(RQ(ELIG('RETRY_FAILED',true,'x')),BODY(PREP,0)));await sleep(120);out.prepared=said_('fleet');out.labels=labels();
          boot(ROUTES(RQ(NONE),BODY(null,0)));await sleep(120);out.free=said_('fleet');
        """)
        self.assertIn("forgecommand models edit MODEL-ID --model NEW-MODEL-NAME", seen["prepared"])
        self.assertIn("forgecommand fleet release-hold local-primary --plan", seen["prepared"])
        self.assertIn("Requalify and activate", seen["labels"])
        self.assertNotIn("forgecommand models edit", seen["free"])           # the commands appear only while prepared
        cli = (TEMPLATES.parent / "cli.py").read_text()
        from forgecommand.cli import build_parser       # FC-37.8a1: the printed models command must parse with the real parser (old form `change` still parses)
        parsed = build_parser().parse_args(["models", "change", "MODEL-ID", "--model", "NEW-MODEL-NAME"])
        self.assertEqual(("models", "MODEL-ID", "NEW-MODEL-NAME"), (parsed.command, parsed.id, parsed.model))
        for needle in ('fleet_release = fleet_sub.add_parser("release-hold"',
                       'fleet_release.add_argument("--plan"', 'fleet_release.add_argument("--confirm"', 'fleet_prepare = fleet_sub.add_parser("prepare-change"'):
            self.assertIn(needle, cli)

    def test_a_viewer_who_cannot_act_sees_state_and_why_not_buttons(self) -> None:
        seen = self.scenario("""
          ALLOWED=[];
          boot(ROUTES(RQ(NONE),BODY(PREP,1)));await sleep(120);out.text=said_('fleet');out.labels=labels();
        """)
        self.assertEqual([], seen["labels"])
        self.assertIn("This device can look but cannot act", seen["text"])
        self.assertIn("forgecommand fleet prepare-change ENDPOINT --plan", seen["text"])
        self.assertIn("1 job", seen["text"])

    def test_restore_steps_show_as_a_numbered_list_for_their_endpoint_only(self) -> None:
        """R21-MODEL-RESTORE-GUIDE: the controller builds the strings; the page draws them as text, in order, under the endpoint they are for."""
        seen = self.scenario("""
          const WITH=steps=>Object.assign(RQ(NONE),{restore_guides:steps});
          const GUIDE={'local-primary':['Put the first thing back: <b>markup</b>','Then run `forgecommand model rollback --endpoint local-primary`.']};
          const items=()=>{const found=[];const walk=node=>{if(node.dataset&&node.dataset.restoreSteps){found.push(...node.children.map(c=>c.textContent));return;}(node.children||[]).forEach(walk);};walk(E('fleet'));return found;};
          ALLOWED=['fleet.prepare_change'];boot(ROUTES(WITH(GUIDE),BODY(null,0)));await sleep(120);out.text=said_('fleet');out.items=items();
          ALLOWED=['fleet.prepare_change'];boot(ROUTES(WITH({'another-endpoint':['Elsewhere']}),BODY(null,0)));await sleep(120);out.other=said_('fleet');
          ALLOWED=[];boot(ROUTES(WITH(GUIDE),BODY(null,0)));await sleep(120);out.looking=said_('fleet');
          ALLOWED=['fleet.prepare_change'];boot(ROUTES(RQ(NONE),BODY(null,0)));await sleep(120);out.none=said_('fleet');
        """)
        self.assertIn("If the model change failed: restore the previous model", seen["text"])
        self.assertEqual(2, len(seen["items"]), seen)
        self.assertIn("<b>markup</b>", seen["items"][0])
        self.assertIn("forgecommand model rollback --endpoint local-primary", seen["items"][1])
        for key in ("other", "looking", "none"):
            self.assertNotIn("restore the previous model", seen[key], key)
            self.assertNotIn("Elsewhere", seen[key], key)

    def test_a_failed_fleet_read_says_what_is_not_shown_and_why(self) -> None:
        seen = self.scenario("""
          ALLOWED=['fleet.prepare_change'];
          boot(ROUTES(RQ(NONE),()=>response(500,{message:'x'})));await sleep(120);out.text=said_('fleet');out.labels=labels();
        """)
        self.assertIn("Not shown: the Fleet could not be read.", seen["text"])
        self.assertIn("the buttons to change a model are missing, not empty", seen["text"])
        self.assertEqual([], seen["labels"])

    def test_the_status_page_uses_the_same_failed_read_words_and_no_new_intent(self) -> None:
        status = (TEMPLATES / "status.js").read_text()
        self.assertIn("Fleet.notShownWords(fleet.message)", status)
        fleet = (TEMPLATES / "fleet.js").read_text()
        self.assertEqual({"fleet.requalify", "fleet.requalify_cancel", "fleet.activate_requalified", "fleet.prepare_change", "fleet.release_hold"},
                         set(re.findall(r"'(fleet\.[a-z_]+)'", fleet)))
        self.assertNotRegex(fleet, r"fetch\(")


if __name__ == "__main__":
    unittest.main()
