"""FC-43d2b: the Admin page's "Fleet and qualification" card, which mounts the shared fleet.js.

Checked: the markup and the script order (the card follows Stored API keys; nothing else in the layout moves); the route table (the two reads Admin makes);
and, under node, the real admin.js and fleet.js against a tiny fake DOM and a fake controller: the server's reason in plain words (RETRY_FAILED and RETRY_REVOKED
among them), the button only for a viewer who may act, the exact commands where the viewer cannot act or the cause is blocking, the workstation-only confirmations,
and a failed read that says "Not shown: ... could not be read." and is retried (never an empty all-clear).
"""
from __future__ import annotations

import contextlib
import io
import json
import re
import unittest

from forgecommand import routes
from forgecommand.cli import build_parser
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node
from tests.test_request_pages import TEMPLATES, parse

# Admin's own harness, plus fleet.js run first in the same window and a stand-in for ForgeShell.allowed()
NODE = ADMIN_NODE.replace(
    "onTick:cb=>{tickers.push(cb);}",
    "allowed:intent=>ALLOWED.includes(intent),onTick:cb=>{tickers.push(cb);}",
).replace(
    "new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(process.argv[1],'utf8'))(doc,w,fetchImpl,setTimeout,clearTimeout);",
    "new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(" + json.dumps(str(TEMPLATES / "fleet.js")) + ",'utf8'))(doc,w,fetchImpl,setTimeout,clearTimeout);\n"
    "  new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(process.argv[1],'utf8'))(doc,w,fetchImpl,setTimeout,clearTimeout);",
)
assert "ALLOWED" in NODE and "fleet.js" in NODE

FLEET = r"""
let ALLOWED=[];
const ASKED='/api/v1/fleet-requalify?agent_tool=1',FLEETPATH='/api/v1/fleet?limit=50';
const ELIG=(code,eligible,reason,steps)=>({schema_version:'1.0',code:code,eligible:eligible,fleet_id:'fleet-a',manifest_digest:'a'.repeat(64),endpoints:[{endpoint_id:'local-primary',capability_id:'cap-a',cause:code}],reason:reason,steps:steps||[],digest:'b'.repeat(64)});
const RQ=(eligibility,job)=>({schema_version:'1.0',eligibility:eligibility,job:job||null});
const NONE=ELIG('NONE',false,'',[]);
const FLEETBODY={data:{activation_head:null,activation_heads:[],qualifications:[]},meta:{}};
const ROUTES=(rq,fleet)=>({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':OVERVIEW,'/api/v1/fleet-requalify?agent_tool=1':rq,'/api/v1/fleet?limit=50':fleet});
const asked=()=>log.map(c=>c.url);
"""

FAILED_WORDS = "The last qualification check of local-primary failed, so new work to it is refused. Retrying runs the full check again on the same suite and safeguards. Nothing changes until you activate a passing result; the failed record stays as evidence."
REVOKED_WORDS = "A qualification of local-primary was revoked, so new work to it is refused. Retrying runs the full check again on the same suite and safeguards. Nothing changes until you activate a passing result; the revoked record stays revoked and is not deleted."


class MarkupAndRouteTests(unittest.TestCase):
    def test_the_card_follows_stored_keys_and_nothing_else_moves(self) -> None:
        html, collector = parse("admin.html")
        cards = re.findall(r'<section id="card-([a-z-]+)"', html)
        self.assertEqual(cards.index("fleet") + 1, cards.index("models"))         # (FC-31.9b: Fleet opens the Models and tools tab, then the model connections and the stored keys)
        self.assertEqual(cards.index("models") + 1, cards.index("keys"))
        panel = html[html.index('id="apanel-models"'):html.index('id="apanel-sign-in"')]
        self.assertIn('id="card-fleet"', panel)
        self.assertEqual(1, cards.count("fleet"))
        ids = {attrs["id"] for _tag, attrs in collector.tags if attrs.get("id")}
        for needed in ("card-fleet-body", "card-fleet-summary", "card-fleet-attention", "fleet-notice", "fleet", "fleet-inactive", "fleet-help", "requalify",
                       "rq-message", "rq-sheet", "rq-sheet-title", "rq-sheet-intro", "rq-sheet-body", "rq-sheet-error", "rq-confirm", "rq-cancel"):
            self.assertIn(needed, ids, needed)
        self.assertEqual(1, len(re.findall(r'id="rq-sheet"', html)))
        self.assertLess(html.index('src="/assets/fleet.js"'), html.index('src="/assets/admin.js"'))
        self.assertGreater(html.index('src="/assets/fleet.js"'), html.index('src="/assets/sidebar.js"'))
        self.assertNotRegex(html, r"<script(?![^>]*\bsrc=)[^>]*>")
        self.assertNotRegex(html.lower(), r"\bon[a-z]+\s*=")

    def test_admin_makes_the_two_reads_and_loads_fleet_js(self) -> None:
        text = repr(routes.PAGE_READS["ADMIN"].reads)
        self.assertIn("/api/v1/fleet?limit=50", text)
        self.assertIn("/api/v1/fleet-requalify", text)
        self.assertIn("fleet.js", routes.PAGE_READS["ADMIN"].scripts)
        self.assertEqual(("status.js", "shell.js", "sidebar.js", "fleet.js"), routes.PAGE_READS["STATUS"].scripts)  # Status is unchanged

    def test_the_admin_script_adds_no_intent_no_write_and_no_workstation_names(self) -> None:
        source = (TEMPLATES / "admin.js").read_text()
        block = source[source.index("FC-43d2b: Fleet and qualification"):source.index("FC-31.6e2c (D-170)")]
        self.assertEqual({"fleet.requalify", "fleet.requalify_cancel", "fleet.activate_requalified", "fleet.retry_activation", "fleet.change_time_limits"}, set(re.findall(r"'(fleet\.[a-z_]+)'", block)))   # QTA-c adds the one raise intent, sent by the page's own confirmation sheet; P10-06 adds fleet.retry_activation
        self.assertNotRegex(block, r"method\s*:|\bsend\(|sendIntent|fetch\(")      # the card reads only; every action is fleet.js through ForgeShell.act
        for bad in ("192" + ".168.", "127.0.0.1" + ":8", "localhost"):
            self.assertNotIn(bad, block)


LIMITS = {"completion_seconds": 120, "answer_case_seconds": 180, "job_case_seconds": 240, "worker_case_seconds": 900}
DRAFT = {"completion_seconds": 240, "answer_case_seconds": 360, "job_case_seconds": 480, "worker_case_seconds": 1800}


class AdminTimeLimitsUnderNodeTests(unittest.TestCase):
    """FC-QT-ADMIN QTA-c (A2.2, A2.3, S8): the Fleet card's case time limits and the button that raises them.  Absent key, default, draft, assistant."""

    def seen(self, extra: dict, allowed: list[str]) -> dict:
        head = {"fleet_id": "fleet-a", "event_id": "ev-1", "event_type": "ACTIVATED", "manifest_digest": "a" * 64, "deployment_profile_id": "p", "recorded_at": "2026-01-01T00:00:00Z", "endpoints": [], **extra}
        body = {"data": {"activation_head": head, "activation_heads": [head], "qualifications": []}, "meta": {}}
        return run_node(self, NODE + FLEET + "(async()=>{const out={};\nALLOWED=" + json.dumps(allowed) + ";boot(ROUTES(RQ(NONE)," + json.dumps(body) + "));await sleep(150);\n"
                        "out.card=said_('fleet-limits');out.buttons=buttons(E('fleet-limits')).map(b=>b.textContent);console.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_an_absent_key_says_not_shown_and_offers_nothing(self) -> None:
        seen = self.seen({}, ["fleet.change_time_limits"])
        self.assertIn("Not shown", seen["card"])
        self.assertEqual([], seen["buttons"])

    def test_the_defaults_are_listed_in_seconds_and_minutes_and_called_the_defaults(self) -> None:
        seen = self.seen({"time_limits": LIMITS, "time_limits_source": "default", "assistant_fleet": False}, ["fleet.change_time_limits"])
        for words in ("120", "= 2 min", "900", "= 15 min", "default limits", "this Fleet has none of its own"):
            self.assertIn(words, seen["card"])
        self.assertEqual(["Change time limits"], seen["buttons"])

    def test_a_draft_fleets_own_limits_are_called_its_own(self) -> None:
        seen = self.seen({"time_limits": DRAFT, "time_limits_source": "fleet", "assistant_fleet": False}, ["fleet.change_time_limits"])
        for words in ("1800", "= 30 min", "These are this Fleet's own limits."):
            self.assertIn(words, seen["card"])
        self.assertEqual(["Change time limits"], seen["buttons"])

    def test_a_viewer_who_may_not_requalify_sees_the_limits_and_why_there_is_no_button(self) -> None:
        seen = self.seen({"time_limits": LIMITS, "time_limits_source": "default", "assistant_fleet": False}, [])
        self.assertIn("= 3 min", seen["card"])
        self.assertIn("cannot change time limits", seen["card"])
        self.assertEqual([], seen["buttons"])

    def test_an_assistant_fleet_has_no_button_and_says_the_limits_are_fixed(self) -> None:
        seen = self.seen({"time_limits": LIMITS, "time_limits_source": "default", "assistant_fleet": True}, ["fleet.change_time_limits"])
        self.assertIn("fixed for an assistant Fleet", seen["card"])
        self.assertEqual([], seen["buttons"])


class SheetWordsTests(unittest.TestCase):
    def test_the_raise_and_lowering_words_and_the_intent_are_wired(self) -> None:
        script = (TEMPLATES / "admin.js").read_text(encoding="utf-8")
        for words in ("Every recorded pass still counts: a pass under a shorter limit also passes a longer one.", "You can raise a limit, or lower it as an administrator: a lower limit may mean some models are checked again first. ",
                      "Lowering one needs an administrator. ", "HOLD_MAX_MINUTES=1440", "async function directRemote(", "Double every limit", "LIMIT_MAX=86400"):
            self.assertIn(words, script)
        from forgecommand.intents import DASHBOARD_ACTIONS
        self.assertIn("fleet.change_time_limits", DASHBOARD_ACTIONS)
        self.assertNotIn("LOWER_WORDS", script)        # QTA-d2c: the old refusal words are gone on purpose


# FC-31.9f (G3): the line for a device that cannot act names the exact workstation commands.
NO_PERMISSION_WORDS = ("because its sign-in does not carry the permission to requalify the Fleet", "forgecommand token list", "forgecommand token grant <token id> --scope fleet:requalify")


class CommandsParseTests(unittest.TestCase):
    """FC-31.9f (G5): every `forgecommand ...` command the Fleet card, its notice and the controller's steps print is a real command with real flags (parsed, never run)."""

    SOURCES = ("templates/fleet.js", "templates/admin.js", "fleet_requalify.py")
    START = re.compile(r"forgecommand ((?:[a-z][a-z0-9-]*)(?: (?:[a-z][a-z0-9-]*\.json|[a-z][a-z0-9:_-]*|--[a-z][a-z0-9-]*|\"?<[^>]*>\"?|[A-Z][A-Z0-9_-]*))*)")

    def printed(self) -> list[tuple[str, str]]:
        root = TEMPLATES.parent
        found: list[tuple[str, str]] = []
        for name in self.SOURCES:
            text = (root / name).read_text(encoding="utf-8")
            if name == "templates/admin.js":
                text = text[text.index("FC-43d2b: Fleet and qualification"):text.index("FC-31.6e2c (D-170)")]
            if name == "fleet_requalify.py":
                text = " | ".join(re.sub(r"\{[^}]*\}", "SAMPLE", span) for span in re.findall(r"`(forgecommand [^`]*)`", text))
            text = re.sub(r"'\s*\+\s*[A-Za-z_.]+\s*\+\s*'", "SAMPLE", text)
            for match in self.START.finditer(text):
                if "..." in text[match.end():match.end() + 4]:
                    continue                                   # an abbreviated command, not one to type
                found.append((name, match.group(1)))
        return found

    def parse(self, words: str) -> None:
        words = words.replace("--confirmation-type <type>", "--confirmation-type PROFILE_CHANGE")   # the one placeholder that must be one of the listed choices
        words = re.sub(r" --json\b", "", words)        # the global switch is taken out of the words before the parser sees them (cli.main)
        words = re.sub(r"\"?<[^>]*>\"?", "sample", words)
        words = re.sub(r"\b(?:ENDPOINT|MODEL-ID|NEW-MODEL-NAME|JOB_ID|SAMPLE)\b", "sample", words)
        argv = words.split()
        parser = build_parser()
        with contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
            try:
                parser.parse_args(argv)
            except SystemExit as stop:
                if stop.code == 0:
                    return                                     # "--help" prints the usage and stops, as it should
                if "--" not in words and "sample" not in words and any(said in err.getvalue() for said in ("the following arguments are required", ": this needs ", ": say what to do")):      # (HO-RUN-08 words for a missing argument)
                    return                                     # a prose mention of a command by name, whose arguments the sentence does not give
                self.fail(f"forgecommand {words} does not parse: {err.getvalue()[-300:]}")

    def test_the_commands_are_found_in_all_three_sources_and_each_parses(self) -> None:
        found = self.printed()
        self.assertEqual(set(self.SOURCES), {name for name, _ in found})
        text = " | ".join(words for _, words in found)
        for needed in ("token grant <token id> --scope fleet:requalify", "fleet status", "fleet plan-activate --fleet-id SAMPLE --confirm-id <confirmation id> --json", "qualification requalify-fleet --actor <your name> --reason \"<why>\"",
                       "fleet confirm-activation --confirmation-id <confirmation id> --confirmation-type <type> --plan activation-plan.json", "fleet release-hold SAMPLE --plan", "fleet draft", "agent-tool qualify"):
            self.assertIn(needed, text)
        for _name, words in found:
            with self.subTest(command=words):
                self.parse(words)

    def test_the_parse_check_catches_a_wrong_flag(self) -> None:
        with self.assertRaises(AssertionError):
            self.parse("fleet plan-activate --no-such-flag sample")


class AdminFleetUnderNodeTests(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        return run_node(self, NODE + FLEET + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_a_retry_cause_shows_the_servers_reason_and_the_button_only_to_a_viewer_who_may_act(self) -> None:
        for code, words in (("RETRY_FAILED", FAILED_WORDS), ("RETRY_REVOKED", REVOKED_WORDS)):
            seen = self.scenario(f"""
              ALLOWED=['fleet.requalify'];
              boot(ROUTES(RQ(ELIG('{code}',true,{json.dumps(words)})),FLEETBODY));await sleep(120);
              out.notice=said_('fleet-notice');out.buttons=buttons(E('fleet-notice')).map(b=>b.textContent);out.asked=asked();out.posts=log.filter(c=>c.method==='POST').length;
              ALLOWED=[];await tickers[0]();await sleep(60);
              out.noButtons=buttons(E('fleet-notice')).map(b=>b.textContent);out.noNotice=said_('fleet-notice');out.noHelp=said_('fleet-help');
            """)
            self.assertIn(words, seen["notice"], code)
            self.assertEqual(["Requalify and activate"], seen["buttons"], code)
            self.assertEqual(0, seen["posts"])                                         # nothing is sent by looking
            self.assertTrue(any(url == "/api/v1/fleet-requalify?agent_tool=1" for url in seen["asked"]))
            self.assertTrue(any(url == "/api/v1/fleet?limit=50" for url in seen["asked"]))
            self.assertEqual([], seen["noButtons"], code)
            self.assertIn("can look but cannot act", seen["noNotice"])
            for words in NO_PERMISSION_WORDS:
                self.assertIn(words, seen["noNotice"])
            self.assertIn("forgecommand qualification requalify-fleet --actor <your name> --reason", seen["noHelp"])
            self.assertIn("forgecommand fleet status", seen["noHelp"])
            self.assertIn("cannot start, cancel or activate", seen["noHelp"])

    def test_a_blocking_cause_gives_the_reason_the_steps_and_the_workstation_commands(self) -> None:
        seen = self.scenario("""
          ALLOWED=['fleet.requalify','fleet.requalify_cancel','fleet.activate_requalified'];
          boot(ROUTES(RQ(ELIG('IDENTITY_CHANGED',false,'A model server no longer matches the active Fleet (local-primary).',['On the workstation, record the change: `forgecommand model change --endpoint local-primary`.'])),FLEETBODY));await sleep(120);
          out.notice=said_('fleet-notice');out.buttons=buttons(E('fleet-notice')).map(b=>b.textContent);out.help=said_('fleet-help');
          out.codes=all(E('fleet-notice'),n=>n.tag==='code').map(n=>n.textContent);
        """)
        self.assertIn("no longer matches the active Fleet", seen["notice"])
        self.assertIn("forgecommand model change --endpoint local-primary", seen["notice"])
        self.assertEqual(["forgecommand model change --endpoint local-primary"], seen["codes"])     # FC-31.9g2 (r2): the marked command is code
        self.assertNotIn("`", seen["notice"])                                                          # and no backtick is shown
        self.assertEqual([], seen["buttons"])
        for command in ("forgecommand fleet status", "forgecommand qualification requalify-fleet", "forgecommand fleet plan-activate --fleet-id <fleet id>",
                        "forgecommand fleet activate --event-id <event id> --plan activation-plan.json --confirm <plan digest>", "forgecommand fleet confirm-activation --confirmation-id <confirmation id> --confirmation-type <type>"):
            self.assertIn(command, seen["help"])
        self.assertIn("LAN_HTTP_DATA_BOUNDARY", seen["help"])
        self.assertIn("PROFILE_CHANGE", seen["help"])
        self.assertIn("only at the workstation, never from this page", seen["help"])
        self.assertIn("The cause above cannot be fixed with one button", seen["help"])

    def test_nothing_to_do_is_said_only_after_a_good_read(self) -> None:
        seen = self.scenario("""
          ALLOWED=['fleet.requalify'];
          boot(ROUTES(RQ(NONE),FLEETBODY));await sleep(120);
          out.notice=said_('fleet-notice');out.fleet=said_('fleet');
        """)
        self.assertIn("nothing needs requalifying", seen["notice"])
        self.assertIn("No Fleet has been recorded yet.", seen["fleet"])

    def test_a_failed_job_with_nothing_to_requalify_says_it_failed_why_and_the_exact_retry_commands(self) -> None:
        """FC-31.9f2 (G1): a job that failed for a non-model reason (eligibility NONE) is never shown as 'nothing needed'."""
        why = "The new results are recorded, but the Fleet was not changed. Next: run `forgecommand qualification run ... --activate` on the workstation, or requalify again."
        for state, heading in (("FAILED", "The last requalification failed"), ("INTERRUPTED", "The last requalification was interrupted")):
            seen = self.scenario(f"""
              ALLOWED=['fleet.requalify'];
              const job={{job_id:'rq-1',state:'{state}',state_words:'x',active:false,fleet_id:'fleet-a',finished_at:'2026-11-17T08:00:00Z',message:{json.dumps(why)}}};
              boot(ROUTES(RQ(NONE,job),FLEETBODY));await sleep(120);
              out.notice=said_('fleet-notice');out.buttons=buttons(E('fleet-notice')).map(b=>b.textContent);out.posts=log.filter(c=>c.method==='POST').length;
              out.codes=all(E('fleet-notice'),n=>n.tag==='code').map(n=>n.textContent);
              out.open=all(E('fleet-help'),n=>n.tag==='details').map(n=>!!n.open);
            """)
            self.assertIn(heading, seen["notice"], state)
            self.assertIn("It ended at 2026-11-17T08:00:00Z.", seen["notice"])
            self.assertIn("The new results are recorded, but the Fleet was not changed.", seen["notice"])
            self.assertNotIn("No further requalification is needed", seen["notice"])
            self.assertNotIn("nothing needs requalifying", seen["notice"])
            self.assertIn("forgecommand fleet plan-activate --fleet-id fleet-a --confirm-id <confirmation id> --json > activation-plan.json", seen["codes"])
            self.assertIn('forgecommand fleet activate --event-id <event id> --plan activation-plan.json --confirm <plan digest> --actor <your name> --reason "<why>"', seen["codes"])
            self.assertIn("forgecommand qualification run ... --activate", seen["codes"])     # the controller's own next step, drawn as code
            self.assertNotIn("`", seen["notice"])
            self.assertEqual([], seen["buttons"])                                          # the controller would refuse a start: no button
            self.assertEqual(0, seen["posts"])
            self.assertEqual([True], seen["open"])

    def test_the_end_time_is_written_by_the_shell_clock_and_a_missing_or_unreadable_one_still_reads(self) -> None:
        """The notice writes the stored time as every page writes one, with the REAL clock cut from shell.js; no time gives no sentence, unreadable words stay as stored."""
        shell = json.dumps(str(TEMPLATES / "shell.js"))
        real_clock = ("process.env.TZ='UTC';\n"
                      "const realWhen=(()=>{const src=require('fs').readFileSync(" + shell + ",'utf8');const from=src.indexOf('const NO_ZONE'),to=src.indexOf('/* end FC-31.6g1 */');\n"
                      "  if(from<0||to<from)throw new Error('the display clock was not found in shell.js');return new Function('serverOffset',src.slice(from,to)+';return when;')(0);})();\n")
        harness = real_clock + NODE.replace("allowed:intent=>ALLOWED.includes(intent),", "allowed:intent=>ALLOWED.includes(intent),when:realWhen,")
        for stored, sentence in (("finished_at:'2026-11-17T07:55:59+00:00',", "It ended at 2026-11-17 7:55 AM UTC."),
                                 ("updated_at:'2026-11-17T18:30:00+00:00',", "It ended at 2026-11-17 6:30 PM UTC."),
                                 ("finished_at:'not recorded',", "It ended at not recorded."), ("", None)):
            seen = run_node(self, harness + FLEET + "(async()=>{const out={};\n"
                            f"const job={{job_id:'rq-1',state:'FAILED',state_words:'x',active:false,fleet_id:'fleet-a',{stored}message:'The check failed.'}};\n"
                            "boot(ROUTES(RQ(NONE,job),FLEETBODY));await sleep(120);out.notice=said_('fleet-notice');\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")
            self.assertIn("The last requalification failed", seen["notice"], stored)
            self.assertIn("The check failed.", seen["notice"], stored)
            if sentence is None:
                self.assertNotIn("It ended", seen["notice"])
            else:
                self.assertIn(sentence, seen["notice"], stored)

    def test_the_requalification_card_draws_backticked_words_as_code(self) -> None:
        job = {"job_id": "rq-1", "state": "FAILED", "state_words": "Failed", "active": False, "fleet_id": "fleet-a", "elapsed_seconds": 1, "message": "Next: `first command` lists them.",
               "endpoints": [{"endpoint_id": "local-primary", "state": "FAILED", "reason": "check it with `second command` <b>now</b>.", "roles": []}]}
        waiting = {**job, "state": "READY_TO_ACTIVATE", "active": True, "message": "Every role passed.", "endpoints": [],
                   "ready": {"fleet_id": "fleet-a", "plan_digest": "d" * 64, "models": [], "needs_workstation": "Run `third command` there."}}
        for sent, commands in ((job, ["first command", "second command"]), (waiting, ["third command"])):
            seen = self.scenario(f"""
              ALLOWED=['fleet.requalify'];
              boot(ROUTES(RQ(NONE,{json.dumps(sent)}),FLEETBODY));await sleep(120);
              out.card=said_('requalify');out.codes=all(E('requalify'),n=>n.tag==='code').map(n=>n.textContent);out.markup=all(E('requalify'),n=>n.tag==='b').length;
            """)
            self.assertEqual(commands, seen["codes"], sent["state"])
            self.assertNotIn("`", seen["card"])
            self.assertEqual(0, seen["markup"])                                            # a server's text is never read as markup
            if sent is job:
                self.assertIn("<b>now</b>.", seen["card"])

    def test_a_person_who_may_retry_the_activation_gets_the_button_and_the_commands_stay_collapsed(self) -> None:
        """P10-06: 'Try the activation again' only for a session that holds fleet.retry_activation; the workstation commands stay, under 'At the workstation'."""
        job = "const job={job_id:'rj-0123456789abcdef',state:'FAILED',state_words:'x',active:false,fleet_id:'fleet-a',finished_at:'2026-11-17T08:00:00Z',message:'It ended.'};"
        for allowed, labels in ((["fleet.requalify"], []), (["fleet.requalify", "fleet.retry_activation"], ["Try the activation again"])):
            seen = self.scenario(f"""
              ALLOWED={json.dumps(allowed)};{job}
              boot(ROUTES(RQ(NONE,job),FLEETBODY));await sleep(120);
              out.buttons=buttons(E('fleet-notice')).map(b=>b.textContent);out.posts=log.filter(c=>c.method==='POST').length;
              out.codes=all(E('fleet-notice'),n=>n.tag==='code').map(n=>n.textContent);
              out.summaries=all(E('fleet-notice'),n=>n.tag==='summary').map(n=>n.textContent);
            """)
            self.assertEqual(labels, seen["buttons"], allowed)
            self.assertEqual(0, seen["posts"])
            self.assertIn("forgecommand fleet plan-activate --fleet-id fleet-a --confirm-id <confirmation id> --json > activation-plan.json", seen["codes"])
            self.assertIn("At the workstation", seen["summaries"])

    def test_a_cancelled_or_declined_job_with_nothing_to_requalify_stays_nothing_needed(self) -> None:
        for state in ("CANCELED", "DECLINED", "ACTIVATED"):
            seen = self.scenario(f"""
              ALLOWED=['fleet.requalify'];
              boot(ROUTES(RQ(NONE,{{job_id:'rq-1',state:'{state}',state_words:'x',active:false,fleet_id:'fleet-a',message:'m'}}),FLEETBODY));await sleep(120);
              out.notice=said_('fleet-notice');
            """)
            self.assertIn("No further requalification is needed right now.", seen["notice"], state)

    def test_a_failed_read_says_not_shown_and_is_retried_never_an_all_clear(self) -> None:
        seen = self.scenario("""
          let down=true;
          ALLOWED=['fleet.requalify'];
          boot(ROUTES(()=>{if(down)throw new Error('down');return RQ(NONE);},()=>{if(down)return response(500,{message:'x'});return FLEETBODY;}));await sleep(120);
          out.notice=said_('fleet-notice');out.fleet=said_('fleet');out.help=said_('fleet-help');
          down=false;await tickers[0]();await sleep(80);
          out.noticeAfter=said_('fleet-notice');out.fleetAfter=said_('fleet');
        """)
        self.assertIn("Not shown: the Fleet requalification state could not be read.", seen["notice"])
        self.assertNotIn("nothing needs requalifying", seen["notice"])
        self.assertIn("Not shown: the Fleet could not be read.", seen["fleet"])
        self.assertNotIn("No Fleet has been recorded", seen["fleet"])
        self.assertIn("forgecommand fleet status", seen["help"])                       # the way round is always given
        self.assertIn("nothing needs requalifying", seen["noticeAfter"])               # the next tick read it again
        self.assertIn("No Fleet has been recorded yet.", seen["fleetAfter"])
        self.assertNotIn("Not shown", seen["fleetAfter"])


if __name__ == "__main__":
    unittest.main()
