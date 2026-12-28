"""R22-ADD-ROLES-ADMIN: the Admin page's "Add roles to a model server" card, run under node with fleet.js and a fake controller.

The preview, the confirm that carries the plan digest, an imported version offered as "Qualify version", the blocked words, an unreadable list, and the job card's words
for a job that qualifies a new version.  Who sees the card is checked with the answers a scratch controller really gives to /api/v1/session and the admin overview
(R22-ADD-ROLES-ADMIN-FIX): the session answer's action list never names an admin intent, so the card follows the admin session.  No live controller.
"""
from __future__ import annotations

import json
import re
import unittest

from forgecommand import setup_endpoint_roles as ser
from forgecommand.admin import SESSION_IDLE_SECONDS
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.test_admin_pages import run_node
from tests.test_fleet_admin_card import FLEET, NODE
from tests.test_request_pages import TEMPLATES

HEAD = {"fleet_id": "fleet-a", "event_id": "ev-1", "event_type": "ACTIVATED", "manifest_digest": "a" * 64, "deployment_profile_id": "p", "recorded_at": "2026-01-01T00:00:00Z",
        "time_limits": {"completion_seconds": 120, "answer_case_seconds": 180, "job_case_seconds": 240, "worker_case_seconds": 900}, "time_limits_source": "default",
        "assistant_fleet": False, "endpoints": [{"endpoint_id": "local-server-1", "capability_id": "cap-a", "tier": "standard", "slots": 1, "roles": ["implementation"]}]}
BODY = {"data": {"activation_head": HEAD, "activation_heads": [HEAD], "qualifications": []}, "meta": {}}
PENDING = {"readable": True, "versions": [{"fleet_id": "fleet-a-002", "manifest_digest": "d" * 64, "active_fleet_id": "fleet-a", "roles_added": {"local-server-1": ["test"]}}]}
EMPTY = {"readable": True, "versions": []}
PAGE = r"""
const intents=()=>log.filter(c=>c.url==='/api/v1/intents').map(c=>c.body);
const previews=()=>log.filter(c=>c.url.startsWith('/api/v1/admin/preview')).map(c=>decodeURIComponent(c.url));
const card=()=>said_('fleet-add-roles');
const cardButtons=()=>buttons(E('fleet-add-roles')).map(b=>b.textContent);
const tick=name=>all(E('admin-fields'),n=>n.tag==='input'&&n.type==='checkbox'&&n.value===name).forEach(n=>{n.checked=true;});
function start(versions,extra,allowed){      /* the harness's own session answer is an administrator with a live admin session; ``allowed`` holds dashboard actions only */
  ALLOWED=allowed||[];
  const routes=Object.assign(ROUTES(RQ(NONE,(extra&&extra.job)||null),__BODY__),{'/api/v1/admin/overview':Object.assign({},OVERVIEW,{roles_versions:versions})},(extra&&extra.routes)||{});
  boot(routes);
}
"""


REAL = r"""
let NOW=null;
const becomes=answers=>{NOW=answers;ALLOWED=answers.session.actions;};
function startReal(answers,job,extra){
  becomes(answers);
  boot(Object.assign(ROUTES(RQ(NONE,job||null),__BODY__),{'/api/v1/session':()=>NOW.session,'/api/v1/admin/overview':()=>NOW.status===200?NOW.overview:response(NOW.status,NOW.overview)},extra||{}));
}
const rolesButtons=()=>E('fleet-add-roles')?cardButtons():[];
const rolesCard=()=>E('fleet-add-roles')?card():'';
"""
FAILED_ROLES_JOB = {"job_id": "rj-1", "state": "FAILED", "state_words": "Failed", "active": False, "cause": "ROLES_ADDED", "fleet_id": "fleet-a-002",
                    "created_at": "2026-01-01T00:00:00Z", "elapsed_seconds": 5, "message": "local-server-1 failed the test role.", "endpoints": []}
HOW_TO_GET_THERE = ("To try again, fix the cause above, then start an admin session on the Admin page with an administrator account. "
                    'Qualify version fleet-a-002 is under "Add roles to a model server".')
LONG_ROLES = ["implementation", "test", "documentation", "refactor", "bounded_repair", "verification", "planner", "reviewer", "approval_recommender", "answer", "vision"]


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class AddRolesCardWithRealSessionAnswers(AdminWorld):
    """The session answer and the overview come from a scratch controller, unchanged except that the overview gets one imported version (this controller has no Fleet).
    The Fleet and requalification reads are stand-ins.  The stand-in for ForgeShell.allowed() lists exactly the real answer's ``actions``."""

    def answers(self, device: str) -> dict:
        status, _headers, session = self.get("/api/v1/session", self.people[device])
        self.assertEqual(200, status, session)
        self.assertEqual([], [name for name in session["actions"] if name.startswith("admin.")])
        status, overview = self.overview(device)
        if status == 200:
            overview = {**overview, "roles_versions": PENDING}
        return {"session": session, "status": status, "overview": overview}

    def live(self) -> dict:
        self.assertEqual(200, self.start_session()[0])
        found = self.answers("alex-phone")
        self.assertEqual((200, True), (found["status"], found["session"]["admin_page"]["session"]["active"]))
        return found

    def expired(self) -> dict:
        self.mono.now += SESSION_IDLE_SECONDS
        found = self.answers("alex-phone")
        self.assertEqual(403, found["status"])
        return found

    def scenario(self, body: str, **values) -> dict:
        page = (PAGE + REAL).replace("__BODY__", json.dumps(BODY))
        for name, value in values.items():
            body = body.replace("__" + name.upper() + "__", json.dumps(value))
        return run_node(self, NODE + FLEET + page + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_an_administrator_with_a_live_session_gets_the_card_and_both_buttons(self) -> None:
        seen = self.scenario("startReal(__LIVE__);await sleep(150);out.card=rolesCard();out.buttons=rolesButtons();", live=self.live())
        self.assertEqual(["Qualify version fleet-a-002", "Add roles"], seen["buttons"])
        self.assertIn("Fleet fleet-a-002 is imported and not active.", seen["card"])

    def test_a_card_that_throws_does_not_stop_the_cards_after_it(self) -> None:
        """RC-ADMIN-FIX: the Settings card is drawn before the Add roles card; when it throws, the page logs it and draws the rest."""
        live = self.live()
        live["overview"] = {**live["overview"], "settings": {"readable": True, "settings": "not a list"}}
        seen = self.scenario("""
          const logged=[];console.error=(...words)=>logged.push(String(words[0]));
          startReal(__LIVE__);await sleep(150);out.buttons=rolesButtons();out.logged=logged;
        """, live=live)
        self.assertEqual(["Qualify version fleet-a-002", "Add roles"], seen["buttons"])
        self.assertIn("Admin page: renderSettings could not draw its card.", seen["logged"])

    def test_an_operator_does_not_get_the_card(self) -> None:
        operator = self.answers("team-phone")
        self.assertEqual((403, False), (operator["status"], operator["session"]["admin_page"]["available"]))
        seen = self.scenario("startReal(__WHO__);await sleep(150);await tickers[0]();await sleep(60);out.card=rolesCard();out.buttons=rolesButtons();out.hidden=E('admin-sections').hidden;", who=operator)
        self.assertEqual(("", [], True), (seen["card"], seen["buttons"], seen["hidden"]))

    def test_an_administrator_whose_session_expired_does_not_get_the_card(self) -> None:
        self.live()
        seen = self.scenario("startReal(__WHO__);await sleep(150);await tickers[0]();await sleep(60);out.card=rolesCard();out.buttons=rolesButtons();out.hidden=E('admin-sections').hidden;", who=self.expired())
        self.assertEqual(("", [], True), (seen["card"], seen["buttons"], seen["hidden"]))

    def test_the_card_comes_with_the_session_and_goes_when_it_expires_on_an_open_page(self) -> None:
        before = self.answers("alex-phone")
        live = self.live()
        seen = self.scenario("""
          startReal(__BEFORE__);await sleep(150);out.before=rolesButtons();
          becomes(__LIVE__);E('refresh').click();await sleep(150);out.live=rolesButtons();out.shown=!E('admin-sections').hidden;
          becomes(__EXPIRED__);await tickers[0]();await sleep(60);out.hidden=E('admin-sections').hidden;
          await tickers[0]();await sleep(40);await tickers[0]();await sleep(40);out.after=rolesButtons();out.card=rolesCard();
        """, before=before, live=live, expired=self.expired())
        self.assertEqual([], seen["before"])
        self.assertEqual((["Qualify version fleet-a-002", "Add roles"], True), (seen["live"], seen["shown"]))
        self.assertTrue(seen["hidden"])
        self.assertEqual(([], ""), (seen["after"], seen["card"]))

    def test_the_failed_roles_notice_points_at_the_button_only_while_it_is_drawn(self) -> None:
        live = self.live()
        seen = self.scenario("""
          startReal(__LIVE__,__JOB__);await sleep(150);out.live=said_('fleet-notice');
          becomes(__EXPIRED__);await tickers[0]();await sleep(60);out.expired=said_('fleet-notice');
        """, live=live, job=FAILED_ROLES_JOB, expired=self.expired())
        self.assertIn('then select Qualify version fleet-a-002 under "Add roles to a model server".', seen["live"])
        self.assertIn("Fleet fleet-a-002 is still imported and not active, and the active Fleet did not change.", seen["expired"])
        self.assertIn(HOW_TO_GET_THERE, seen["expired"])
        self.assertNotIn("select Qualify version", seen["expired"])

    def test_emergency_mode_draws_no_card_and_its_notice_says_how_to_get_there(self) -> None:
        live = self.live()
        seen = self.scenario("""
          stores['forgecommand.emergency']='held-by-this-tab';
          startReal(__LIVE__,__JOB__);ALLOWED=[];await sleep(150);out.card=rolesCard();out.buttons=rolesButtons();out.notice=said_('fleet-notice');
        """, live=live, job=FAILED_ROLES_JOB)
        self.assertEqual(("", []), (seen["card"], seen["buttons"]))
        self.assertIn("the active Fleet did not change", seen["notice"])
        self.assertIn(HOW_TO_GET_THERE, seen["notice"])

    def test_the_model_server_list_names_servers_and_the_roles_of_the_chosen_one_are_written_under_it(self) -> None:
        endpoints = [{**HEAD["endpoints"][0], "endpoint_id": "local-server-1", "roles": LONG_ROLES},
                     {**HEAD["endpoints"][0], "endpoint_id": "cloud-agent-1", "capability_id": "cap-b", "roles": []}]
        head = {**HEAD, "endpoints": endpoints}
        body = {"data": {"activation_head": head, "activation_heads": [head], "qualifications": []}, "meta": {}}
        seen = self.scenario("""
          startReal(__LIVE__,null,{'/api/v1/fleet?limit=50':__FLEETS__});await sleep(150);
          buttons(E('fleet-add-roles')).find(b=>b.textContent==='Add roles').click();await sleep(30);
          const server=field('admin-field-server'),hint=()=>field('admin-field-server-hint');
          out.options=server.children.map(n=>n.textContent);
          out.first=hint()?hint().textContent:null;out.described=server.attributes?server.attributes['aria-describedby']:null;
          server.value='cloud-agent-1';trigger(server,'change');out.second=hint()?hint().textContent:null;
        """, live=self.live(), fleets=body)
        self.assertEqual(["local-server-1", "cloud-agent-1"], seen["options"])
        self.assertEqual("Roles it has now: " + ", ".join(LONG_ROLES) + ".", seen["first"])
        self.assertEqual("It has no roles now.", seen["second"])


class AddRolesCardUnderNode(unittest.TestCase):
    def scenario(self, body: str) -> dict:
        page = PAGE.replace("__BODY__", json.dumps(BODY))
        return run_node(self, NODE + FLEET + page + "(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "admin.js")

    def test_the_preview_shows_the_plan_and_the_confirm_sends_its_digest(self) -> None:
        seen = self.scenario("""
          const shown=PREVIEW('Add roles to local-server-1',['Model server: local-server-1','Roles added: test','Roles kept: implementation','New Fleet version: fleet-a-001 (a new version of fleet-a)',
            'The new Fleet version is qualified as a whole.','New work is paused while the servers are checked, then the page asks before activating.'],{confirm_label:'Add the roles and qualify',plan_digest:'c'.repeat(64)});
          start({readable:true,versions:[]},{routes:{'/api/v1/admin/preview':shown,
            '/api/v1/intents':{outcome:'SUCCEEDED',result:{fleet_id:'fleet-a-001',words:'Added test to local-server-1 and imported Fleet fleet-a-001. Its qualification has started; the page asks before activating it.'}}}});
          await sleep(150);
          out.buttons=cardButtons();out.card=card();
          buttons(E('fleet-add-roles')).find(b=>b.textContent==='Add roles').click();await sleep(30);
          field('admin-field-server').value='local-server-1';tick('test');
          E('admin-review').click();await sleep(80);
          out.body=said_('admin-sheet-body');out.confirm=said_('admin-confirm');out.previews=previews();
          E('admin-confirm').click();await sleep(150);
          out.sent=intents();out.said=said_('admin-message');
        """)
        self.assertEqual(["Add roles"], seen["buttons"])
        self.assertIn("The whole new version is qualified", seen["card"])
        for words in ("Model server: local-server-1", "Roles added: test", "Roles kept: implementation", "New Fleet version: fleet-a-001", "qualified as a whole"):
            self.assertIn(words, seen["body"])
        self.assertEqual("Add the roles and qualify", seen["confirm"])
        self.assertTrue(any("admin.endpoints.add_roles" in url and "local-server-1" in url for url in seen["previews"]), seen["previews"])
        (sent,) = seen["sent"]
        self.assertEqual(("admin.endpoints.add_roles", "local-server-1"), (sent["intent_type"], sent["target"]))
        self.assertEqual({"roles": ["test"], "plan_digest": "c" * 64}, sent["params"])
        self.assertIn("Its qualification has started", seen["said"])

    def test_an_imported_version_is_offered_as_qualify_version_and_nothing_adds_roles_on_its_own(self) -> None:
        seen = self.scenario("""
          start(__PENDING__,{routes:{'/api/v1/admin/preview':PREVIEW('Qualify Fleet version fleet-a-002',['Roles added: local-server-1: test'],{confirm_label:'Qualify this version',plan_digest:'e'.repeat(64)}),
            '/api/v1/intents':{outcome:'SUCCEEDED',result:{fleet_id:'fleet-a-002',words:'The qualification of Fleet fleet-a-002 has started; the page asks before activating it.'}}}});
          await sleep(150);
          out.card=card();out.buttons=cardButtons();out.before=intents().length;
          buttons(E('fleet-add-roles')).find(b=>b.textContent==='Qualify version fleet-a-002').click();await sleep(30);
          E('admin-review').click();await sleep(80);
          E('admin-confirm').click();await sleep(150);
          out.sent=intents();
        """.replace("__PENDING__", json.dumps(PENDING)))
        self.assertIn("Fleet fleet-a-002 is imported and not active. It adds local-server-1: test.", seen["card"])
        self.assertEqual(["Qualify version fleet-a-002", "Add roles"], seen["buttons"])
        self.assertEqual(0, seen["before"])                                             # drawing the card sends nothing
        (sent,) = seen["sent"]
        self.assertEqual(("admin.fleet.qualify_version", "fleet-a-002", {"plan_digest": "e" * 64}), (sent["intent_type"], sent["target"], sent["params"]))

    def test_blocked_words_are_shown_and_the_confirm_stays_off(self) -> None:
        words = ("Fleet fleet-a-002 is already imported and not active, and it adds these same roles to the active Fleet. Nothing was changed. "
                 "Next: start its qualification with Qualify version fleet-a-002 on the Admin page.")
        seen = self.scenario("""
          start({readable:true,versions:[]},{routes:{'/api/v1/admin/preview':PREVIEW('Add roles to local-server-1',[],{blocked:__WORDS__})}});
          await sleep(150);
          buttons(E('fleet-add-roles')).find(b=>b.textContent==='Add roles').click();await sleep(30);
          field('admin-field-server').value='local-server-1';tick('test');
          E('admin-review').click();await sleep(80);
          out.body=said_('admin-sheet-body');out.disabled=E('admin-confirm').disabled;
        """.replace("__WORDS__", json.dumps(words)))
        self.assertIn("This cannot be done: " + words, seen["body"])
        self.assertTrue(seen["disabled"])

    def test_a_stale_plan_shows_the_refusal_that_asks_for_a_new_preview(self) -> None:
        refusal = "That digest is not this command's digest. Nothing was changed. The configuration, the active Fleet, the roles or something that was checked is not what the plan described. Next: make a new preview and read it again."
        seen = self.scenario("""
          start({readable:true,versions:[]},{routes:{'/api/v1/admin/preview':PREVIEW('Add roles to local-server-1',['Roles added: test'],{plan_digest:'c'.repeat(64)}),
            '/api/v1/intents':{outcome:'FAILED',error:{message:__WORDS__,type:'AdminError'}}}});
          await sleep(150);
          buttons(E('fleet-add-roles')).find(b=>b.textContent==='Add roles').click();await sleep(30);
          field('admin-field-server').value='local-server-1';tick('test');
          E('admin-review').click();await sleep(80);
          E('admin-confirm').click();await sleep(150);
          out.error=said_('admin-sheet-error');out.open=!E('admin-sheet').hidden;
        """.replace("__WORDS__", json.dumps(refusal)))
        self.assertIn("make a new preview", seen["error"])
        self.assertTrue(seen["open"])

    def test_an_unreadable_list_of_imported_versions_offers_none(self) -> None:
        unread = self.scenario("start({readable:false,versions:[],problem:'x'});await sleep(150);out.card=card();out.buttons=cardButtons();")
        self.assertIn("the imported Fleet versions were not read", unread["card"])
        self.assertEqual(["Add roles"], unread["buttons"])

    def test_an_imported_version_whose_qualification_failed_says_it_stopped_and_points_at_the_failure(self) -> None:
        failed = {"job_id": "rj-1", "state": "FAILED", "state_words": "Failed", "active": False, "cause": "ROLES_ADDED", "fleet_id": "fleet-a-002",
                  "created_at": "2026-01-01T00:00:00Z", "elapsed_seconds": 5, "message": "local-server-1 failed the test role.", "endpoints": []}
        seen = self.scenario("start(__V__,{job:__JOB__});await sleep(150);out.card=card();out.notice=said_('fleet-notice');".replace("__V__", json.dumps(PENDING)).replace("__JOB__", json.dumps(failed)))
        self.assertIn("It adds local-server-1: test. Its qualification stopped; see the failure above.", seen["card"])
        self.assertNotIn("has not finished", seen["card"])
        self.assertIn("The qualification of Fleet fleet-a-002 failed", seen["notice"])      # the failure the card points at is drawn above it

    def test_an_imported_version_whose_qualification_was_interrupted_says_it_stopped_and_points_at_the_notice(self) -> None:
        interrupted = {"job_id": "rj-1", "state": "INTERRUPTED", "state_words": "Interrupted", "active": False, "cause": "ROLES_ADDED", "fleet_id": "fleet-a-002",
                       "created_at": "2026-01-01T00:00:00Z", "elapsed_seconds": 5, "message": "Interrupted.", "endpoints": []}
        seen = self.scenario("start(__V__,{job:__JOB__});await sleep(150);out.card=card();".replace("__V__", json.dumps(PENDING)).replace("__JOB__", json.dumps(interrupted)))
        self.assertIn("It adds local-server-1: test. Its qualification stopped; see the failure above.", seen["card"])
        self.assertNotIn("has not finished", seen["card"])

    def test_an_imported_version_with_no_failed_job_still_says_its_qualification_has_not_finished(self) -> None:
        job = {"job_id": "rj-1", "state": "REQUALIFYING", "state_words": "Requalifying the models", "active": True, "cause": "ROLES_ADDED", "fleet_id": "fleet-a-002",
               "created_at": "2026-01-01T00:00:00Z", "elapsed_seconds": 5, "message": "Checking.", "endpoints": []}
        other = {**job, "state": "FAILED", "active": False, "fleet_id": "fleet-a-009", "message": "Another version failed."}
        for extra in ("", "{job:%s}" % json.dumps(job), "{job:%s}" % json.dumps(other)):
            with self.subTest(extra=extra):
                seen = self.scenario("start(%s%s);await sleep(150);out.card=card();" % (json.dumps(PENDING), "," + extra if extra else ""))
                self.assertIn("It adds local-server-1: test. Its qualification has not finished.", seen["card"])
                self.assertNotIn("see the failure above", seen["card"])

    def test_page_text_is_drawn_as_text(self) -> None:
        hostile = {"readable": True, "versions": [{"fleet_id": "fleet-a-002", "roles_added": {"<img src=x onerror=alert(1)>": ["test"]}}]}
        seen = self.scenario("start(__V__);await sleep(150);out.card=card();out.html=all(E('fleet-add-roles'),n=>n.tag==='img').length;".replace("__V__", json.dumps(hostile)))
        self.assertIn("<img src=x onerror=alert(1)>: test", seen["card"])
        self.assertEqual(0, seen["html"])

    def test_a_job_that_qualifies_a_new_version_is_named_so_and_its_failure_points_at_qualify_version(self) -> None:
        job = {"job_id": "rj-1", "state": "REQUALIFYING", "state_words": "Requalifying the models", "active": True, "cause": "ROLES_ADDED", "fleet_id": "fleet-a-002",
               "created_at": "2026-01-01T00:00:00Z", "elapsed_seconds": 5, "message": "Checking.", "endpoints": []}
        running = self.scenario("start({readable:true,versions:[]},{job:__JOB__},['fleet.requalify_cancel']);await sleep(150);out.card=said_('requalify');".replace("__JOB__", json.dumps(job)))
        self.assertIn("Qualify the new Fleet version fleet-a-002", running["card"])
        self.assertNotIn("Requalify the Fleet", running["card"])
        failed = {**job, "state": "FAILED", "state_words": "Failed", "active": False, "message": "local-server-1 failed the test role."}
        ended = self.scenario("start({readable:true,versions:[]},{job:__JOB__},['fleet.retry_activation']);await sleep(150);out.notice=said_('fleet-notice');".replace("__JOB__", json.dumps(failed)))
        self.assertIn("The qualification of Fleet fleet-a-002 failed", ended["notice"])
        self.assertIn("select Qualify version fleet-a-002", ended["notice"])
        self.assertNotIn("Try the activation again", ended["notice"])


class RoleListTests(unittest.TestCase):
    def test_the_page_lists_the_controllers_known_roles_in_its_order(self) -> None:
        script = (TEMPLATES / "admin.js").read_text(encoding="utf-8")
        found = re.search(r"const ADD_ROLE_NAMES=(\[[^\]]*\]);", script)
        self.assertIsNotNone(found)
        self.assertEqual(list(ser.KNOWN_ROLES), json.loads(found.group(1).replace("'", '"')))


if __name__ == "__main__":
    unittest.main()
