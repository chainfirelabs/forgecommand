"""The Skills page offers only the changes the controller would accept from the reader (D-052, D-086).

Each case draws the real page script (with the shared shell script) from the controller's own registry read for one principal, and compares every button, form and choice it offers with what
``_registry_refusal`` (and, for adding a skill from a file, the upload route's own rule) says to the same principal.  Two things are put into the reads so that every button can appear: script
approvals, and one ready offer for each skill the reader sees (the rights of enabling are judged from the stored skill, as for any change of it)."""
from __future__ import annotations

import dataclasses
import json
import shutil
import subprocess
import unittest

from forgecommand.intents import IntentError, IntentForbidden, Principal, local_principal
from forgecommand.settings_store import SKILLS_REGISTRY, SettingsStore
from forgecommand.skill_store import SkillStore
from tests import fast_fixtures
from tests.account_world import SharingWorld
from tests.intent_world import REPOSITORY
from tests.test_registry_rights import RightsWorld
from tests.test_request_pages import FAKE_DOM, TEMPLATES
from tests.test_settings_cli import SECOND
from tests.test_step_up import documented_examples


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


DEVICE_WORDS = "This device is read-only, so nothing here can be changed from it. Use a full device of your account."
EDIT_WORDS = f"You can see this but not change it. Changing it needs the edit level on {REPOSITORY}, or an administrator."
SKILL_SESSION = "To change this skill, start an admin session on the Admin page, then select Refresh."
CONNECTION_SESSION = "To change this connection, start an admin session on the Admin page, then select Refresh."
OFFER_EDIT = f"Enabling it needs the edit level on {REPOSITORY}, or an administrator."
OFFER_SESSION = "To enable this skill here, start an admin session on the Admin page, then select Refresh."
STARTER_SESSION = "To turn this on, start an admin session on the Admin page, then select Refresh."
REVOKE_EDIT = f"Revoking it needs the edit level on {REPOSITORY}, or an administrator."
REVOKE_SESSION = "To revoke this approval, start an admin session on the Admin page, then select Refresh."
APPROVE_LEFT_OUT = "The list below leaves out skills limited to a project you cannot edit. To approve a script of one, ask for the edit level on its project, or ask an administrator."
APPROVE_NONE = "To approve a script of a skill listed here, ask for the edit level on its project, or ask an administrator."
ADD_EDIT = "A project you cannot edit is not in the list. To add a skill for it, ask for the edit level on it, or ask an administrator."
ADD_SESSION = "To add a skill for a project that is not in the list, start an admin session on the Admin page, then select Refresh."

PAGE = FAKE_DOM + r"""
Node_.prototype.removeAttribute=function(k){delete this.attrs[k];};      /* (the shared shell script, loaded first, uses it) */
store['forgecommand.token']='fcs1.0123456789abcdef.'+'ab'.repeat(32);
const given=JSON.parse(process.argv[3]);
function reply(status,body){return {status,ok:status>=200&&status<300,headers:{get:()=>null},json:async()=>body};}
const routes={'/api/v1/skills/registry':()=>given.registry?reply(200,given.registry):reply(403,{error:'forbidden',message:'no'}),'/api/v1/skills/offers':()=>reply(200,given.offers),
  '/api/v1/repositories':()=>reply(200,{data:given.repositories.map(id=>({repository_id:id}))}),'/api/v1/keys/names':()=>reply(200,{keys:[]}),'/api/v1/account':()=>reply(200,{password:{set:true},authenticator:'none'}),
  '/api/v1/health-summary':()=>reply(200,{data:{level:'ok',state:'HEALTHY',headline:'Everything is healthy.',switches:{paused:false,workers_drain:false,emergency_stop:false},rows:[]},meta:{}}),
  '/api/v1/session':()=>reply(200,{principal_id:'p',scopes:['read'],actions:[],admin_page:{available:false}})};
const fetchImpl=async url=>{const key=Object.keys(routes).find(k=>url.startsWith(k));return key?routes[key]():reply(404,{});};
const theStorage={getItem:k=>store[k]??null,setItem:(k,v)=>{store[k]=v;},removeItem:()=>{}};
const theWindow={sessionStorage:theStorage,localStorage:theStorage,crypto:{getRandomValues:a=>a},location:{pathname:'/skills',replace:()=>{}}};
const quiet={log:()=>{},warn:()=>{},error:()=>{}};
doc.getElementById('add-form').reset=()=>{};
[process.argv[2],process.argv[1]].forEach(file=>new Function('document','window','fetch','setTimeout','clearTimeout','console',fs.readFileSync(file,'utf8'))(doc,theWindow,fetchImpl,setTimeout,clearTimeout,quiet));
const WANTED=['Enable','Disable','Remove','Revoke','Turn on'];
function items(id){const out={};doc.getElementById(id).children.filter(n=>String(n.className).split(' ').includes('item')).forEach(item=>{
  out[all(item,n=>n.tag==='h3')[0].textContent]={buttons:all(item,n=>n.tag==='button'&&WANTED.includes(n.textContent)).map(n=>n.textContent),text:item.textContent};});return out;}
const options=id=>all(doc.getElementById(id),n=>n.tag==='option').map(n=>n.value);
(async()=>{
  await sleep(120);
  const out={denied:doc.getElementById('denied-panel').hidden===false&&given.registry===null,sections:{},forms:{}};
  ['offers','skills','approvals','connections-list'].forEach(id=>{out[id]=items(id);out.sections[id]=doc.getElementById(id).textContent;});
  ['approve-form','connection-form','add-open'].forEach(id=>{out.forms[id]=given.registry!==null&&!doc.getElementById(id).hidden;});
  out.approvable=out.forms['approve-form']?options('approve-skill'):[];
  out.scopes=[];out.addText='';
  if(out.forms['add-open']){doc.getElementById('add-open').click();out.scopes=options('add-scope');out.addText=doc.getElementById('add-form').textContent;}
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


def draw(case: unittest.TestCase, registry: dict | None, offers: dict | None, repositories: list) -> dict:
    node = shutil.which("node")
    if node is None:
        case.skipTest("node is not installed")
    given = json.dumps({"registry": registry, "offers": offers or {"offers": [], "words": None}, "repositories": repositories})
    done = subprocess.run([node, "-e", PAGE, str(TEMPLATES / "skills.js"), str(TEMPLATES / "shell.js"), given], capture_output=True, text=True, timeout=90)
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


def approval(number: int, skill: str) -> dict:
    return {"id": f"{number:016x}", "skill": skill, "asset": "scripts/summarize.py", "status": "active", "arguments": ["{path}"], "approved_by": "ac-0123456789abcdef"}


class OffersWorld(RightsWorld):
    def setUp(self) -> None:
        super().setUp()
        self.people["team-reader"], _ = self.token_principal("team-reader", "human", "read")
        self.accounts.attach("team-reader", "team-reviewer", actor="test")

    # ---- what the page shows, and what the controller says, for one principal
    def reads(self, principal: Principal) -> tuple[dict | None, dict | None, list]:
        try:
            registry = self.service.skills_registry(principal)
        except IntentForbidden:
            return None, None, []
        viewer = self.viewer_of(principal)
        names = [str(row[0]) for row in self.db.query("SELECT repository_id FROM repositories ORDER BY repository_id") if viewer.can_read(str(row[0]), None)]
        skills = [row["id"] for row in registry["skills"]]
        if viewer.admin or principal.auth_method in {"local", "socket"}:
            skills.append("gone-skill")          # (an approval whose skill is no longer registered: the controller shows it to an administrator)
        registry["command_approvals"] = [approval(number, skill) for number, skill in enumerate(skills, 1)]
        ready = [{"kind": "agent-created", "id": row["id"], "name": "offer " + row["id"], "scope": row["scope"], "status": "registered", "installation_wide": row["scope"] == "deployment", "package": "0",
                  "validation": {"state": "passed", "checks": []}, "evidence": {"state": "passing", "runs": []}, "can_enable": True, "words": "A current fixture run passed."} for row in registry["skills"]]
        real = self.service.skill_offers(principal)
        return registry, {"offers": ready + [row for row in real["offers"] if row["kind"] == "starter"], "words": real["words"]}, names

    def viewer_of(self, principal: Principal):
        return self.service.viewer(principal)

    def page(self, principal: Principal) -> tuple[dict, dict | None, dict | None, list]:
        registry, offers, names = self.reads(principal)
        return draw(self, registry, offers, names), registry, offers, names

    def may(self, principal: Principal, intent: str, target: str, params: dict) -> bool:
        """The registry's rule, and the intent's scope, which the preview and the send ask for first (a read-only device holds none)."""
        return self.service.specs[intent].scope in principal.scopes and self.refusal(principal, intent, target, {"based_on": 0, **params}) is None

    def upload_words(self, principal: Principal) -> str | None:
        """What the upload route says to this principal about a skill file before it reads one: ``None`` when it would take it, else its refusal."""
        try:
            ticket, _account = self.service.require_stage(principal, "skills.add", 10)
        except IntentError as exc:
            return str(exc)
        self.service.uploads().release(ticket)
        return None

    def allowed(self, principal: Principal, registry: dict, offers: dict, names: list) -> dict:
        """For everything the page can offer, what the controller says to this principal."""
        out: dict = {"skills": {}, "connections-list": {}, "approvals": {}, "offers": {}}
        for group, section, prefix in (("skills", "skills", "skills"), ("connections", "connections-list", "mcp")):
            for row in registry[group]:
                on = row["status"] == "enabled"
                labels = []
                if self.may(principal, f"{prefix}.change", row["id"], {"status": "disabled" if on else "enabled"}):
                    labels.append("Disable" if on else "Enable")
                if self.may(principal, f"{prefix}.remove", row["id"], {}):
                    labels.append("Remove")
                out[section][row["name"]] = labels
        for row in registry["command_approvals"]:
            out["approvals"][f"{row['skill']}: {row['asset']}"] = ["Revoke"] if self.may(principal, "skills.revoke_command", row["skill"], {"approval": row["id"]}) else []
        for row in offers["offers"]:
            if row["kind"] == "starter":
                out["offers"][row["name"]] = ["Turn on"] if self.may(principal, "skills.add_starter", row["id"], {"target": "deployment"}) else []
            else:
                out["offers"][row["name"]] = ["Enable"] if self.may(principal, "skills.change", row["id"], {"status": "enabled"}) else []
        out["approvable"] = [row["id"] for row in registry["skills"] if self.may(principal, "skills.approve_command", row["id"], {"asset": "scripts/summarize.py", "arguments": [["{path}"]]})]
        scopes = []
        if self.upload_words(principal) is None:
            for scope in ["deployment", *("project:" + name for name in names)]:
                if self.may(principal, "skills.add", "new-skill", {"name": "New", "digest": "a" * 64, "provenance": {"kind": "imported-file", "ref": "x"}, "scope": scope}):
                    scopes.append(scope)
        out["scopes"] = scopes
        out["connection-form"] = self.may(principal, "mcp.add", "new-tools", {"name": "New", "kind": "external-http", "url": "https://tools.example.test/mcp", "scope": "deployment"})
        return out

    @staticmethod
    def offered(page: dict) -> dict:
        out = {section: {name: row["buttons"] for name, row in page[section].items()} for section in ("skills", "connections-list", "approvals", "offers")}
        out["approvable"] = page["approvable"]
        out["scopes"] = page["scopes"]
        out["connection-form"] = page["forms"]["connection-form"]
        return out

    def matches(self, principal: Principal) -> dict:
        page, registry, offers, names = self.page(principal)
        self.assertIsNotNone(registry)
        self.assertEqual(self.allowed(principal, registry, offers, names), self.offered(page))
        return page

    def signed_in(self, device: str) -> Principal:
        """The same device as a person signed in with a password (only such a sign-in may upload a file)."""
        return dataclasses.replace(self.principal(device), via="session")


class OffersAgainstTheControllerTests(OffersWorld):
    def test_an_operator_with_the_edit_level_is_offered_what_the_controller_allows(self) -> None:
        self.operator_level("edit")
        for principal in (self.principal("team-phone"), self.signed_in("team-phone")):
            page = self.matches(principal)
            self.assertEqual(["Enable", "Remove"], page["skills"]["Proj"]["buttons"])
            self.assertEqual(["Enable", "Remove"], page["connections-list"]["Keyed"]["buttons"])
        self.assertIn(f"project:{REPOSITORY}", page["scopes"])

    def test_an_operator_who_can_only_read_a_project_gets_no_button_on_its_items_and_is_told_the_level(self) -> None:
        self.operator_level("read")
        page = self.matches(self.signed_in("team-phone"))
        for section, name in (("skills", "Proj"), ("connections-list", "Proj"), ("connections-list", "Keyed")):
            self.assertEqual([], page[section][name]["buttons"], (section, name))
            self.assertIn(EDIT_WORDS, page[section][name]["text"])
        self.assertEqual(["Enable", "Remove"], page["skills"]["Dep"]["buttons"])
        self.assertNotIn(EDIT_WORDS, page["skills"]["Dep"]["text"])
        self.assertIn(OFFER_EDIT, page["offers"]["offer proj-skill"]["text"])
        self.assertIn(REVOKE_EDIT, page["approvals"]["proj-skill: scripts/summarize.py"]["text"])
        self.assertIn(APPROVE_LEFT_OUT, page["sections"]["approvals"])
        self.assertIn(ADD_EDIT, page["addText"])

    def test_an_operator_with_nothing_on_a_project_is_offered_what_the_controller_allows(self) -> None:
        self.operator_level(None)
        page = self.matches(self.signed_in("team-phone"))
        self.assertNotIn("Proj", page["skills"])          # (an unreadable project is not named)

    def test_a_token_that_is_not_a_password_sign_in_is_offered_no_upload_and_told_why_in_the_controllers_words(self) -> None:
        self.operator_level("edit")
        principal = self.principal("team-phone")
        page = self.matches(principal)
        self.assertFalse(page["forms"]["add-open"])
        self.assertIn(self.upload_words(principal), page["sections"]["skills"])

    def test_an_administrator_without_a_session_gets_no_button_the_controller_would_refuse_and_is_told_to_start_one(self) -> None:
        page = self.matches(self.signed_in("alex-phone"))
        for section, name, words in (("skills", "Proj", SKILL_SESSION), ("skills", "Other", SKILL_SESSION), ("connections-list", "Proj", CONNECTION_SESSION),
                                     ("offers", "offer proj-skill", OFFER_SESSION), ("approvals", "gone-skill: scripts/summarize.py", REVOKE_SESSION)):
            self.assertEqual([], page[section][name]["buttons"], (section, name))
            self.assertIn(words, page[section][name]["text"])
        starters = [row for name, row in page["offers"].items() if not name.startswith("offer ")]
        self.assertTrue(starters)
        for row in starters:
            self.assertEqual([], row["buttons"])
            self.assertIn(STARTER_SESSION, row["text"])
        self.assertEqual(["Enable", "Remove"], page["connections-list"]["Keyed"]["buttons"])          # (a stored key: any operator's, D-086)
        self.assertEqual(["deployment"], page["scopes"])
        self.assertIn(ADD_SESSION, page["addText"])
        self.assertNotIn(APPROVE_LEFT_OUT, page["sections"]["approvals"])

    def test_an_administrator_with_a_session_is_offered_everything(self) -> None:
        self.assertEqual(200, self.start_session()[0])
        page = self.matches(self.signed_in("alex-phone"))
        self.assertEqual(["Enable", "Remove"], page["skills"]["Proj"]["buttons"])
        self.assertEqual(["Revoke"], page["approvals"]["gone-skill: scripts/summarize.py"]["buttons"])
        self.assertIn(f"project:{SECOND}", page["scopes"])
        self.assertNotIn("start an admin session", page["sections"]["skills"] + page["sections"]["offers"] + page["addText"])

    def test_an_administrator_with_its_own_edit_on_a_project_is_offered_what_the_controller_allows(self) -> None:
        """No expectation is written here on purpose: the controller's answer for an administrator's own edit is the rule, and the page must follow whatever it is."""
        self.accounts.grant(REPOSITORY, "Alex", "edit", actor="test")
        self.matches(self.signed_in("alex-phone"))

    def test_a_read_only_device_of_an_operator_or_an_administrator_is_offered_nothing_and_told_the_device_is_the_obstacle(self) -> None:
        self.operator_level("edit")
        for device in ("alex-reader", "team-reader"):
            with self.subTest(device):
                self.assertEqual(403, self.preview(device, "skills.change", "proj-skill", {"based_on": self.version(), "status": "enabled"})[0])
                page = self.matches(self.principal(device))
                self.assertEqual({"approve-form": False, "connection-form": False, "add-open": False}, page["forms"])
                for section in ("offers", "skills", "approvals", "connections-list"):
                    self.assertEqual(1, page["sections"][section].count(DEVICE_WORDS), section)
                    self.assertNotIn("edit level", page["sections"][section])
                    self.assertNotIn("admin session", page["sections"][section])

    def test_an_operator_with_no_skill_it_may_approve_gets_no_approval_form(self) -> None:
        store = SettingsStore(self.db, skills=SkillStore(self.controller.settings.runtime_dir))
        current = store.current()
        store.change({SKILLS_REGISTRY: [entry for entry in current.skills if entry["id"] == "proj-skill"]}, based_on=current.version, actor="test", reason="fixture", may_remove_lock=False)
        self.operator_level("read")
        page = self.matches(self.signed_in("team-phone"))
        self.assertFalse(page["forms"]["approve-form"])
        self.assertIn(APPROVE_NONE, page["sections"]["approvals"])

    def test_the_others_the_controller_refuses_get_no_page(self) -> None:
        _token, robot = self.token_principal("robot-two", "automation", "read", "work:submit")
        emergency = Principal("emergency-admin", "human", self.principal("alex-phone").scopes, "emergency")
        for label, principal in (("the emergency administrator", emergency), ("a device that belongs to no account", self.principal("stray-phone")), ("automation", robot)):
            with self.subTest(label):
                page, registry, _offers, _names = self.page(principal)
                self.assertIsNone(registry)
                self.assertTrue(page["denied"])
                self.assertFalse(self.may(principal, "skills.change", "dep-skill", {"status": "enabled"}))

    def test_the_workstation_is_offered_what_the_controller_allows(self) -> None:
        self.matches(local_principal(self.state_dir))


class ReaderFactsTests(OffersWorld):
    def facts(self, principal: Principal) -> dict:
        return self.service.skills_registry(principal)["reader"]

    def test_the_read_says_only_facts_about_the_reader_and_names_no_unreadable_project(self) -> None:
        self.operator_level("read")
        facts = self.facts(self.signed_in("team-phone"))
        self.assertEqual({"can_send", "session_missing", "upload_refusal", "projects"}, set(facts))
        self.assertEqual((True, False, None, [REPOSITORY]), (facts["can_send"], facts["session_missing"], facts["upload_refusal"], list(facts["projects"])))
        self.assertIs(False, facts["projects"][REPOSITORY]["edit"])
        self.operator_level(None)
        self.assertNotIn(REPOSITORY, json.dumps(self.facts(self.principal("team-phone"))))
        reader = self.facts(self.principal("alex-reader"))
        self.assertEqual((False, True), (reader["can_send"], reader["session_missing"]))

    def test_the_documented_example_has_the_shape_the_read_answers_with(self) -> None:
        self.operator_level("edit")
        documented = documented_examples()[-1]["reader"]
        actual = self.facts(self.signed_in("team-phone"))
        self.assertEqual(set(documented), set(actual))
        self.assertEqual(set(next(iter(documented["projects"].values()))), set(actual["projects"][REPOSITORY]))

    def test_reading_the_page_never_counts_as_use_of_an_admin_session(self) -> None:
        self.assertEqual(200, self.start_session()[0])
        principal = self.principal("alex-phone")
        self.mono.now += 600
        self.assertFalse(self.facts(principal)["session_missing"])
        self.mono.now += 360          # (sixteen minutes after it started, and only reads since)
        self.assertTrue(self.facts(principal)["session_missing"])


class BeforeTheFirstAccountTests(SharingWorld):
    def test_the_controller_gives_a_network_device_no_page(self) -> None:
        with self.assertRaises(IntentForbidden):
            self.service.skills_registry(self.principal("alice-phone"))
        self.assertFalse(self.service.skills_page(self.principal("alice-phone"))["available"])
        self.assertTrue(draw(self, None, None, [])["denied"])


class PageRuleTests(unittest.TestCase):
    """The page script's own reading of the reader facts, with reads written by hand."""

    @staticmethod
    def skill(scope: str) -> dict:
        return {"id": "one", "name": "One", "status": "enabled", "scope": scope, "scope_words": scope, "origin": "imported-file", "package": "0", "assignments": []}

    def test_an_own_edit_fact_stands_in_for_the_session_on_a_project_item_but_not_on_an_administrators_change(self) -> None:
        """``own_edit`` is the controller's word that this reader's own rights give edit on the project (a read that does not send it leaves the session needed)."""
        gone = approval(1, "gone-skill")
        for facts, buttons in (({"edit": True}, []), ({"edit": True, "own_edit": True}, ["Disable", "Remove"])):
            registry = {"version": 1, "readable": True, "skills": [self.skill(f"project:{REPOSITORY}")], "connections": [], "command_approvals": [gone],
                        "reader": {"can_send": True, "session_missing": True, "upload_refusal": None, "projects": {REPOSITORY: facts}}}
            page = draw(self, registry, None, [REPOSITORY])
            self.assertEqual(buttons, page["skills"]["One"]["buttons"], facts)
            self.assertEqual(not buttons, SKILL_SESSION in page["skills"]["One"]["text"], facts)
            self.assertEqual([], page["approvals"]["gone-skill: scripts/summarize.py"]["buttons"])
            self.assertEqual(["deployment", f"project:{REPOSITORY}"] if buttons else ["deployment"], page["scopes"], facts)


if __name__ == "__main__":
    unittest.main()
