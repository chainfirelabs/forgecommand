"""Stage 17a.2 (D-028): the Admin page, checked structurally, served by a real throwaway server, and (where node is installed) run against a tiny fake DOM.

The page decides nothing (the controller refuses what is not allowed; see test_admin_sessions and test_admin_changes).  These tests check that it is a static
shell under the strict policy, that it builds nothing from markup, that it shows what the controller says and no more, that a new token is shown once as text
and a QR code and then removed, and that the QR sign-in link (`#token=`) is stored like a pasted token and removed from the address at once.
"""
from __future__ import annotations

import http.client
import json
import re
import shutil
import subprocess
import unittest

from forgecommand.service import CONTENT_SECURITY_POLICY
from tests.script_rules import page_script
from tests import fast_fixtures
from tests.admin_world import AdminWorld
from tests.test_request_pages import FAKE_DOM, TEMPLATES, parse
from tests.test_status_pages import SHELL_DOM
from tests.test_intent_transports import call
from tests.composed_pages import page_text


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class StructureTests(unittest.TestCase):
    def test_the_page_is_a_static_shell_with_the_same_header_and_safety_bar_as_the_others(self) -> None:
        html, collector = parse("admin.html")
        ids = {attrs["id"] for _tag, attrs in collector.tags if attrs.get("id")}
        for needed in ("safety-bar", "bar-state", "bar-health", "bar-message", "bar-sheet", "bar-confirm", "bar-cancel", "bar-reason", "updated-note", "refresh", "tab-work", "tab-status", "tab-admin",
                       "menu-button", "nav-user-name", "nav-sign-out", "bar-pause", "bar-resume", "bar-drain", "bar-undrain", "bar-stop", "bar-clear-stop"):
            self.assertIn(needed, ids, needed)
        self.assertEqual(["/assets/theme.js", "/assets/shell.js", "/assets/sidebar.js", "/assets/fleet.js", "/assets/admin.js"], [attrs.get("src") for tag, attrs in collector.tags if tag == "script"])
        self.assertEqual(1, html.count("<main"))
        self.assertIn('lang="en"', html)
        self.assertIn('name="viewport"', html)
        self.assertRegex(html, r'<a id="tab-admin" href="/admin" aria-current="page" hidden>.*?<span class="label">Admin</span></a>')   # (FC-31.0: the sidebar link carries an icon; shell.js shows the link of the page you are on)
        self.assertNotRegex(html, r"<script(?![^>]*\bsrc=)[^>]*>")
        self.assertNotRegex(html.lower(), r"\bon[a-z]+\s*=")
        self.assertNotIn("<style", html.lower())
        self.assertNotIn("javascript:", html.lower())
        for tag, attrs in collector.tags:
            self.assertNotIn("style", attrs, tag)
            self.assertFalse((attrs.get("src") or "").startswith(("http:", "https:", "//")), attrs)
        self.assertEqual(["Admin", "Access token needed", "Emergency sign-in", "Admin session", "Admin is for administrators", "Accounts", "Devices and access tokens", "Control who can see a project",
                          "Repository groups", "Cloud connections", "Policies and retry rules", "Settings", "Model server network", "Agent setup", "Fleet and qualification", "Model connections", "Stored API keys", "Skills and Tools", "Security assessments", "Plan templates", "Adapters", "Capacity limits", "Connected machines", "Identity provider", "Recent sign-ins and refusals", "Emergency access", "Certificates", "Finished worker folders", "Group links of older projects", "Project adds that did not finish"], [heading for heading in collector.headings])   # (FC-31.9b: the cards in the order of the five tabs)

    def test_every_control_is_labelled_and_the_secrets_are_password_fields(self) -> None:
        html, collector = parse("admin.html")
        labels = {attrs.get("for") for tag, attrs in collector.tags if tag == "label"}
        for tag, attrs in collector.tags:
            if tag in {"input", "select", "textarea"} and attrs.get("type") != "hidden":
                self.assertTrue(attrs.get("id") in labels or attrs.get("aria-label") or attrs.get("aria-labelledby"), attrs)
            if tag == "button":
                self.assertIn(attrs.get("type"), {"button", "submit"}, attrs)
        self.assertRegex(html, r'<input id="emergency-input"[^>]*type="password"[^>]*autocomplete="off"')
        self.assertRegex(html, r'<input id="token-input"[^>]*type="password"')
        self.assertIn('role="alertdialog"', html)
        self.assertEqual(1, len(re.findall(r'id="admin-sections"[^>]*hidden', html)))   # nothing of the admin data is in the markup

    def test_every_admin_page_link_is_hidden_until_the_controller_says_so_on_every_page(self) -> None:
        for page in ("dashboard.html", "status.html", "review.html", "agent-map.html", "skills.html", "account.html"):
            with self.subTest(page):
                self.assertRegex(page_text(page), r'<a id="tab-admin" href="/admin" hidden>.*?<span class="label">Admin</span></a>')   # (FC-31.0: the sidebar link carries an icon)

    def test_the_script_builds_nothing_from_markup_and_keeps_the_token_in_the_tab(self) -> None:
        js = (TEMPLATES / "admin.js").read_text()
        for forbidden in ("eval(", "new Function", "document.write", "innerHTML", "outerHTML", "insertAdjacentHTML", "localStorage", "document.cookie", "importScripts", "WebSocket",
                          "EventSource", "XMLHttpRequest", "history.pushState"):
            self.assertNotIn(forbidden, page_script(js), forbidden)
        # FC-31.9b: the address fragment is read for one purpose only, the name of a tab or a card (#models, #card-fleet); a token in a fragment is the shell's to take and remove
        self.assertEqual(1, page_script(js).count("location.hash"))
        self.assertNotIn("#token", js)
        self.assertNotRegex(js, r"[?&]token=")
        self.assertIn("sessionStorage", js)
        self.assertIn("credentials:'omit'", js)
        self.assertIn("Authorization", js)
        self.assertEqual(["/api/v1/admin/emergency/sign-in", "/api/v1/admin/preview", "/api/v1/intents", "/api/v1/step-up", "/api/v1/uploads"], sorted(set(re.findall(r"send\('(/api/v1/[a-z/-]+)'", js))))   # the only places it writes (PX-1f-3: and the Adapters card's step-up, which writes nothing durable but spends a proof), and the preview's POST form (POSTM2-P12-08d, read-only: nothing is written)
        self.assertEqual(1, len(re.findall(r"method:'POST'", js)))
        self.assertEqual([], re.findall(r"method:'(?:PUT|PATCH|DELETE)'", js))
        self.assertNotRegex(js, r"https?://(?!forge\.example\.test)")      # no address is built in; the origin comes from where the page was opened

    def test_every_change_the_page_can_send_is_one_the_controller_knows(self) -> None:
        js = (TEMPLATES / "admin.js").read_text()
        sent = set(re.findall(r"intent:'((?:admin|share|cloud)\.[a-z_.]+)'", js))
        self.assertGreaterEqual(len(sent), 14)
        known = {"admin.session.start", "admin.session.end", "admin.account.create", "admin.account.rename", "admin.account.set_role", "admin.account.disable", "admin.account.enable",
                 "admin.account.remove", "admin.token.issue", "admin.token.revoke", "admin.token.reissue", "admin.device.set_access", "admin.device.attach", "admin.device.detach",
                 "admin.signin.block", "admin.emergency.acknowledge", "share.grant", "share.revoke", "admin.cloud.set_connections", "admin.cloud.set_lock", "cloud.grant", "cloud.revoke",
                 "admin.account.issue_setup_code", "admin.account.reset_password", "admin.account.end_sessions", "admin.signin_session.end",
                 "admin.cloud.set_new_projects_default", "admin.signin.set_oidc", "admin.signin.test_oidc", "admin.signin.disable_oidc",   # Stage 17a.5
                 "admin.models.add", "admin.models.change", "admin.models.remove", "admin.models.test",   # Stage 17b.1, FC-ASSIST-KEY AK2a
                 "admin.keys.add", "admin.keys.rotate", "admin.keys.remove",   # Stage 17b.2
                 "admin.qualification.set_unattended_renewal",   # FC-QUAL-FAST QF-6c
                 "admin.machines.forget_projects", "admin.workers.set_cache_setting",   # PX-11 W3
                 "admin.groups.create", "admin.groups.rename", "admin.groups.delete", "admin.groups.cloud", "admin.policy.set_flag", "admin.policy.set_gate", "admin.policy.set_allowlist", "admin.policy.set_limit",
                 "admin.policy.set_retry", "admin.policy.create_profile", "admin.policy.delete_profile", "admin.repos.set_profile", "admin.limits.set_pool", "admin.limits.remove_pool", "admin.policy.set_profile_option", "admin.policy.set_operating_option", "admin.policy.create_review_policy", "admin.policy.delete_review_policy", "admin.policy.set_review_rule", "admin.policy.set_check",   # Stage 17b.3a, P8-04a1, P8-04 b1b
                 "admin.machines.create_code", "admin.machines.revoke_code", "admin.machines.revoke", "admin.machines.abandon", "admin.machines.release_retained_folder", "admin.machines.remove_folder_copy", "admin.machines.write_off_folder_copy", "admin.machines.forget_projects", "admin.machines.set_process_group_optin", "admin.machines.revoke_process_group_optin", "admin.machines.clear_folders_flag",   # Stage 18a
                 "admin.certificates.renew", "admin.certificates.replace",   # SOL-MAX H-05 h05g2c
                 "admin.endpoints.telemetry",   # FC-49r4c r4c5
                 "admin.endpoints.add_roles", "admin.fleet.qualify_version",   # R22-ADD-ROLES-ADMIN
                 "admin.endpoints.pictures",   # picture input for one model server
                 "admin.settings.set",   # FC-NOFILE NF3c
                 "admin.network.set",   # FC-ADMIN-NETSTMT
                 "admin.runners.clean", "admin.work_projects.backfill_group_links", "admin.project_adds.acknowledge_notice",   # FC-PX-7 W1
                 "admin.agent_setup.select", "admin.agent_setup.rollback", "admin.agent_setup.register", "admin.agent_setup.switch"}   # FC-AGENT-CONFIG-UI (11r)
        self.assertEqual(set(), sent - known)
        self.assertLessEqual({"admin.signin.set_oidc", "admin.signin.test_oidc", "admin.signin.disable_oidc", "admin.cloud.set_new_projects_default"}, sent)

    def test_the_shell_stores_a_sign_in_link_like_a_pasted_token_and_removes_it_from_the_address(self) -> None:
        js = (TEMPLATES / "shell.js").read_text()
        self.assertIn("#token=", js)
        self.assertIn("history.replaceState", js)
        self.assertIn("forgecommand.token", js)
        self.assertLess(js.index("takeSignInLink"), js.index("const BASE_DELAY"))      # before anything else runs


class ServedTests(AdminWorld):
    def test_the_page_and_its_script_are_served_without_a_token_with_the_strict_policy_on_both_listeners(self) -> None:
        loopback = self.loopback()
        for port in (self.port, loopback):
            for path in ("/admin", "/assets/admin.js"):
                with self.subTest(port=port, path=path):
                    status, headers, body = call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", path)
                    self.assertEqual(200, status)
                    self.assertEqual(CONTENT_SECURITY_POLICY, headers["content-security-policy"])
                    self.assertEqual("no-store", headers["cache-control"])
                    self.assertEqual("DENY", headers["x-frame-options"])
                    self.assertNotIn("set-cookie", headers)
                    self.assertNotIn(b"fct1.", body if isinstance(body, bytes) else json.dumps(body).encode())
        status, _h, body = call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", "/admin")
        self.assertIn(b"<h1>Admin</h1>", body)

    def test_the_admin_link_is_offered_only_to_a_reader_the_controller_lets_in(self) -> None:
        for device, expected in (("alex-phone", True), ("alex-laptop", True), ("alex-reader", False), ("team-phone", False), ("stray-phone", False)):
            with self.subTest(device):
                page = self.get("/api/v1/session", self.people[device])[2]["admin_page"]
                self.assertEqual(expected, page["available"])
                self.assertEqual(expected, page["reason"] is None)


NODE_SHELL = SHELL_DOM + r"""
const calls=[];
const stores={};
function makeWindow(hash,path){
  const w=win(path||'/');
  w.location={pathname:path||'/',search:'',hash:hash,replace:url=>{calls.push(['replace',url]);}};
  w.history={replaceState:(a,b,url)=>{calls.push(['replaceState',url]);w.location.hash='';}};
  w.sessionStorage={getItem:k=>stores[k]??null,setItem:(k,v)=>{stores[k]=v;}};
  return w;
}
function runShell(hash,session){
  const source=fs.readFileSync(process.argv[1],'utf8');
  const w=makeWindow(hash,'/');
  const fetchImpl=async url=>{
    if(url==='/api/v1/session')return response(200,session);
    if(url==='/api/v1/health-summary')return response(200,{data:{rows:[],level:'ok',switches:{paused:false,workers_drain:false,emergency_stop:false},headline:'ok'}});
    return response(404,{});};
  new Function('document','window','fetch','setTimeout','clearTimeout',source)(doc,w,fetchImpl,()=>0,()=>{});
  return w;
}
const TOKEN='fct1.'+'0123456789abcdef'+'.'+'ab'.repeat(32);
(async()=>{
  const out={};
  runShell('#token='+TOKEN,{principal_id:'alex-phone',scopes:['read'],actions:[],admin_page:{available:true}});
  await sleep(40);
  out.stored=stores['forgecommand.token']||null;
  out.replaced=calls.filter(c=>c[0]==='replaceState').map(c=>c[1]);
  out.sentOn=calls.filter(c=>c[0]==='replace').map(c=>c[1]);
  out.adminTabHidden=doc.getElementById('tab-admin').hidden;
  // anything that is not a token is removed from the address and stored nowhere
  delete stores['forgecommand.token'];calls.length=0;
  runShell('#token=not-a-token',{principal_id:'x',scopes:['read'],actions:[],admin_page:{available:false}});
  await sleep(40);
  out.badStored=stores['forgecommand.token']||null;
  out.badReplaced=calls.filter(c=>c[0]==='replaceState').map(c=>c[1]);
  out.adminTabHiddenForOthers=doc.getElementById('tab-admin').hidden;
  // an address with another fragment is left alone
  calls.length=0;
  runShell('#section',{principal_id:'x',scopes:['read'],actions:[]});
  await sleep(20);
  out.otherReplaced=calls.length;
  console.log(JSON.stringify(out));
  process.exit(0);
})();
"""


def run_node(case: unittest.TestCase, scenario: str, script: str) -> dict:
    node = shutil.which("node")
    if node is None:
        case.skipTest("node is not installed")
    done = subprocess.run([node, "-e", scenario, str(TEMPLATES / script)], capture_output=True, text=True, timeout=90)
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


class SignInLinkTests(unittest.TestCase):
    def test_the_fragment_is_taken_to_the_sign_in_page_unstored_and_the_admin_tab_follows_the_controller(self) -> None:
        seen = run_node(self, NODE_SHELL, "shell.js")
        self.assertIsNone(seen["stored"])                          # a page other than sign-in never signs the tab in from its address (no silent sign-in)
        self.assertEqual(["/sign-in#token=fct1.0123456789abcdef." + "ab" * 32], seen["sentOn"])   # the sign-in page asks before it is used
        self.assertFalse(seen["adminTabHidden"])
        self.assertIsNone(seen["badStored"])
        self.assertEqual(["/"], seen["badReplaced"])
        self.assertTrue(seen["adminTabHiddenForOthers"])
        self.assertEqual(0, seen["otherReplaced"])


if __name__ == "__main__":
    unittest.main()
