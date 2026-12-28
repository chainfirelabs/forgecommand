"""FC-31.0 (D-087), slice B: the Docs page, the show/hide button of every password field, the Agent Map's legend and the Status page's count views.

* Docs: the route, the headers and the policy; the shape of the bundled guides; every button and field name a guide quotes exists in the page that has it (so a guide cannot drift from the
  pages); search, the hash, Escape, `/` and Ctrl+K under a tiny hand-rolled DOM; nothing is built from markup.
* Eye button: every password field in every page carries one, with the same markup, and one shared script flips it (also for a field a page script draws later).
* Status: the counts that lead somewhere, the filtered Active work items, and the cancellation log with the gap named in words.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests import fast_fixtures
from tests.test_dashboard_actions import ActionWorld
from tests.test_intent_transports import call
from tests.test_page_clock import compact
from tests.test_request_pages import FAKE_DOM, TEMPLATES, parse
from tests.test_status_pages import SHELL_DOM
from tests.composed_pages import page_bytes, page_text

SOURCE = Path(__file__).resolve().parents[1]
PAGES_WITH_PASSWORDS = ("dashboard.html", "status.html", "review.html", "admin.html", "account.html", "skills.html", "sign-in.html", "agent-map.html")      # (R23-HIGH-RISK-HOLD: the Release plan sheet's step-up field)
GUIDE_TITLES = ["Sign in", "Ask for work", "Answer a decision", "Pause, end and continue a project", "Cancel with a reason", "Reject with direction", "Read the Status page", "Use the Agent Map", "Approve a skill or script", "Change your password and authenticator"]


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


GUIDE_IDS = ("sign-in", "ask-for-work", "answer-a-decision", "project-controls", "cancel-with-a-reason", "reject-with-direction", "read-status", "agent-map", "approve-a-script", "password-authenticator")


def guides() -> dict:
    """The ten plain-language guides, read from the shipped copy the controller serves (FC-40.1b3b: the bundled JSON is retired)."""
    from forgecommand import user_docs
    shipped = SOURCE / "src" / "forgecommand" / "docs_shipped"
    found = []
    known = {p: user_docs.document_id(p) for p in user_docs.read_manifest((SOURCE / user_docs.MANIFEST_PATH).read_text(encoding="utf-8"))}     # a guide may link to any listed document
    for guide_id in GUIDE_IDS:
        document, findings = user_docs.lint_bytes(f"docs/guides/{guide_id}.md", (shipped / "docs" / "guides" / f"{guide_id}.md").read_bytes(), known)
        assert document is not None and findings == [], guide_id
        found.append({key: document[key] for key in ("id", "title", "summary", "sections")})
    return {"guides": found}


def block_texts(block: dict) -> list[str]:
    if block["type"] == "table":
        return list(block["header"]) + [cell for row in block["rows"] for cell in row]
    return [block["text"]] if "text" in block else block["items"]


def all_text(data: dict) -> str:
    parts: list[str] = []
    for guide in data["guides"]:
        parts += [guide["title"], guide["summary"]]
        for section in guide["sections"]:
            parts.append(section["title"])
            for block in section["blocks"]:
                parts += block_texts(block)
    return "\n".join(parts)


# FC-31.8b: the Review page is also the waiting-for-review list, so its masthead has the request subtitle and a hidden list subtitle the script swaps in
REVIEW_OPENING = ('</h1><p id="request-quiet" class="quiet">One request: what was asked, what came back, and what happens next.</p>'
                  '<p id="list-quiet" class="quiet" hidden>Finished work that is waiting for your decision.</p>')

class DocsContentTests(unittest.TestCase):
    def test_the_guides_have_the_expected_shape_and_cover_what_exists_today(self) -> None:
        data = guides()
        self.assertEqual(GUIDE_TITLES, [guide["title"] for guide in data["guides"]])
        ids = [guide["id"] for guide in data["guides"]]
        self.assertEqual(len(ids), len(set(ids)))
        for guide in data["guides"]:
            with self.subTest(guide["id"]):
                self.assertRegex(guide["id"], r"^[a-z0-9][a-z0-9-]{0,63}$")
                self.assertTrue(guide["summary"])
                self.assertGreaterEqual(len(guide["sections"]), 3)
                section_ids = [section["id"] for section in guide["sections"]]
                self.assertEqual(len(section_ids), len(set(section_ids)))
                for section in guide["sections"]:
                    self.assertRegex(section["id"], r"^[a-z0-9][a-z0-9-]{0,63}$")
                    self.assertTrue(section["blocks"])
                    for block in section["blocks"]:
                        self.assertIn(block["type"], {"p", "note", "steps", "list", "code", "table"})
                        self.assertTrue(block.get("text") or block.get("items") or block.get("rows"))
                        for text in block_texts(block):
                            self.assertIsInstance(text, str)
                            self.assertNotIn("<", text)           # (plain text only: nothing in a guide is ever markup)

    def test_the_operator_references_are_now_documents_the_page_serves(self) -> None:      # FC-40.1b3b: the JSON's "references" list is retired; they are manifest documents, shipped with the release
        from forgecommand import user_docs
        listed = user_docs.read_manifest((SOURCE / user_docs.MANIFEST_PATH).read_text(encoding="utf-8"))
        self.assertIn("docs/guides/agent-map.md", listed)      # (the Agent Map reference is now the served guide)
        for name in ("guides/administer-from-the-cli.md", "guides/skills.md"):
            with self.subTest(name):
                self.assertIn(f"docs/{name}", listed)
                self.assertTrue((SOURCE / "src" / "forgecommand" / "docs_shipped" / "docs" / name).is_file())

    def test_every_button_and_field_a_guide_quotes_is_in_the_page_that_has_it(self) -> None:
        sign_in, dashboard = (TEMPLATES / "sign-in.html").read_text(), page_text("dashboard.html") + (TEMPLATES / "dashboard.js").read_text()
        account, skills = page_text("account.html"), page_text("skills.html") + (TEMPLATES / "skills.js").read_text()
        status, agent_map = page_text("status.html") + (TEMPLATES / "status.js").read_text(), page_text("agent-map.html") + (TEMPLATES / "agent-map.js").read_text()
        shell = page_text("dashboard.html")
        quoted = {
            "sign-in": [(sign_in, ("Password", "Setup code", "Access token", "Choose the password and sign in", "Use this token", "Remember this device for 30 days", "Sign in")), (shell, ("Sign out",))],
            "ask": [(dashboard, ("What would you like to build?", "Attach documents", "Options for this request", "Files", "Images", "Queue", "Steer", "Confirm the plan", "Discard the plan", "Plan as work", "Answer as a question", "Add direction", "Add the direction",
                                 "Let the planner decide", "Interrupt the running step now", "Use cloud planning and review for this project", "Keep this project local", "How risky is it", "Cancel", "Low", "Medium", "High", "Critical"))],
            "decide": [(dashboard, ("User attention required", "Answer planner questions", "Answer the agent", "Approve the whole set", "Reject the whole set", "This changed while you were looking", "Needs your attention", "Needs an operator"))],
            "status": [(status, ("Health summary", "Fleet and qualification", "Workers and capacity", "Recent events", "Exact work counts", "Active work", "Integration and publication", "Show all active work", "Waiting to start", "Needs a fix", "Canceled"))],
            "map": [(agent_map, ("Fit to view", "Reset layout", "List view", "Color and Icon Mapping", "Steer", "Hold", "Stop", "Respond"))],
            "approve": [(skills, ("Approve a script", "Review the approval", "Script path inside the skill", "Confirm", "Your password", "Code from your authenticator app"))],
            "account": [(account, ("Change your password", "Change the password", "Authenticator app code", "Set up an authenticator", "Turn it on", "Turn the authenticator off", "Your sessions", "End all my other sessions"))],
        }
        for name, groups in quoted.items():
            for source, phrases in groups:
                for phrase in phrases:
                    with self.subTest(name, phrase=phrase):
                        self.assertIn(phrase, source)
        text = all_text(guides())
        for phrase in ("Choose the password and sign in", "Use this token", "Confirm the plan", "Discard the plan", "Answer planner questions", "Approve the whole set", "Show all active work",
                       "Review the approval", "Set up an authenticator", "Turn it on", "Change the password", "End all my other sessions", "Color and Icon Mapping", "Remember this device for 30 days"):
            self.assertIn(phrase, text, phrase)       # (the guides really do quote them)

    def test_a_button_a_step_says_to_select_is_named_exactly_as_the_page_names_it(self) -> None:
        """Regression (FC-31.0 repair 1): a step said "Select Sign in again" but the button reads "Sign in".  Every capitalized name after "select" must start with a real
        label of a button, link or summary in the pages, and what follows the label may only be the end of the clause (never an extra word such as "again")."""
        labels: set[str] = set()
        for path in TEMPLATES.glob("*.html"):
            for inner in re.findall(r"<(?:button|summary|a)\b[^>]*>(.*?)</(?:button|summary|a)>", path.read_text(), re.S):
                labels.add(" ".join(re.sub(r"<[^>]*>", " ", inner).split()))
        for path in TEMPLATES.glob("*.js"):
            source = path.read_text()
            labels.update(re.findall(r"\bbutton\('([^']+)'", source))
            labels.update(re.findall(r"el\('button','[^']*','([^']+)'", source))
            labels.update(re.findall(r"rqButton\('([^']+)'", source))
        labels.discard("")
        follows = re.compile(r"^(?:$|[,.;:)]|\s+(?:to|at|in|and|or|then|so|if|when|for)\b)")
        data = guides()
        texts = []
        for guide in data["guides"]:
            for section in guide["sections"]:
                for block in section["blocks"]:
                    texts += block_texts(block)
        checked = 0
        for text in texts:
            for found in re.finditer(r"\b[Ss]elect ([A-Z][^\n]*)", text):
                rest = found.group(1)
                matches = [label for label in labels if rest.startswith(label) and follows.match(rest[len(label):])]
                with self.subTest(step=rest[:60]):
                    self.assertTrue(matches, f'"{rest[:50]}" does not start with the exact text of a button, link or summary')
                checked += 1
        self.assertGreaterEqual(checked, 15)
        self.assertFalse([label for label in labels if label == "Sign in again"])

    def test_the_guides_state_the_limits_the_code_enforces(self) -> None:
        text = all_text(guides())
        self.assertIn("100,000 characters", text)
        self.assertIn("10 MB each and 25 MB", text)
        self.assertIn("12 hours", text)
        self.assertIn("2 hours", text)
        self.assertIn("24 hours", text)
        self.assertIn("at least 12 characters", text)
        self.assertIn("(25% to 400%)", text)
        # FC-31.5 (D-108): the 100,000-character box is the message box on the start view, and its limit is the script's (the old form's own box and its rows="4" are gone)
        self.assertEqual(100000, int(re.search(r"const NEW_LIMIT=(\d+);", (TEMPLATES / "dashboard.js").read_text()).group(1)))
        self.assertRegex(page_text("dashboard.html"), r'<textarea id="msg-text" rows="\d+"')

    def test_the_text_is_neutral_american_english_with_no_workstation_values(self) -> None:
        text = all_text(guides()) + page_text("docs.html") + (TEMPLATES / "docs.js").read_text()
        for word in ("colour", "cancelled", "behaviour", "grey", "recognise", "neighbour", "licence", "organis"):
            self.assertNotIn(word, text.lower(), word)
        self.assertEqual([], re.findall(r"(?i)\b(claude|anthropic|opus|sonnet|haiku|codex|openai|gpt|gemini|llama|mistral|terra|luna)\b", text))
        self.assertEqual([], re.findall(r"https?://", all_text(guides())))
        self.assertEqual([], re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b|:\d{4,5}\b", all_text(guides())))      # (no address or port of any machine)


class DocsServedTests(ActionWorld):
    def fetch(self, path: str) -> tuple[int, dict, object]:
        return call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "GET", path)

    def test_the_page_its_script_and_its_data_are_served_like_the_other_shell_files(self) -> None:
        from forgecommand.service import CONTENT_SECURITY_POLICY
        page_status, page_headers, page = self.fetch("/docs")
        self.assertEqual(200, page_status)
        self.assertEqual("text/html; charset=utf-8", page_headers["content-type"])
        self.assertEqual("no-store", page_headers["cache-control"])
        self.assertEqual(CONTENT_SECURITY_POLICY, page_headers["content-security-policy"])
        self.assertEqual(page_bytes("docs.html"), page)
        for path, kind, name in (("/assets/docs.js", "application/javascript; charset=utf-8", "docs.js"),):
            with self.subTest(path):
                status, headers, body = self.fetch(path)
                self.assertEqual(200, status)
                self.assertEqual(kind, headers["content-type"])
                self.assertEqual("no-store", headers["cache-control"])
                self.assertEqual(CONTENT_SECURITY_POLICY, headers["content-security-policy"])
                self.assertNotIn("set-cookie", headers)
                if isinstance(body, bytes):
                    self.assertEqual((TEMPLATES / name).read_bytes(), body)
                else:      # the JSON helper decodes it
                    self.assertEqual(json.loads((TEMPLATES / name).read_text()), body)
        for path in ("/docs?x=1", "/assets/docs.json", "/assets/Docs.js", "/assets/docs-guides.json", "/assets/docs-guides.json/x"):
            self.assertNotEqual(200, self.fetch(path)[0], path)

    def test_the_guides_hold_nothing_that_needs_a_token(self) -> None:
        text = json.dumps(guides())
        self.assertNotIn("fct1", text)
        self.assertNotIn("fcs1", text)


class DocsMarkupTests(unittest.TestCase):
    def test_the_page_is_a_static_shell_with_the_shared_sidebar_and_nothing_inline(self) -> None:
        html, collector = parse("docs.html")
        self.assertEqual(["/assets/theme.js", "/assets/shell.js", "/assets/sidebar.js", "/assets/docs.js"], [attrs.get("src") for tag, attrs in collector.tags if tag == "script"])
        self.assertEqual("page", next(attrs["aria-current"] for tag, attrs in collector.tags if attrs.get("id") == "tab-docs"))
        ids = {attrs["id"] for _tag, attrs in collector.tags if attrs.get("id")}
        for needed in ("docs-search", "docs-results", "docs-chapters", "docs-article", "docs-toc", "refresh", "updated-note", "safety-bar", "menu-button"):
            self.assertIn(needed, ids, needed)
        self.assertIn("<h1>Docs</h1>", html)
        self.assertEqual(1, html.count("<main"))
        self.assertEqual("search", next(attrs["type"] for tag, attrs in collector.tags if attrs.get("id") == "docs-search"))
        labels = {attrs.get("for") for tag, attrs in collector.tags if tag == "label"}
        self.assertIn("docs-search", labels)

    def test_sync_is_one_hidden_secondary_button_shown_only_when_the_session_may_send_docs_sync(self) -> None:
        html, collector = parse("docs.html")      # (FC-40.1c4a)
        button = next(attrs for tag, attrs in collector.tags if attrs.get("id") == "docs-sync")
        self.assertEqual("secondary", button.get("class"))
        self.assertIn("hidden", button)
        self.assertLess(html.index('id="docs-sync"'), html.index('id="refresh"'))
        self.assertIn('id="docs-sync-note" role="status"', html)
        js = (TEMPLATES / "docs.js").read_text()
        self.assertIn("door.allowed('docs.sync')", js)
        self.assertIn("buildEnvelope('docs.sync','documents',{}", js)
        for words in ("Loading the documents directory", "Nothing was loaded: ", "documents were not loaded because of problems", "1 document was not loaded because of a problem", "See the sync log.", "No sync has run yet", "Last sync log"):
            self.assertIn(words, js)
        self.assertNotIn("forgecommand docs sync", js)
        self.assertIn("/api/v1/docs-sync/last", js)
        self.assertIn('id="docs-sync-log"', (TEMPLATES / "docs.html").read_text())

    def test_the_script_builds_nothing_from_markup_and_only_reads_the_two_document_routes(self) -> None:
        js = (TEMPLATES / "docs.js").read_text()
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "localStorage", "sessionStorage", "document.cookie", "XMLHttpRequest", "WebSocket", "EventSource"):
            self.assertNotIn(forbidden, js, forbidden)
        # FC-40.1d3c: the one write is the reviewed Upload sheet's POST of one Markdown file to /api/v1/docs (FC-40.1d3b), sent as an intent; no other method, route or channel writes.
        self.assertEqual(["door.net.request('intent','/api/v1/docs',{method:'POST',"], re.findall(r"door\.net\.request\('intent','[^']*',\{method:'[A-Z]+',", js))
        self.assertEqual(1, js.count("'intent'"))
        self.assertEqual(["method:'POST'"], re.findall(r"method\s*:\s*['\"][A-Za-z]+['\"]", js))
        self.assertEqual(["/api/v1/docs", "/api/v1/docs-sync/last", "/api/v1/docs/"], sorted(set(re.findall(r"'(/api/v1/[^']*)'", js))))      # (the index, one document and the last sync log; nothing else is requested)
        self.assertNotIn("docs-guides", js)
        self.assertNotRegex(js, r"https?://")
        binary = shutil.which("node")
        if binary is None:
            self.skipTest("node is not installed")
        done = subprocess.run([binary, "--check", str(TEMPLATES / "docs.js")], capture_output=True, text=True, timeout=60)
        self.assertEqual(0, done.returncode, done.stderr)

    def test_the_read_sends_the_shells_saved_credential_header(self) -> None:      # FC-40.1g
        js = (TEMPLATES / "docs.js").read_text()
        body = js[js.index("async function get(path){"):]
        body = body[:body.index("\n}")]
        self.assertIn("door.headers({})", body)
        self.assertIn("headers:", body)
        self.assertIn("door.net.request('read',path,init)", body)
        self.assertIn("fetch(path,init)", body)

    def test_the_package_lists_the_two_files_and_the_proxy_does_not_serve_the_page(self) -> None:
        pyproject = (SOURCE / "pyproject.toml").read_text()
        for name in ("templates/docs.html", "templates/docs.js"):
            self.assertIn(name, pyproject)
        from forgecommand.proxy_conformance import fake_proxy_capture
        self.assertEqual(404, fake_proxy_capture(method="GET", path="/docs", headers={}, authenticated=True)["status"])      # (scope decision 6: /docs is not on the documented proxy's list)


def guides_file() -> Path:
    """The guides as the scenarios read them: a scratch copy of the shipped guides (they are served by /api/v1/docs, not as a file)."""
    path = Path(tempfile.gettempdir()) / f"fc-docs-guides-{os.getpid()}.json"
    path.write_text(json.dumps(guides()))
    return path


def run_node(case: unittest.TestCase, scenario: str, *, raw: bool = False) -> dict:
    binary = shutil.which("node")
    if binary is None:
        case.skipTest("node is not installed")
    guides = guides_file()
    case.addCleanup(guides.unlink, missing_ok=True)
    body = (scenario.replace("'DOCS'", json.dumps(str(TEMPLATES / "docs.js"))).replace("'GUIDES'", json.dumps(str(guides)))
            .replace("'THEME'", json.dumps(str(TEMPLATES / "theme.js"))).replace("'SHELL'", json.dumps(str(TEMPLATES / "shell.js"))).replace("'STATUS'", json.dumps(str(TEMPLATES / "fleet.js")) + "," + json.dumps(str(TEMPLATES / "status.js"))))
    done = subprocess.run([binary, "-e", body], capture_output=True, text=True, timeout=60, env=dict(os.environ, TZ="UTC"))      # FC-31.6g1: the zone is the test's own
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    seen = json.loads(done.stdout.strip().splitlines()[-1])
    return seen if raw else compact(seen)      # (row 79: unless ``raw``, the shown times read as 24-hour; the format is pinned in test_page_clock)


DOCS_SCENARIO = FAKE_DOM + r"""
const GUIDES=JSON.parse(fs.readFileSync('GUIDES','utf8'));
function boot(opts){
  Object.keys(ids).forEach(k=>delete ids[k]);doc.listeners={};
  const w={location:{hash:opts.hash||''},listeners:{},addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);},scrollTo(){}};
  const docs=opts.docs||GUIDES.guides;
  const fetchImpl=async(url)=>{calls.push(url);if(opts.fail)return response(500,{});
    if(url==='/api/v1/docs')return response(200,{source:'checkout',note:'From the repository.',documents:docs.filter(Boolean).map(g=>({id:g.id,title:g.title,path:'docs/'+g.id+'.md',origin:'shipped',author:null,lint:'clean',findings:0}))});
    const found=docs.find(g=>g&&url==='/api/v1/docs/'+g.id);return found?response(200,found):response(404,{});};
  doc.getElementById('docs-results').hidden=true;doc.getElementById('docs-unavailable').hidden=true;
  new Function('document','window','fetch',fs.readFileSync('DOCS','utf8'))(doc,w,fetchImpl);
  return w;
}
const calls=[];
const E=id=>doc.getElementById(id);
const key=(k,extra)=>(doc.listeners.keydown||[]).forEach(f=>f(Object.assign({key:k,target:E('main'),preventDefault(){prevented.push(k);}},extra||{})));
const prevented=[];
const hashTo=(w,h)=>{w.location.hash=h;(w.listeners.hashchange||[]).forEach(f=>f());};
const chapters=()=>E('docs-chapters').children.filter(n=>n.tag==='a').map(a=>({text:a.textContent,href:a.getAttribute('href'),current:a.getAttribute('aria-current')||null}));
const article=()=>({title:E('docs-article').children.find(n=>n.tag==='h2').textContent,sections:all(E('docs-article'),n=>n.tag==='h3').map(h=>h.textContent)});
const toc=()=>E('docs-toc').children.filter(n=>n.tag==='a').map(a=>({text:a.textContent,href:a.getAttribute('href')}));
const results=()=>({hidden:E('docs-results').hidden,links:all(E('docs-results'),n=>n.tag==='a').map(a=>({href:a.getAttribute('href'),text:a.textContent,marks:all(a,m=>m.tag==='mark').map(m=>m.textContent)})),text:E('docs-results').textContent});
(async()=>{
  const out={};
  // 1. the first guide opens by default; the list, the article and "On this page" are drawn from the data
  let w=boot({});await sleep(30);
  out.start={chapters:chapters(),article:article(),toc:toc(),state:E('docs-state').textContent,unavailable:E('docs-unavailable').hidden,calls:calls.slice()};
  // 2. the hash chooses the guide (and a section); an unknown one falls back to the first guide
  hashTo(w,'#approve-a-script');await sleep(30);out.approve={article:article(),current:chapters().filter(c=>c.current).map(c=>c.text)};
  hashTo(w,'#ask-for-work/confirm');await sleep(30);out.section={article:article(),current:chapters().filter(c=>c.current).map(c=>c.text)};
  hashTo(w,'#nonsense');await sleep(30);out.unknown={article:article(),current:chapters().filter(c=>c.current).map(c=>c.text)};
  w=boot({hash:'#read-status'});await sleep(30);out.fromAddress={article:article(),current:chapters().filter(c=>c.current).map(c=>c.text)};
  // 3. search: every word must appear; the match is marked; a link goes to the section; nothing found says so
  const input=E('docs-search');
  input.value='authenticator code';(input.listeners.input||[]).forEach(f=>f());await sleep(60);out.search=results();
  input.value='zzzzqq';(input.listeners.input||[]).forEach(f=>f());await sleep(60);out.none=results();
  input.value='  ';(input.listeners.input||[]).forEach(f=>f());out.blank=results();
  input.value='STEP';(input.listeners.input||[]).forEach(f=>f());await sleep(60);out.caseless=results().links.length>0;
  // 4. Escape closes the results and clears the box; / and Ctrl+K focus it; / is left alone while typing
  const focused=[];input.focus=()=>focused.push('search');input.select=()=>{};
  input.value='script';(input.listeners.input||[]).forEach(f=>f());await sleep(60);out.beforeEscape=results().hidden;
  key('Escape');out.afterEscape={hidden:results().hidden,value:input.value};
  key('/');out.slash={focused:focused.slice(),prevented:prevented.slice()};
  key('/',{target:Object.assign(new Node_('input'),{tagName:'INPUT'})});out.slashTyping=focused.length;
  key('k',{ctrlKey:true});out.ctrlK=focused.length;
  key('K',{metaKey:true});out.metaK=focused.length;
  // 5. a damaged file shows less and never breaks the page; no file at all says so in words
  const damaged=[{id:'good',title:'Good',summary:'s',sections:[{id:'a',title:'A',blocks:[{type:'p',text:'hello <b>x</b>'},{type:'bogus',text:'no'},{type:'steps',items:[1,'two']}]},{id:'A bad id',title:'Bad',blocks:[]}]},{id:'../x',title:'Evil'},{id:'good',title:'Duplicate'},null];
  w=boot({docs:damaged});await sleep(30);
  out.damaged={chapters:chapters().map(c=>c.text),article:article(),blocks:all(E('docs-article'),n=>n.tag==='p'||n.tag==='li').map(n=>n.textContent),bold:all(E('docs-article'),n=>n.tag==='b').length};
  w=boot({fail:true});await sleep(30);
  out.failed={unavailable:E('docs-unavailable').hidden,state:E('docs-state').textContent,article:E('docs-article').textContent};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class DocsBehaviorTests(unittest.TestCase):
    def test_the_page_draws_the_guides_and_follows_the_address_and_search(self) -> None:
        seen = run_node(self, DOCS_SCENARIO)
        start = seen["start"]
        listed = sorted(GUIDE_TITLES, key=str.lower)                                                        # (issue row 88: A to Z; the first in the index still opens)
        self.assertEqual(listed, [item["text"] for item in start["chapters"]])
        self.assertEqual(["page" if title == "Sign in" else None for title in listed], [item["current"] for item in start["chapters"]])
        self.assertEqual("#sign-in", start["chapters"][listed.index("Sign in")]["href"])
        self.assertEqual("Sign in", start["article"]["title"])
        self.assertEqual(["Ways to sign in", "Sign in with your password", "Password rules", "Show your password", "Sign in with a setup code", "Set up with a code", "Sign in with your identity provider", "Use an access token",
                          "Use an access token instead", "Projects need sign-in", "Sign in at a signed-in address to see your projects",
                          "For the Work page and scripts", "Your browser did not send a sign-in", "Nothing at this address", "This controller does not serve this address",
                          "Add it to your phone's home screen", "Sign out", "Emergency sign-in", "If something goes wrong"], start["article"]["sections"])
        self.assertEqual(start["article"]["sections"], [item["text"] for item in start["toc"]])
        self.assertEqual("#sign-in/sign-in-with-your-password", start["toc"][1]["href"])
        self.assertEqual("", start["state"])
        self.assertTrue(start["unavailable"])
        self.assertEqual(["/api/v1/docs", "/api/v1/docs/sign-in"], start["calls"])                      # (the index and the open document; nothing else is requested)
        self.assertEqual(("Approve a skill or script", ["Approve a skill or script"]), (seen["approve"]["article"]["title"], seen["approve"]["current"]))
        self.assertEqual(("Ask for work", ["Ask for work"]), (seen["section"]["article"]["title"], seen["section"]["current"]))
        self.assertEqual(("Sign in", ["Sign in"]), (seen["unknown"]["article"]["title"], seen["unknown"]["current"]))
        self.assertEqual(("Read the Status page", ["Read the Status page"]), (seen["fromAddress"]["article"]["title"], seen["fromAddress"]["current"]))
        found = seen["search"]
        self.assertFalse(found["hidden"])
        self.assertTrue(found["links"])
        self.assertTrue(all(re.fullmatch(r"#[a-z0-9-]+(/[a-z0-9-]+)?", link["href"]) for link in found["links"]))
        self.assertTrue(any("authenticator" in " ".join(link["marks"]).lower() for link in found["links"]))      # the words found are marked
        self.assertIn("No document mentions that", seen["none"]["text"])
        self.assertEqual({"hidden": True, "links": [], "text": ""}, seen["blank"])
        self.assertTrue(seen["caseless"])
        self.assertFalse(seen["beforeEscape"])
        self.assertEqual({"hidden": True, "value": ""}, seen["afterEscape"])                              # Escape closes the search and clears it
        self.assertEqual({"focused": ["search"], "prevented": ["Escape", "/"]}, seen["slash"])
        self.assertEqual(1, seen["slashTyping"])                                                          # (typing a slash in a field is left alone)
        self.assertEqual(2, seen["ctrlK"])
        self.assertEqual(3, seen["metaK"])

    def test_a_damaged_file_shows_less_and_an_unreadable_one_says_so(self) -> None:
        seen = run_node(self, DOCS_SCENARIO)
        damaged = seen["damaged"]
        self.assertEqual(["Good"], damaged["chapters"])                                                   # (a bad id, a duplicate and a null are left out)
        self.assertEqual({"title": "Good", "sections": ["A"]}, damaged["article"])
        self.assertEqual(["s", "hello <b>x</b>", "two"], damaged["blocks"])                               # (shown as plain text; an unknown block and a non-text item are dropped)
        self.assertEqual(0, damaged["bold"])                                                              # (markup in a guide is text, never an element)
        self.assertFalse(seen["failed"]["unavailable"])
        self.assertEqual("The documents could not be loaded.", seen["failed"]["state"])
        self.assertIn("The documents are not available", seen["failed"]["article"])


class EyeButtonTests(unittest.TestCase):
    def test_every_password_field_in_every_page_has_the_same_show_hide_button(self) -> None:
        total = 0
        for page in PAGES_WITH_PASSWORDS:
            html = page_text(page)
            fields = re.findall(r'<input id="([^"]+)"[^>]*type="password"[^>]*>', html)
            self.assertEqual(len(re.findall(r'type="password"', html)), len(fields), page)
            self.assertTrue(fields, page)
            for field in fields:
                total += 1
                with self.subTest(page, field=field):
                    self.assertRegex(html, rf'<span class="pw"><input id="{field}"[^>]*type="password"[^>]*><button type="button" class="eye" aria-pressed="false" aria-label="Show [a-z ]+" '
                                           rf'aria-controls="{field}"(?: data-eye-name="[a-z ]+")? title="Show [a-z ]+"><svg class="ic eye-open"')
        self.assertGreaterEqual(total, 15)      # (sign-in, setup, token, emergency, account, admin, skills step-up ...)
        self.assertEqual(total, sum(len(re.findall(r'class="eye"', page_text(page))) for page in PAGES_WITH_PASSWORDS))
        self.assertNotIn('type="password"', page_text("docs.html"))

    def test_the_named_fields_of_the_contract_are_covered(self) -> None:
        text = {page: page_text(page) for page in PAGES_WITH_PASSWORDS}
        for page, field in (("sign-in.html", "sign-in-password"), ("sign-in.html", "setup-password"), ("sign-in.html", "setup-again"), ("sign-in.html", "token-input"), ("admin.html", "emergency-input"),
                            ("account.html", "pw-current"), ("account.html", "pw-new"), ("account.html", "pw-again"), ("account.html", "auth-start-password"), ("account.html", "auth-off-password"),
                            ("skills.html", "stepup-password"), ("agent-map.html", "map-sheet-password")):
            self.assertIn(f'aria-controls="{field}"', text[page], f"{page}: {field}")
        admin_js = (TEMPLATES / "admin.js").read_text()
        self.assertIn("ForgeEye.field(input)", admin_js)         # the admin page's own password fields (drawn by the script) get the same button

    def test_the_button_is_a_44_pixel_target_and_one_shared_script_flips_it(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        self.assertRegex(css, r"button\.eye\{[^}]*min-block-size:44px;min-inline-size:44px")
        self.assertIn("button.eye[aria-pressed=true] .eye-closed{display:block}", css)
        theme = (TEMPLATES / "theme.js").read_text()
        self.assertEqual(1, len(re.findall(r"function flipEye", theme)))
        for name in ("dashboard.js", "agent-map.js", "sign-in.js", "account.js", "skills.js", "status.js", "review.js", "shell.js", "sidebar.js"):
            self.assertNotIn("Show password", (TEMPLATES / name).read_text(), name)      # (no second implementation anywhere)

    def test_pressing_it_shows_and_hides_the_field_and_a_sent_form_hides_it_again(self) -> None:
        scenario = FAKE_DOM + r"""
Node_.prototype.closest=function(sel){for(let n=this;n;n=n.parent){if(sel==='.eye'&&n.className==='eye')return n;}return null;};
const SRC=fs.readFileSync('THEME','utf8');
const input=new Node_('input');input.id='pw';input.type='password';input.value='correct horse';
const button=new Node_('button');button.className='eye';button.setAttribute('aria-controls','pw');button.setAttribute('aria-pressed','false');button.setAttribute('aria-label','Show password');
const byId={pw:input};
const d={documentElement:new Node_('html'),readyState:'complete',listeners:{},getElementById:id=>byId[id]||null,createElement:t=>new Node_(t),
  addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);},querySelectorAll:()=>[button].filter(b=>b.getAttribute('aria-pressed')==='true')};
const w={listeners:{},addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);}};
new Function('document','window',SRC)(d,w);
const state=()=>({type:input.type,pressed:button.getAttribute('aria-pressed'),label:button.getAttribute('aria-label'),value:input.value});
const out={start:state()};
const click=()=>d.listeners.click.forEach(f=>f({target:button}));
click();out.shown=state();click();out.hidden=state();
click();(d.listeners.submit||[]).forEach(f=>f({}));out.afterSubmit=state();
click();(w.listeners.pagehide||[]).forEach(f=>f({}));out.afterLeave=state();
// a click on something else does nothing
d.listeners.click.forEach(f=>f({target:new Node_('p')}));out.other=state();
// a field a script draws later gets the same wrapper and button
const later=new Node_('input');later.type='password';
const wrap=w.ForgeEye.field(later);
const eye=wrap.children.find(n=>n.tag==='button');
out.field={wrap:wrap.className,first:wrap.children[0]===later,button:{cls:eye.className,controls:eye.getAttribute('aria-controls'),pressed:eye.getAttribute('aria-pressed'),label:eye.getAttribute('aria-label'),type:eye.getAttribute('type')},idGiven:later.id!==''};
console.log(JSON.stringify(out));process.exit(0);
"""
        seen = run_node(self, scenario)
        self.assertEqual({"type": "password", "pressed": "false", "label": "Show password", "value": "correct horse"}, seen["start"])
        self.assertEqual({"type": "text", "pressed": "true", "label": "Hide password", "value": "correct horse"}, seen["shown"])      # (what the field holds never changes)
        self.assertEqual(seen["start"], seen["hidden"])
        self.assertEqual(seen["start"], seen["afterSubmit"])
        self.assertEqual(seen["start"], seen["afterLeave"])
        self.assertEqual(seen["start"], seen["other"])
        self.assertEqual(("pw", True, True), (seen["field"]["wrap"], seen["field"]["first"], seen["field"]["idGiven"]))
        self.assertEqual({"cls": "eye", "controls": seen["field"]["button"]["controls"], "pressed": "false", "label": "Show password", "type": "button"}, seen["field"]["button"])


STATUS_VIEWS = SHELL_DOM + r"""
const ACTIVE=[{task_id:'T-Q1',display_name:'Item Q1',repository_id:'example/one',state:'QUEUED',current_attempt:0,attempt_limit:3,why:'Waits for: <b>Step one</b> (running).'},{task_id:'T-Q2',display_name:'Item Q2',repository_id:'example/one',state:'QUEUED',current_attempt:0,attempt_limit:3},
  {task_id:'T-R1',display_name:'Item R1',repository_id:'example/one',state:'REWORK',current_attempt:1,attempt_limit:3,why:'The code checks did not pass.'},{task_id:'T-RUN',display_name:'Item RUN',repository_id:'example/one',state:'RUNNING',current_attempt:1,attempt_limit:3,why:'must not show'},
  {anonymous:true,state:'REWORK',updated_at:'t'}];
const EVENT=(id,kind,label,sentence)=>({audit_id:id,occurred_at:'2026-10-20T10:0'+id+':00+00:00',kind:kind,kind_label:label,sentence:sentence});
const KINDS=[{kind:'cancellation',label:'Cancellations'},{kind:'failure',label:'Failures and refusals'}];
const LOGROWS=[{audit_id:5,occurred_at:'2026-10-20T10:05:00+00:00',kind:'cancellation',kind_label:'Cancellations',sentence:'x',outcome:'canceled',by:'Sam Rivera',what:'Replaced by <b>a new plan</b>.',work_item:'Resize product images',thread_link:'/work/pj-0123456789abcdef/m-0123456789abcdef'},
  {audit_id:4,occurred_at:'2026-10-20T10:04:00+00:00',kind:'failure',kind_label:'Failures',sentence:'y',outcome:'failed',by:'Controller',what:'The allowed repair attempts ran out.',work_item:'Not recorded'}];
const eventsFor=url=>{
  if(url.includes('log=')){const w=(/log=([a-z]+)/.exec(url)||[])[1];return response(200,{data:{events:w==='all'?LOGROWS:LOGROWS.filter(e=>e.outcome===w),has_more:true,kind:null,log:w},meta:{}});}
  const all_=[EVENT(1,'cancellation','Cancellations','A task was canceled (T-Q1).'),EVENT(2,'failure','Failures and refusals','A worker could not be stopped (T-RUN).'),EVENT(3,'cancellation','Cancellations','A request was cancelled.')];
  const wanted=(/kind=([a-z]+)/.exec(url)||[])[1];
  return response(200,{data:{events:wanted?all_.filter(e=>e.kind===wanted):all_,has_more:false,kind:wanted||null,kinds:KINDS},meta:{}});
};
const rowsOf=()=>all(ids.active,n=>n.tag==='tr'&&n.kids.some(k=>k.tag==='td')).map(r=>r.kids.filter(k=>k.tag==='td')[0].textContent);
const whyHead=()=>all(ids.active,n=>n.tag==='th').map(n=>n.textContent);
const whyCells=()=>all(ids.active,n=>n.tag==='tr'&&n.kids.some(k=>k.tag==='td')).map(r=>r.kids.filter(k=>k.tag==='td').map(c=>[c.dataset.label,c.textContent,c.className]).filter(c=>c[0]==='Why'||c[0]==='Retry position'));
const within=(root,id)=>all(root,n=>n.id===id)[0]||null;
const linkOf=label=>all(ids.counts,n=>n.tag==='a'&&n.getAttribute('data-count-view')===label)[0]||null;
(async()=>{
  const out={};
  const win=boot(['THEME','SHELL','STATUS'],'/status',{'/api/v1/session':SESSION([]),'/api/v1/health-summary':OKHEALTH(),'/api/v1/capacity':{data:{running:[],slots:{in_use:0,model_slots:1,worker_limit:1},recent_attempts:[]},meta:{}},
    '/api/v1/timeline':eventsFor,'/api/v1/fleet':{data:{activation_head:null,activation_heads:[],qualifications:[]},meta:{}},
    '/api/v1/dashboard':{data:{local_integration:[],publications:[],work_counts:{QUEUED:2,REWORK:1,CANCELED:3,RUNNING:1,READY:0,HUMAN_APPROVAL_REQUIRED:1},active_tasks:ACTIVE},meta:{collected_at:'t',audit_high_watermark:1}}});
  await sleep(150);
  win.ForgeCards.get('counts').set(true);await sleep(80);
  out.linked=['QUEUED','REWORK','CANCELED','RUNNING','READY','HUMAN_APPROVAL_REQUIRED'].map(label=>({label:label,link:!!linkOf(label),href:linkOf(label)?linkOf(label).getAttribute('href'):null}));
  out.words=(all(ids.counts,n=>n.tag==='a').map(a=>a.getAttribute('aria-label')));
  out.cardsBefore={active:win.ForgeCards.isOpen('active'),events:win.ForgeCards.isOpen('events')};
  // Waiting to start: the Active work items card opens showing only those items, with a way back
  linkOf('QUEUED').click();await sleep(120);
  out.queued={open:win.ForgeCards.isOpen('active'),rows:rowsOf(),head:whyHead(),why:whyCells(),bold:all(ids.active,n=>n.tag==='b').length,bar:within(ids.active,'active-filter')?within(ids.active,'active-filter').textContent:null,role:within(ids.active,'active-filter')?within(ids.active,'active-filter').getAttribute('role'):null};
  within(ids.active,'active-filter-clear').click();out.cleared={rows:rowsOf(),head:whyHead(),why:whyCells(),bar:!!within(ids.active,'active-filter')};
  // Needs a fix
  linkOf('REWORK').click();await sleep(60);out.repair={rows:rowsOf(),head:whyHead(),why:whyCells(),bar:within(ids.active,'active-filter').textContent};
  within(ids.active,'active-filter-clear').click();
  // Canceled: the Recent events card opens showing only cancellations (the cancellation log), and says what the records do not hold
  const before=fetches.length;
  const askedAll=fetches.slice(0,before).map(f=>f.url).filter(u=>u.includes('log='));
  const rowText=()=>all(ids['status-log-table'],n=>n.tag==='tr'&&n.kids.some(k=>k.tag==='td')).map(r=>r.kids.filter(k=>k.tag==='td').map(c=>c.textContent));
  out.logAll={asked:askedAll,headers:all(ids['status-log-table'],n=>n.tag==='th').map(n=>n.textContent),rows:rowText().length,more:ids['status-log-table'].textContent.includes('Older entries are in Recent events.')};
  linkOf('CANCELED').click();await sleep(150);
  out.canceled={asked:fetches.slice(before).map(f=>f.url).filter(u=>u.startsWith('/api/v1/timeline')),rows:rowText(),
    pills:all(ids['status-log-table'],n=>n.className&&n.className.split(' ').includes('pill')).map(n=>n.className+'|'+n.textContent),
    bold:all(ids['status-log-table'],n=>n.tag==='b').length,links:all(ids['status-log-table'],n=>n.tag==='a').map(a=>a.getAttribute('href')),
    events:all(ids.events,n=>n.tag==='li').length,meta:ids['events-meta'].textContent};
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class StatusViewTests(unittest.TestCase):
    def test_three_more_counts_lead_to_filtered_views_and_the_rest_stay_numbers(self) -> None:
        seen = run_node(self, STATUS_VIEWS)
        linked = {item["label"]: item for item in seen["linked"]}
        self.assertEqual({"QUEUED", "REWORK", "CANCELED"}, {label for label, item in linked.items() if item["link"]})      # (the waiting-for-your-decision link is covered in test_status_links)
        self.assertEqual({"QUEUED": "#card-active", "REWORK": "#card-active", "CANCELED": "#status-log"}, {label: item["href"] for label, item in linked.items() if item["link"]})
        self.assertFalse(linked["RUNNING"]["link"])
        self.assertFalse(linked["READY"]["link"])              # a count of zero is never a link
        self.assertIn("2 waiting to start: show only those active requests", seen["words"])
        self.assertIn("1 needing a fix: show only those active requests", seen["words"])
        self.assertIn("3 canceled: show the cancellation log", seen["words"])
        self.assertEqual({"active": False, "events": False}, seen["cardsBefore"])

    def test_waiting_to_start_and_bounded_repair_show_only_their_own_items_with_a_way_back(self) -> None:
        seen = run_node(self, STATUS_VIEWS)
        self.assertTrue(seen["queued"]["open"])
        self.assertEqual(["Item Q1", "Item Q2"], seen["queued"]["rows"])
        self.assertIn('Showing only tasks that are "Waiting to start" (2 of the 5 listed here).', seen["queued"]["bar"])
        self.assertEqual("status", seen["queued"]["role"])
        self.assertEqual(["Item Q1", "Item Q2", "Item R1", "Item RUN", "a task in a project not shared with you"], seen["cleared"]["rows"])
        self.assertFalse(seen["cleared"]["bar"])
        self.assertEqual(["Item R1", "a task in a project not shared with you"], seen["repair"]["rows"])
        self.assertIn('"Needs a fix" (2 of the 5 listed here)', seen["repair"]["bar"])

    def test_the_two_filtered_views_say_why_per_item_and_the_unfiltered_table_has_no_why_column(self) -> None:
        seen = run_node(self, STATUS_VIEWS)
        self.assertEqual(["Task", "Repository", "Controller state", "Retry position", "Why"], seen["queued"]["head"])
        self.assertEqual(["Task", "Repository", "Controller state", "Retry position", "Why"], seen["repair"]["head"])
        self.assertEqual(["Task", "Repository", "Controller state", "Retry position"], seen["cleared"]["head"])      # (unfiltered: unchanged)
        self.assertEqual([["Retry position", "0 of 3", "attempt"], ["Why", "Waits for: <b>Step one</b> (running).", "why-cell"]], seen["queued"]["why"][0])
        self.assertEqual(0, seen["queued"]["bold"])                                                                     # (the reason is text, never markup)
        self.assertEqual(["Why", "Not recorded", "why-cell"], seen["queued"]["why"][1][1])                                      # (the record says nothing)
        self.assertEqual(["Why", "The code checks did not pass.", "why-cell"], seen["repair"]["why"][0][1])
        self.assertEqual([["Retry position", "not shown", "attempt"], ["Why", "not shown", "why-cell"]], seen["repair"]["why"][1])      # (a hidden row)
        self.assertTrue(all(len(cells) == 1 and cells[0][0] == "Retry position" for cells in seen["cleared"]["why"]))

    def test_canceled_opens_the_cancellation_log_table_with_who_and_what_as_text(self) -> None:
        seen = run_node(self, STATUS_VIEWS)
        self.assertTrue(any("log=all" in url and "limit=25" in url for url in seen["logAll"]["asked"]))      # every cycle reads the log, All by default
        self.assertEqual(["When", "Request", "Outcome", "By", "What happened"], seen["logAll"]["headers"])
        self.assertEqual(2, seen["logAll"]["rows"])
        self.assertTrue(seen["logAll"]["more"])
        canceled = seen["canceled"]
        self.assertTrue(any("log=canceled" in url for url in canceled["asked"]))
        self.assertFalse(any("kind=cancellation" in url for url in canceled["asked"]))                    # the log no longer uses the events filter
        self.assertEqual([["2026-10-20 10:05", "Resize product images", "\u2715 Canceled", "Sam Rivera", "Replaced by <b>a new plan</b>."]], canceled["rows"])
        self.assertEqual(0, canceled["bold"])                                                              # a typed reason is text, never markup
        self.assertEqual(["pill|\u2715 Canceled"], canceled["pills"])
        self.assertEqual(["/work/pj-0123456789abcdef/m-0123456789abcdef"], canceled["links"])
        self.assertNotIn("do not say who", canceled["meta"])
        self.assertNotIn("cancellation log", canceled["meta"])

    def test_nothing_in_the_source_says_the_records_do_not_say_who(self) -> None:
        for path in list((SOURCE / "src").rglob("*.*")):
            if path.suffix in {".py", ".js", ".html", ".json", ".md"}:
                self.assertNotIn("do not say who", path.read_text(errors="ignore"), str(path))

    def test_a_cancellation_and_a_failure_differ_by_mark_and_color_not_color_alone(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        cancel = re.search(r"\.activity li\[data-kind=cancellation\]>\.quiet::before\{content:\"(\\[0-9A-Fa-f]+)[^\"]*\";color:var\((--[a-z-]+)\)", css)
        failure = re.search(r"\.activity li\[data-kind=failure\]>\.quiet::before\{content:\"(\\[0-9A-Fa-f]+)[^\"]*\";color:var\((--[a-z-]+)\)", css)
        self.assertTrue(cancel and failure)
        self.assertNotEqual(cancel.group(1), failure.group(1))
        self.assertNotEqual(cancel.group(2), failure.group(2))
        timeline = (SOURCE / "src" / "forgecommand" / "timeline.py").read_text()
        self.assertIn('"cancellation": "Cancellations"', timeline)
        self.assertIn('"failure": "Failures and refusals"', timeline)      # (told apart in words too)

    def test_a_phone_table_label_keeps_its_width_so_it_never_breaks_inside_a_word(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        self.assertIn(".table-wrap td::before{content:attr(data-label);flex:none;", css)


COUNT_CARDS = SHELL_DOM + r"""
const pushed=[];
function win(pathname){const w={sessionStorage:{getItem:k=>store[k]??null,setItem:(k,v)=>{store[k]=v;}},crypto:{getRandomValues:a=>{for(let i=0;i<a.length;i++)a[i]=i+1;return a;}},location:{pathname,hash:''},listeners:{},
  addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);},history:{pushState(s,t,url){pushed.push(url);w.location.pathname=url;}}};return w;}
const ACTIVE=[{task_id:'T-Q1',display_name:'Item Q1',repository_id:'example/one',state:'QUEUED',current_attempt:0,attempt_limit:3},{task_id:'T-R1',display_name:'Item R1',repository_id:'example/one',state:'REWORK',current_attempt:1,attempt_limit:3}];
const EV=(id,kind)=>({audit_id:id,occurred_at:'2026-10-20T10:0'+id+':00+00:00',kind:kind,kind_label:kind,sentence:'A '+kind+'.'});
const LOG=[{audit_id:5,occurred_at:'2026-10-20T10:05:00+00:00',kind:'cancellation',kind_label:'c',sentence:'x',outcome:'canceled',by:'A person',what:'No reason was given.',work_item:'Name one'},{audit_id:4,occurred_at:'2026-10-20T10:04:00+00:00',kind:'failure',kind_label:'f',sentence:'y',outcome:'failed',by:'Controller',what:'Starting a worker failed.',work_item:'Name two'}];
let logMode='ok';
const timeline=url=>{if(url.includes('log=')){if(logMode==='fail')return response(500,{});const w=(/log=([a-z]+)/.exec(url)||[])[1];return response(200,{data:{events:w==='all'?LOG:LOG.filter(e=>e.outcome===w),has_more:false,kind:null,log:w},meta:{}});}
  const k=(/kind=([a-z]+)/.exec(url)||[])[1];const all_=[EV(1,'cancellation'),EV(2,'failure')];return response(200,{data:{events:k?all_.filter(e=>e.kind===k):all_,has_more:false,kind:k||null,kinds:[{kind:'cancellation',label:'Cancellations'},{kind:'failure',label:'Failures'}]},meta:{}});};
const snap=(counts,effective)=>({data:{local_integration:[],publications:[],work_counts:counts,work_counts_effective:effective,active_tasks:ACTIVE},meta:{collected_at:'t',audit_high_watermark:1}});
const routes=dash=>({'/api/v1/session':SESSION([]),'/api/v1/health-summary':OKHEALTH(),'/api/v1/capacity':{data:{running:[],slots:{in_use:0,model_slots:1,worker_limit:1},recent_attempts:[]},meta:{}},
  '/api/v1/timeline':timeline,'/api/v1/fleet':{data:{activation_head:null,activation_heads:[],qualifications:[]},meta:{}},'/api/v1/decisions':{decisions:[]},'/api/v1/dashboard':dash});
const fresh=()=>{Object.keys(ids).forEach(k=>delete ids[k]);timers.length=0;fetches=[];pushed.length=0;};
const L=['CANCELED','QUEUED','REWORK','HUMAN_APPROVAL_REQUIRED'];
const numbers=()=>L.map(l=>ids['count-card-'+l].textContent);
const pressed=()=>['all','canceled','failed'].filter(v=>ids['status-log-'+v].getAttribute('aria-pressed')==='true').join(',');
const logRows=()=>all(ids['status-log-table'],n=>n.tag==='tr'&&n.kids.some(k=>k.tag==='td')).map(r=>r.kids.filter(k=>k.tag==='td')[1].textContent);
const logUrls=()=>fetches.map(f=>f.url).filter(u=>u.includes('log='));
const rowsOf=()=>all(ids.active,n=>n.tag==='tr'&&n.kids.some(k=>k.tag==='td')).map(r=>r.kids.filter(k=>k.tag==='td')[0].textContent);
const filterBar=()=>all(ids.active,n=>n.id==='active-filter')[0]||null;
(async()=>{
  const out={};
  // 1. page open, every card closed: one snapshot read, four numbers, effective counts win; an absent key is 0
  let dash=snap({CANCELED:4,QUEUED:2,REWORK:1,HUMAN_APPROVAL_REQUIRED:3},{CANCELED:4,QUEUED:2,HUMAN_APPROVAL_APPROVED_NOT_MERGED:3});
  let win_=boot(['THEME','SHELL','STATUS'],'/status',routes(()=>response(200,dash)));await sleep(150);
  out.open={numbers:numbers(),reads:fetches.filter(f=>f.url.startsWith('/api/v1/dashboard')).length,cardsOpen:['counts','active','local'].map(k=>win_.ForgeCards.isOpen(k))};
  // 2. the first read fails: Not available, never 0; a later good read fills them, a later failed read keeps them
  fresh();let mode='fail';
  win_=boot(['THEME','SHELL','STATUS'],'/status',routes(()=>mode==='fail'?response(500,{}):response(200,snap({QUEUED:5},undefined))));await sleep(150);
  out.firstFail=numbers();
  mode='ok';await win_.ForgeShell.refreshNow();await sleep(150);out.goodRead=numbers();
  mode='fail';await win_.ForgeShell.refreshNow();await sleep(150);out.laterFail=numbers();
  // 3. each address applies its view on load
  const loads={};
  for(const [path,label] of [['/status/waiting','w'],['/status/repair','r'],['/status/canceled','c'],['/status/other','o']]){
    fresh();win_=boot(['THEME','SHELL','STATUS'],path,routes(()=>response(200,snap({QUEUED:1,REWORK:1,CANCELED:2},undefined))));await sleep(200);
    loads[label]={rows:rowsOf(),bar:!!filterBar(),active:win_.ForgeCards.isOpen('active'),events:win_.ForgeCards.isOpen('events'),kind:ids['events-kind'].value,log:pressed()};
  }
  out.loads=loads;
  // 4. a click pushes the address; popstate restores; /status clears; Show all and the events menu return to /status
  fresh();win_=boot(['THEME','SHELL','STATUS'],'/status',routes(()=>response(200,snap({QUEUED:1,REWORK:1,CANCELED:2},undefined))));await sleep(150);
  const pop=()=>(win_.listeners.popstate||[]).forEach(f=>f());
  const pop2=pop;
  ids['count-link-QUEUED'].click();await sleep(80);out.clickWaiting={pushed:pushed.slice(),rows:rowsOf(),bar:!!filterBar()};
  ids['count-link-CANCELED'].click();await sleep(120);out.clickCanceled={pushed:pushed.slice(),log:pressed(),asked:logUrls().pop(),rows:logRows()};
  win_.location.pathname='/status/repair';pop();await sleep(80);out.popRepair={rows:rowsOf(),log:pressed()};
  win_.location.pathname='/status';pop();await sleep(80);out.popStatus={bar:!!filterBar(),log:pressed(),rows:rowsOf()};
  ids['count-link-REWORK'].click();await sleep(60);pushed.length=0;
  all(ids.active,n=>n.id==='active-filter-clear')[0].click();out.showAll={pushed:pushed.slice(),path:win_.location.pathname};
  ids['count-link-CANCELED'].click();await sleep(100);pushed.length=0;
  ids['events-kind'].value='failure';(ids['events-kind'].listeners.change||[]).forEach(f=>f());out.menu={pushed:pushed.slice()};
  // 5. switching views from one address to the other starts from a clean view; a hash change leaves the chosen kind alone
  fresh();win_=boot(['THEME','SHELL','STATUS'],'/status/waiting',routes(()=>response(200,snap({QUEUED:1,REWORK:1,CANCELED:2},undefined))));await sleep(150);
  ids['count-link-CANCELED'].click();await sleep(120);out.waitingToCanceled={bar:!!filterBar(),log:pressed(),pushed:pushed.slice()};
  fresh();win_=boot(['THEME','SHELL','STATUS'],'/status/canceled',routes(()=>response(200,snap({QUEUED:1,REWORK:1,CANCELED:2},undefined))));await sleep(150);
  ids['count-link-QUEUED'].click();await sleep(120);out.canceledToWaiting={bar:!!filterBar(),log:pressed(),rows:rowsOf()};
  fresh();win_=boot(['THEME','SHELL','STATUS'],'/status',routes(()=>response(200,snap({QUEUED:1,REWORK:1,CANCELED:2},undefined))));await sleep(150);
  ids['events-kind'].value='failure';(ids['events-kind'].listeners.change||[]).forEach(f=>f());await sleep(80);
  win_.location.hash='#card-events';(win_.listeners.popstate||[]).forEach(f=>f());await sleep(80);out.hashPop={kind:ids['events-kind'].value};
  // 5b. the log's own buttons: each asks for its log= value; Canceled pushes its address, All and Failed push /status; Back restores
  fresh();win_=boot(['THEME','SHELL','STATUS'],'/status',routes(()=>response(200,snap({QUEUED:1,REWORK:1,CANCELED:2},undefined))));await sleep(150);
  out.btn={start:pressed(),rows:logRows()};
  ids['status-log-canceled'].click();await sleep(120);out.btn.canceled={pressed:pressed(),pushed:pushed.slice(),asked:logUrls().pop(),rows:logRows()};
  ids['status-log-failed'].click();await sleep(120);out.btn.failed={pressed:pressed(),pushed:pushed.slice(),asked:logUrls().pop(),rows:logRows()};
  ids['status-log-all'].click();await sleep(120);out.btn.all={pressed:pressed(),pushed:pushed.slice(),asked:logUrls().pop(),rows:logRows()};
  ids['status-log-canceled'].click();await sleep(120);win_.location.pathname='/status';pop2();await sleep(120);out.btn.back={pressed:pressed(),asked:logUrls().pop()};
  // 5c. the first log read fails: Not available; a later good read fills it; a later failed read keeps the rows
  fresh();logMode='fail';win_=boot(['THEME','SHELL','STATUS'],'/status',routes(()=>response(200,snap({QUEUED:1},undefined))));await sleep(150);
  out.logFail={first:ids['status-log-table'].textContent};
  logMode='ok';await win_.ForgeShell.refreshNow();await sleep(150);out.logFail.good=logRows();
  logMode='fail';await win_.ForgeShell.refreshNow();await sleep(150);out.logFail.later=logRows();logMode='ok';
  // 6. a present value that is not a number is "Not available"; an absent key stays 0
  fresh();win_=boot(['THEME','SHELL','STATUS'],'/status',routes(()=>response(200,snap({CANCELED:'many',QUEUED:3,REWORK:{}},undefined))));await sleep(150);out.badNumbers=numbers();
  // 7. the waiting-for-a-person card: no aria-label of its own, one decisions read per cycle, the Work page again at 0, a late read does not move it
  fresh();let reads=0;let decide=()=>response(200,{decisions:[{work_project_id:'pj-0123456789abcdef',message_id:'m-0123456789abcdef'}]});let waiting=2;
  const dr=routes(()=>response(200,snap({HUMAN_APPROVAL_REQUIRED:waiting},{HUMAN_APPROVAL_REQUIRED:waiting})));dr['/api/v1/decisions']=()=>{reads++;return decide();};
  win_=boot(['THEME','SHELL','STATUS'],'/status',dr);await sleep(150);const card=ids['count-link-HUMAN_APPROVAL_REQUIRED'];
  out.decision={href:card.getAttribute('href'),label:card.getAttribute('aria-label')||null,reads:reads};
  await win_.ForgeShell.refreshNow();await sleep(80);out.decision.readsAfterSecondCycle=reads;
  waiting=0;await win_.ForgeShell.refreshNow();await sleep(80);out.decision.hrefAtZero=card.getAttribute('href');
  let release=null;decide=()=>new Promise(r=>{release=()=>r(response(200,{decisions:[{work_project_id:'pj-0123456789abcdef',message_id:'m-0123456789abcdef'}]}));});
  waiting=1;await win_.ForgeShell.refreshNow();await sleep(60);waiting=0;await win_.ForgeShell.refreshNow();await sleep(60);if(release)release();await sleep(80);out.decision.hrefAfterLateRead=card.getAttribute('href');
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class CountCardTests(unittest.TestCase):
    def test_the_four_cards_are_real_links_in_the_markup_before_the_first_card(self) -> None:
        html = (TEMPLATES / "status.html").read_text()
        for href in ('href="/status/canceled"', 'href="/status/waiting"', 'href="/status/repair"', 'href="/work#needs-heading"'):
            self.assertIn(href, html)
        for words in ("Canceled", "Waiting to start", "Needs a fix", "Waiting for a person", "See the cancellation log", "See what is waiting", "See the repair", "Open the decisions"):
            self.assertIn(words, html)
        self.assertLess(html.index('id="status-counts"'), html.index('id="card-health"'))
        self.assertNotIn('id="boundary"', html)      # issue row 74: no private-information banner
        self.assertLess(html.index('id="status-counts"'), html.index("</main>"))

    def test_the_header_has_no_eyebrow_a_plain_subtitle_and_an_empty_live_region(self) -> None:
        html = (TEMPLATES / "status.html").read_text()
        self.assertNotIn("mode-note", html)
        self.assertNotIn("PRIVATE OPERATOR VIEW", html)
        self.assertIn('<p class="quiet">Counts and health for this installation.</p>', html)
        self.assertIn('<p id="state" role="status" aria-live="polite"></p>', html)
        self.assertIn(".masthead #state:empty,.masthead #docs-state:empty{position:absolute", (TEMPLATES / "dashboard.css").read_text())

    def test_account_skills_review_and_docs_have_the_reference_header(self) -> None:      # FC-31.6e2a (D-122)
        subtitles = {"account": "Your sign-in, password and preferences.", "skills": "What agents can use, and what they may run.",
                     "review": "One request: what was asked, what came back, and what happens next.", "docs": "The guides and operator reference that came with this release, and documents that were uploaded, synced or mounted."}
        for name, subtitle in subtitles.items():
            with self.subTest(name):
                html = (TEMPLATES / (name + ".html")).read_text()
                head = html[html.index('class="masthead"'):html.index("</div>", html.index('class="masthead"'))]
                self.assertNotIn("mode-note", html)
                self.assertNotIn("eyebrow", head)
                opening = REVIEW_OPENING if name == "review" else '</h1><p class="quiet">' + subtitle + "</p>"
                self.assertIn(opening + "<p id=", head)
                state = "docs-state" if name == "docs" else "state"
                self.assertRegex(head, r'<p id="' + state + r'" role="status" aria-live="polite"[^>]*>')
                self.assertNotIn("hidden", head[head.index('<p id="' + state):].split("</p>")[0].split(">")[0])
                if name in ("review", "docs"):
                    self.assertIn('<p id="' + state + '" role="status" aria-live="polite"></p>', head)
                else:
                    self.assertNotIn('id="boundary"', html)      # issue row 74: no private-information banner
        self.assertIn(".masthead #state:empty,.masthead #docs-state:empty{", (TEMPLATES / "dashboard.css").read_text())

    def test_admin_and_agent_map_have_the_reference_header_and_review_has_two_masthead_children(self) -> None:      # FC-31.6e2b (D-123)
        subtitles = {"admin": ("state", "Accounts, projects, models and sign-in for this installation."), "agent-map": ("map-state", "See which agents are online, busy or blocked."),
                     "review": ("state", "One request: what was asked, what came back, and what happens next.")}
        for name, (state, subtitle) in subtitles.items():
            with self.subTest(name):
                html = (TEMPLATES / (name + ".html")).read_text()
                head = html[html.index('class="masthead"'):html.index("<main")]
                self.assertNotIn('id="mode-note"', html)
                self.assertNotIn("PRIVATE OPERATOR VIEW", html)
                self.assertNotIn("eyebrow", head)
                opening = REVIEW_OPENING if name == "review" else '</h1><p class="quiet">' + subtitle + "</p>"
                self.assertIn(opening + "<p id=\"" + state + '"', head)
                self.assertRegex(head, r'<p id="' + state + r'" role="status" aria-live="polite"[^>]*>')
        admin = (TEMPLATES / "admin.html").read_text()
        self.assertLess(admin.index('id="boundary"'), admin.index("<main"))                  # (it says who may sign in at the workstation, so it stays above the page)
        self.assertIn('<p id="map-arrival" class="quiet" role="status" aria-live="polite"></p>', (TEMPLATES / "agent-map.html").read_text())
        self.assertGreater((TEMPLATES / "agent-map.html").read_text().index('id="map-arrival"'), (TEMPLATES / "agent-map.html").read_text().index('class="map-layout"'))
        self.assertIn(".masthead #map-state:empty", (TEMPLATES / "dashboard.css").read_text())
        review = (TEMPLATES / "review.html").read_text()
        masthead = review[review.index('class="masthead"'):review.index("<main")]
        depth, spans, opened = 0, [], 0
        for tag in re.finditer(r"<(/?)div\b", masthead):                                       # (the spans of the divs that sit directly in the masthead)
            if tag.group(1):
                depth -= 1
                if depth == 0:
                    spans.append((opened, tag.end()))
            else:
                if depth == 0:
                    opened = tag.start()
                depth += 1
        children = len(spans)
        first_has_link = 'id="back-link"' in masthead[spans[0][0]:spans[0][1]]
        self.assertEqual(2, children)
        self.assertTrue(first_has_link)

    def test_page_open_reads_the_snapshot_once_and_shows_all_four_numbers(self) -> None:
        seen = run_node(self, COUNT_CARDS)["open"]
        self.assertEqual(["4", "2", "0", "0"], seen["numbers"])      # (effective counts win: an approved-in-SHADOW step is not waiting for a person; an absent key is 0)
        self.assertEqual(1, seen["reads"])
        self.assertEqual([False, False, False], seen["cardsOpen"])

    def test_an_unknown_count_is_never_shown_as_zero_and_the_last_numbers_are_kept(self) -> None:
        seen = run_node(self, COUNT_CARDS)
        self.assertEqual(["Not available"] * 4, seen["firstFail"])
        self.assertEqual(["0", "5", "0", "0"], seen["goodRead"])
        self.assertEqual(["0", "5", "0", "0"], seen["laterFail"])

    def test_each_address_applies_its_view_on_load_and_an_unknown_one_applies_nothing(self) -> None:
        loads = run_node(self, COUNT_CARDS)["loads"]
        self.assertEqual({"rows": ["Item Q1"], "bar": True, "active": True, "events": False, "kind": "", "log": "all"}, loads["w"])
        self.assertEqual({"rows": ["Item R1"], "bar": True, "active": True, "events": False, "kind": "", "log": "all"}, loads["r"])
        self.assertEqual({"bar": False, "active": False, "events": False, "kind": "", "log": "canceled"}, {key: loads["c"][key] for key in ("bar", "active", "events", "kind", "log")})
        self.assertEqual({"active": False, "events": False, "kind": "", "bar": False, "log": "all"}, {key: loads["o"][key] for key in ("active", "events", "kind", "bar", "log")})

    def test_a_click_pushes_the_address_popstate_restores_and_the_way_back_returns_to_status(self) -> None:
        seen = run_node(self, COUNT_CARDS)
        self.assertEqual({"pushed": ["/status/waiting"], "rows": ["Item Q1"], "bar": True}, seen["clickWaiting"])
        self.assertEqual({"pushed": ["/status/waiting", "/status/canceled"], "log": "canceled", "asked": "/api/v1/timeline?log=canceled&limit=25", "rows": ["Name one"]}, seen["clickCanceled"])
        self.assertEqual({"rows": ["Item R1"], "log": "all"}, seen["popRepair"])
        self.assertEqual({"bar": False, "log": "all", "rows": ["Item Q1", "Item R1"]}, seen["popStatus"])
        self.assertEqual({"pushed": ["/status"], "path": "/status"}, seen["showAll"])
        self.assertEqual({"pushed": ["/status"]}, seen["menu"])

    def test_switching_from_one_view_to_another_starts_from_a_clean_view(self) -> None:
        seen = run_node(self, COUNT_CARDS)
        self.assertEqual({"bar": False, "log": "canceled", "pushed": ["/status/canceled"]}, seen["waitingToCanceled"])
        self.assertEqual({"bar": True, "log": "all", "rows": ["Item Q1"]}, seen["canceledToWaiting"])

    def test_the_logs_filters_ask_for_their_own_value_and_only_canceled_has_an_address(self) -> None:
        seen = run_node(self, COUNT_CARDS)["btn"]
        self.assertEqual({"start": "all", "rows": ["Name one", "Name two"]}, {key: seen[key] for key in ("start", "rows")})
        self.assertEqual({"pressed": "canceled", "pushed": ["/status/canceled"], "asked": "/api/v1/timeline?log=canceled&limit=25", "rows": ["Name one"]}, seen["canceled"])
        self.assertEqual({"pressed": "failed", "pushed": ["/status/canceled", "/status"], "asked": "/api/v1/timeline?log=failed&limit=25", "rows": ["Name two"]}, seen["failed"])
        self.assertEqual({"pressed": "all", "pushed": ["/status/canceled", "/status"], "asked": "/api/v1/timeline?log=all&limit=25", "rows": ["Name one", "Name two"]}, {key: seen["all"][key] for key in ("pressed", "pushed", "asked", "rows")})
        self.assertEqual({"pressed": "all", "asked": "/api/v1/timeline?log=all&limit=25"}, seen["back"])      # Back from /status/canceled restores All

    def test_a_failed_first_log_read_says_not_available_and_a_later_failure_keeps_the_rows(self) -> None:
        seen = run_node(self, COUNT_CARDS)["logFail"]
        self.assertEqual("Not available", seen["first"])
        self.assertEqual(["Name one", "Name two"], seen["good"])
        self.assertEqual(["Name one", "Name two"], seen["later"])

    def test_a_popstate_with_the_same_path_leaves_the_chosen_kind_alone(self) -> None:
        self.assertEqual({"kind": "failure"}, run_node(self, COUNT_CARDS)["hashPop"])

    def test_a_present_value_that_is_not_a_number_is_not_available(self) -> None:
        self.assertEqual(["Not available", "3", "Not available", "0"], run_node(self, COUNT_CARDS)["badNumbers"])

    def test_the_waiting_for_a_person_card_follows_the_newest_decision_with_one_read_a_cycle(self) -> None:
        seen = run_node(self, COUNT_CARDS)["decision"]
        self.assertEqual({"href": "/work/pj-0123456789abcdef/m-0123456789abcdef", "label": None}, {key: seen[key] for key in ("href", "label")})
        self.assertEqual((1, 2), (seen["reads"], seen["readsAfterSecondCycle"]))
        self.assertEqual("/work#needs-heading", seen["hrefAtZero"])
        self.assertEqual("/work#needs-heading", seen["hrefAfterLateRead"])


HEALTH_CARDS = SHELL_DOM + r"""
Node_.prototype.focus=function(){doc.activeElement=this;};
const pushed=[];
function win(pathname){const w={sessionStorage:{getItem:k=>store[k]??null,setItem:(k,v)=>{store[k]=v;}},crypto:{getRandomValues:a=>{for(let i=0;i<a.length;i++)a[i]=i+1;return a;}},location:{pathname,hash:''},listeners:{},
  addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);},history:{pushState(s,t,url){pushed.push(url);w.location.pathname=url;}}};return w;}
const R=(area,level,extra)=>Object.assign({area:area,label:area+' label',state_word:level==='ok'?'Healthy':(level==='red'?'Problem now':'Soon'),level:level,sentence:area+' sentence.',action:level==='ok'?null:area+' action.',facts:{}},extra||{});
const ALLOK=()=>[R('controller','ok'),R('model_servers','ok'),R('qualification','ok'),R('cloud','ok'),R('planner','ok'),R('listener','ok'),R('disk_memory','ok')];
const NOW=()=>({data:{running:[],slots:{in_use:1,model_slots:2,worker_limit:2},recent_attempts:[]},meta:{}});
const WORKER={task_id:'T-1',attempt_number:1,role:'implementation',capability_id:'c',started_at:'2026-10-20T10:00:00+00:00',elapsed_seconds:5000,last_activity_seconds:5000,stale_after_seconds:600,state:'RUNNING',activity_source:'agent'};
let rows=ALLOK(),capacity=NOW(),healthStatus=200,capStatus=200;
const fresh=()=>{Object.keys(ids).forEach(k=>delete ids[k]);timers.length=0;fetches=[];pushed.length=0;};
const routes=(actions,session)=>{const r={'/api/v1/health-summary':()=>healthStatus===200?response(200,OKHEALTH({rows:rows})):response(500,{}),'/api/v1/capacity':()=>capStatus===200?response(200,capacity):response(500,{}),
  '/api/v1/timeline':{data:{events:[],kinds:[],has_more:false},meta:{}},'/api/v1/fleet':{data:{activation_head:null,activation_heads:[],qualifications:[]},meta:{}},'/api/v1/decisions':{decisions:[]},
  '/api/v1/dashboard':{data:{local_integration:[],publications:[],work_counts:{},active_tasks:[]},meta:{collected_at:'t',audit_high_watermark:1}},'/api/v1/job-lists':{schema_version:'1.0',jobs:null}};
  r['/api/v1/session']=session!==false?SESSION(actions||[]):()=>response(404,{schema_version:'1.0',error:'not_found'});return r;};      // (the read-only listener's own 404)
const start=async(actions,session)=>{fresh();const w=boot(['THEME','SHELL','STATUS'],'/status',routes(actions,session));await sleep(200);return w;};
const E=id=>doc.getElementById(id);
const icon=id=>E('hc-'+id+'-pill').children[0];const card=id=>({pill:E('hc-'+id+'-pill').children[1].textContent,cls:E('hc-'+id+'-pill').className,text:E('hc-'+id+'-text').textContent});
const icons=()=>({controller:[icon('controller').textContent,icon('controller').attrs['aria-hidden']],workers:[icon('workers').textContent,icon('workers').attrs['aria-hidden']],models:[icon('models').textContent,icon('models').attrs['aria-hidden']]});
const cards=()=>({controller:card('controller'),workers:card('workers'),models:card('models'),othersHidden:E('health-others').hidden,others:E('health-others-text').textContent,link:E('hc-workers-link').hidden});
const seenText=[];const note=c=>{seenText.push(JSON.stringify(c));return c;};
(async()=>{
  const out={};
  // 2. everything ok
  let w=await start(['jobs.qualify']);out.allOk=note(cards());
  out.icons=icons();
  // 3. controller red; a job row amber: each card is that row's words
  rows=[R('controller','red'),R('model_servers','ok'),R('job_planner','amber'),R('cloud','ok')];w=await start([]);out.redAmber=note(cards());out.redIcons=icons();
  // 3b. red before amber, then row order
  rows=[R('model_servers','amber'),R('job_a','amber'),R('key_b','red'),R('planner','red'),R('controller','ok')];w=await start([]);out.worst=note(cards());
  // 4. unknown: a missing model_servers, no rows, an unknown level, a missing level
  rows=[R('controller','ok'),R('cloud','ok')];w=await start([]);out.noServers=note(cards());
  rows=[];w=await start([]);out.noRows=note(cards());
  rows=[R('controller','weird'),R('model_servers','weird')];w=await start([]);out.weird=note(cards());
  rows=ALLOK();delete rows[0].level;rows.push({area:'job_z',label:'z',sentence:'z sentence.'});w=await start([]);out.noLevel=note(cards());
  // 5. a disk row red with all three cards ok: the line names it and the button opens the summary
  rows=ALLOK();rows[6]=R('disk_memory','red',{label:'Disk and memory'});rows[5]=R('listener','amber',{label:'Listener'});w=await start([]);out.disk=note(cards());
  out.diskBefore=w.ForgeCards.isOpen('health');E('health-others-open').click();out.diskAfter=w.ForgeCards.isOpen('health');
  // 6. workers
  rows=ALLOK();capacity={data:{running:[],slots:{in_use:0,model_slots:0,worker_limit:0},recent_attempts:[]},meta:{}};w=await start([]);out.noSlots=note(cards()).workers;
  capacity={data:{running:[WORKER],slots:{in_use:1,model_slots:2,worker_limit:2},recent_attempts:[]},meta:{}};w=await start([]);out.stuck=note(cards()).workers;
  capacity={data:{running:[WORKER,WORKER,WORKER],slots:{in_use:1,model_slots:2,worker_limit:2},recent_attempts:[]},meta:{}};w=await start([]);out.three=note(cards()).workers;
  capacity={data:{running:[],slots:{in_use:'x',model_slots:null},recent_attempts:[]},meta:{}};w=await start([]);out.badSlots=note(cards()).workers;
  capacity=NOW();capStatus=500;w=await start([]);out.capFail=note(cards()).workers;capStatus=200;
  healthStatus=500;w=await start([]);out.healthFail=note(cards());healthStatus=200;
  // 6b. a later failed read keeps what was shown
  w=await start([]);healthStatus=500;capStatus=500;await w.ForgeShell.refreshNow();await sleep(100);out.laterFail=note(cards());healthStatus=200;capStatus=200;
  // 6c. FC-31.6d1: machine counts on the Workers card
  const MC=(t,o,u)=>({data:{running:[],slots:{in_use:1,model_slots:2,worker_limit:2},machines:{total:t,online:o,unknown:u},recent_attempts:[]},meta:{}});
  capacity=MC(3,3,0);w=await start([]);out.mAll=card('workers');
  capacity=MC(3,1,0);w=await start([]);out.mSome=card('workers');
  capacity=MC(3,1,1);w=await start([]);out.mOne=card('workers');
  capacity=MC(3,0,2);w=await start([]);out.mTwo=card('workers');
  capacity=MC(0,0,0);w=await start([]);out.mZero=card('workers');
  capacity=MC('x',1,0);w=await start([]);out.mBad=card('workers');
  capacity=MC(3,1,0);capacity.data.running=[WORKER];w=await start([]);out.mStuck=card('workers');
  // 6d. R30: a total of one slot says "slot"
  const ONE=(u,m)=>{const c=m?MC(m[0],m[1],m[2]):MC(0,0,0);c.data.slots={in_use:u,model_slots:1,worker_limit:1};return c;};
  capacity=ONE(0);w=await start([]);out.oneIdle=card('workers');
  capacity=ONE(1);w=await start([]);out.oneBusy=card('workers');
  capacity=ONE(0,[3,3,0]);w=await start([]);out.oneIdleM=card('workers');
  capacity=ONE(1,[3,1,0]);w=await start([]);out.oneBusyM=card('workers');
  capacity=NOW();
  // 7. the Agent Map link: shown on a signed-in listener, hidden on the read-only one (no session route)
  w=await start([]);out.linkSignedIn=E('hc-workers-link').hidden;
  w=await start(null,false);out.linkReadOnly=E('hc-workers-link').hidden;
  // 8. a Qualify menu open: the cards still update
  const jobRow=(name,state)=>Object.assign(R('job_'+name,state==='ok'?'ok':'amber'),{facts:{job:name,entries:[],qualify:{connection_id:'tool-one',label:'Tool one',jobs:[{job:name,title:'Planner',state:'NOT_QUALIFIED',needs:true}]}}});
  rows=[R('controller','ok'),R('model_servers','ok'),jobRow('planner','amber')];w=await start(['jobs.qualify']);
  const open=all(ids['health-rows'],n=>n.tag==='button'&&n.textContent==='Qualify…')[0];open.click();await sleep(30);
  rows=[R('controller','red'),R('model_servers','ok'),jobRow('planner','amber')];await w.ForgeShell.refreshNow();await sleep(120);
  out.menu={menuOpen:all(ids['health-rows'],n=>(n.className||'').includes('qualify-menu')).length,controller:card('controller')};
  // 9. the same data twice: no text is rewritten (the page's own writes to the three cards and the line are counted)
  rows=ALLOK();rows[6]=R('disk_memory','red');w=await start([]);
  const pillParts=['controller','workers','models'].flatMap(n=>[E('hc-'+n+'-pill').children[0],E('hc-'+n+'-pill').children[1]]);
  const watched=['hc-controller-text','hc-workers-text','hc-models-text','health-others-text'];let writes=0;
  pillParts.forEach(n=>{Object.defineProperty(n,'textContent',{get(){return this._text+this.kids.map(k=>k.textContent).join('');},set(v){writes++;this._text=String(v);}});});
  watched.forEach(id=>{const n=E(id);let t=n._text;Object.defineProperty(n,'textContent',{get(){return this._text+this.kids.map(k=>k.textContent).join('');},set(v){writes++;this._text=String(v);}});});
  await w.ForgeShell.refreshNow();await sleep(120);await w.ForgeShell.refreshNow();await sleep(120);out.writes=writes;
  out.words=seenText.join('\n');
  console.log(JSON.stringify(out));process.exit(0);
})();
"""


class HealthCardTests(unittest.TestCase):
    """FC-31.6d (D-120): the Health row of the Status page, Controller, Workers and Models; only the exact level "ok" is green."""

    def test_the_section_is_in_the_markup_between_the_counts_and_the_health_card(self) -> None:
        html = (TEMPLATES / "status.html").read_text()
        self.assertIn('<section id="health-cards" class="health-cards" aria-labelledby="health-cards-heading">', html)
        self.assertLess(html.index('id="status-counts"'), html.index('id="health-cards"'))
        self.assertLess(html.index('id="health-cards"'), html.index('id="card-health"'))
        for title in ("Controller", "Workers", "Models"):
            self.assertIn(f"<h3>{title}</h3>", html)
        self.assertEqual(3, html.count('class="pill">…</span>'))
        css = (TEMPLATES / "dashboard.css").read_text()
        self.assertIn("@media (max-width:560px){.health-grid{grid-template-columns:1fr}}", css)

    def test_all_ok_shows_running_ready_and_the_slots_and_no_other_line(self) -> None:
        seen = run_node(self, HEALTH_CARDS)["allOk"]
        self.assertEqual({"pill": "Running", "cls": "pill ok", "text": "Accepting work. The database integrity check passed."}, seen["controller"])
        self.assertEqual({"pill": "Ready", "cls": "pill ok", "text": "model_servers sentence. cloud sentence."}, seen["models"])
        self.assertEqual({"pill": "1 of 2 slots in use", "cls": "pill", "text": "No workers running."}, seen["workers"])
        self.assertTrue(seen["othersHidden"])

    def test_each_pill_carries_a_hidden_icon_for_its_kind(self) -> None:
        seen = run_node(self, HEALTH_CARDS)
        self.assertEqual({"controller": ["\u2713", "true"], "workers": ["", "true"], "models": ["\u2713", "true"]}, seen["icons"])
        self.assertEqual(["\u26A0", "\u26A0"], [seen["redIcons"]["controller"][0], seen["redIcons"]["models"][0]])

    def test_a_red_controller_and_an_amber_job_show_their_own_state_sentence_and_action(self) -> None:
        seen = run_node(self, HEALTH_CARDS)
        self.assertEqual({"pill": "Problem now", "cls": "pill err", "text": "controller sentence. controller action."}, seen["redAmber"]["controller"])
        self.assertEqual({"pill": "Soon", "cls": "pill warn", "text": "job_planner sentence. job_planner action."}, seen["redAmber"]["models"])
        self.assertEqual("key_b sentence. key_b action.", seen["worst"]["models"]["text"])      # red before amber, then row order (planner is red too, but later)

    def test_a_missing_row_no_rows_an_unknown_level_or_no_level_is_unknown_never_green(self) -> None:
        seen = run_node(self, HEALTH_CARDS)
        unknown = {"pill": "Unknown", "cls": "pill warn", "text": "The controller did not report this."}
        self.assertEqual(unknown, seen["noServers"]["models"])
        self.assertEqual("Running", seen["noServers"]["controller"]["pill"])
        self.assertEqual((unknown, unknown), (seen["noRows"]["controller"], seen["noRows"]["models"]))
        self.assertEqual((unknown, unknown), (seen["weird"]["controller"], seen["weird"]["models"]))
        self.assertEqual(unknown, seen["noLevel"]["controller"])                  # a controller row with no level is not Running
        self.assertEqual(unknown, seen["noLevel"]["models"])      # a job row with no level is not ok, so Models is not Ready

    def test_a_row_outside_the_cards_that_is_not_ok_is_named_and_the_button_opens_the_summary(self) -> None:
        seen = run_node(self, HEALTH_CARDS)
        self.assertEqual("Running", seen["disk"]["controller"]["pill"])
        self.assertEqual("Ready", seen["disk"]["models"]["pill"])
        self.assertFalse(seen["disk"]["othersHidden"])
        self.assertEqual("2 other areas need attention: Listener, Disk and memory.", seen["disk"]["others"])
        self.assertFalse(seen["diskBefore"])
        self.assertTrue(seen["diskAfter"])

    def test_the_workers_sentence_has_one_plural_form_for_none_one_and_many(self) -> None:
        seen = run_node(self, HEALTH_CARDS)
        self.assertEqual("No workers running.", seen["noSlots"]["text"])
        self.assertTrue(seen["stuck"]["text"].startswith("1 worker running."))
        self.assertTrue(seen["three"]["text"].startswith("3 workers running."))

    def test_workers_say_slots_never_online_and_say_what_they_do_not_know(self) -> None:
        seen = run_node(self, HEALTH_CARDS)
        self.assertEqual({"pill": "No model slots", "cls": "pill warn", "text": "No workers running."}, seen["noSlots"])
        self.assertEqual({"pill": "1 may be stuck", "cls": "pill warn", "text": "1 worker running. Look at Workers and capacity below."}, seen["stuck"])
        self.assertEqual({"pill": "Unknown", "cls": "pill warn", "text": "Slot use is not known."}, seen["badSlots"])
        self.assertEqual("Not available", seen["capFail"]["pill"])
        self.assertEqual("Not available", seen["healthFail"]["controller"]["pill"])
        self.assertEqual("Not available", seen["healthFail"]["models"]["pill"])
        self.assertNotIn("online", seen["words"].lower())

    def test_workers_say_how_many_machines_are_online_and_keep_the_slot_use(self) -> None:
        seen = run_node(self, HEALTH_CARDS)
        self.assertEqual({"pill": "3 of 3 online", "cls": "pill", "text": "1 of 2 model slots in use. No workers running."}, seen["mAll"])
        self.assertEqual({"pill": "1 of 3 online", "cls": "pill warn", "text": "1 of 2 model slots in use. No workers running."}, seen["mSome"])
        self.assertEqual("1 of 2 model slots in use. No workers running. 1 has no usable contact time.", seen["mOne"]["text"])
        self.assertEqual("1 of 2 model slots in use. No workers running. 2 have no usable contact time.", seen["mTwo"]["text"])
        self.assertEqual("warn", seen["mTwo"]["cls"].split()[-1])
        self.assertEqual("1 may be stuck", seen["mStuck"]["pill"])      # stuck still wins
        self.assertEqual({"pill": "1 of 2 slots in use", "cls": "pill", "text": "No workers running."}, seen["mZero"])      # no machines: today's words
        self.assertEqual({"pill": "1 of 2 slots in use", "cls": "pill", "text": "No workers running."}, seen["mBad"])       # malformed: today's words, never green by default

    def test_a_total_of_one_slot_says_slot_in_the_pill_and_the_machine_sentence(self) -> None:
        seen = run_node(self, HEALTH_CARDS)
        self.assertEqual({"pill": "0 of 1 slot in use", "cls": "pill", "text": "No workers running."}, seen["oneIdle"])
        self.assertEqual({"pill": "1 of 1 slot in use", "cls": "pill", "text": "No workers running."}, seen["oneBusy"])
        self.assertEqual({"pill": "3 of 3 online", "cls": "pill", "text": "0 of 1 model slot in use. No workers running."}, seen["oneIdleM"])
        self.assertEqual({"pill": "1 of 3 online", "cls": "pill warn", "text": "1 of 1 model slot in use. No workers running."}, seen["oneBusyM"])
        for key in ("oneIdle", "oneBusy", "oneIdleM", "oneBusyM"):
            self.assertNotIn("1 slots", seen[key]["pill"] + " " + seen[key]["text"])
            self.assertNotIn("1 model slots", seen[key]["text"])

    def test_a_later_failed_read_keeps_what_was_shown(self) -> None:
        seen = run_node(self, HEALTH_CARDS)["laterFail"]
        self.assertEqual(("Running", "Ready", "1 of 2 slots in use"), (seen["controller"]["pill"], seen["models"]["pill"], seen["workers"]["pill"]))

    def test_the_agent_map_link_is_hidden_on_the_read_only_listener_only(self) -> None:
        seen = run_node(self, HEALTH_CARDS)
        self.assertEqual((False, True), (seen["linkSignedIn"], seen["linkReadOnly"]))
        self.assertIn('<a id="hc-workers-link" class="health-card-link" href="/agent-map">Open the Agent Map</a>', (TEMPLATES / "status.html").read_text())

    def test_the_cards_update_while_a_qualify_menu_is_open_and_the_same_data_rewrites_nothing(self) -> None:
        seen = run_node(self, HEALTH_CARDS)
        self.assertEqual(1, seen["menu"]["menuOpen"])
        self.assertEqual("Problem now", seen["menu"]["controller"]["pill"])
        self.assertEqual(0, seen["writes"])


class StatusPathTests(ActionWorld):
    """FC-31.6a (D-116): the three view addresses serve the Status page on both listeners; nothing else under /status does."""
    PATHS = ("/status/waiting", "/status/repair", "/status/canceled")

    def fetch_at(self, port: int, path: str) -> tuple[int, dict, object]:
        return call(http.client.HTTPConnection("127.0.0.1", port, timeout=10), "GET", path)

    def check(self, port: int, other: set[int]) -> None:
        status, _headers, page = self.fetch_at(port, "/status")
        self.assertEqual(200, status)
        for path in self.PATHS:
            with self.subTest(path):
                got, headers, body = self.fetch_at(port, path)
                self.assertEqual(200, got)
                self.assertEqual("text/html; charset=utf-8", headers["content-type"])
                self.assertEqual(page, body)
        for path in ("/status/other", "/status/waiting/x", "/status/waiting/x/y"):
            with self.subTest(path):
                self.assertIn(self.fetch_at(port, path)[0], other)      # (never the page)

    def test_the_signed_in_listener_serves_the_three_paths(self) -> None:
        self.check(self.port, {401, 404})      # (a path that is no page needs a sign-in first, as everywhere on this listener)

    def test_the_read_only_listener_serves_them_without_sign_in_and_holding_no_data(self) -> None:
        import socket
        from http.server import ThreadingHTTPServer
        from forgecommand.service import BackgroundServer, make_handler
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(str(self.db.path), host="127.0.0.1", port=port))
        self.addCleanup(BackgroundServer(server, "read-only").start().stop)
        self.check(port, {404})
        self.assertNotIn(b"example/one", bytes(str(self.fetch_at(port, "/status/waiting")[2]), "utf-8"))


if __name__ == "__main__":
    unittest.main()


# FC-37.5c2: opening a filtered view's own address reads each route once in the first cycle, as /status does
STATUS_VIEW_OPEN = SHELL_DOM + r"""
const LOGROWS=[{audit_id:5,occurred_at:'2026-10-20T10:05:00+00:00',kind:'cancellation',kind_label:'Cancellations',sentence:'x',outcome:'canceled',by:'Sam Rivera',what:'Replaced.',work_item:'Resize product images'}];
const ACTIVE=[{task_id:'T-Q1',display_name:'Item Q1',repository_id:'example/one',state:'QUEUED',current_attempt:0,attempt_limit:3},{task_id:'T-R1',display_name:'Item R1',repository_id:'example/one',state:'REWORK',current_attempt:1,attempt_limit:3}];
(async()=>{
  const win=boot(['THEME','SHELL','STATUS'],'__PATH__',{'/api/v1/session':SESSION([]),'/api/v1/health-summary':OKHEALTH(),'/api/v1/capacity':{data:{running:[],slots:{in_use:0,model_slots:1,worker_limit:1},recent_attempts:[]},meta:{}},
    '/api/v1/timeline':url=>response(200,{data:{events:url.includes('log=')?LOGROWS:[],has_more:false,kind:null,kinds:[]},meta:{}}),'/api/v1/fleet':{data:{activation_head:null,activation_heads:[],qualifications:[]},meta:{}},
    '/api/v1/dashboard':{data:{local_integration:[],publications:[],work_counts:{QUEUED:1,REWORK:1,CANCELED:1},active_tasks:ACTIVE},meta:{collected_at:'t',audit_high_watermark:1}}});
  await sleep(200);
  console.log(JSON.stringify({asked:fetches.filter(f=>f.method==='GET').map(f=>f.url),activeOpen:win.ForgeCards.isOpen('active'),
    filter:ids['active-filter']?ids['active-filter'].textContent:(all(ids.active,n=>n.id==='active-filter')[0]||{}).textContent||null}));process.exit(0);
})();
"""


class StatusViewOpenReadsOnceTests(unittest.TestCase):
    def seen(self, path: str) -> dict:
        return run_node(self, STATUS_VIEW_OPEN.replace("__PATH__", path))

    def assert_each_read_once(self, asked: list) -> None:
        repeated = sorted({url for url in asked if asked.count(url) > 1})
        self.assertEqual([], repeated, asked)

    def test_the_canceled_address_reads_each_route_once_and_the_log_as_canceled(self) -> None:
        seen = self.seen("/status/canceled")
        self.assert_each_read_once(seen["asked"])
        logs = [url for url in seen["asked"] if "log=" in url]
        self.assertEqual(1, len(logs))
        self.assertIn("log=canceled", logs[0])
        self.assertTrue(any(url.startswith("/api/v1/dashboard") for url in seen["asked"]))

    def test_the_waiting_and_repair_addresses_read_the_snapshot_once_and_still_show_the_filter(self) -> None:
        for path, words in (("/status/waiting", '"Waiting to start"'), ("/status/repair", '"Needs a fix"')):
            with self.subTest(path=path):
                seen = self.seen(path)
                self.assert_each_read_once(seen["asked"])
                self.assertEqual(1, sum(url.startswith("/api/v1/dashboard") for url in seen["asked"]))
                self.assertTrue(seen["activeOpen"])
                self.assertIn(words, seen["filter"] or "")

    def test_plain_status_reads_each_route_once(self) -> None:
        self.assert_each_read_once(self.seen("/status")["asked"])
