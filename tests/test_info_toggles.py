"""F-098: explanations sit behind an information button instead of being shown all the time.

Structure (every page, read from the real templates): each ``info-toggle`` button names a hidden ``info-text`` element, carries the labels a screen reader needs and
draws its icon in the text colour; every page loads the shared script that wires it; the descriptions that were converted are no longer persistently visible, and the
status, warning, command and safety notes that must stay visible still are.  Behaviour (node, with the same tiny fake DOM the other page tests use): a page starts with
every explanation closed, a click opens only its own explanation and a second click closes it, several can be open at once, and a toggle that a page script draws
later (the Admin page) works the same way.
"""
from __future__ import annotations

import json
import re
import unittest
from html.parser import HTMLParser

from tests import fast_fixtures
from tests.test_admin_page_scenarios import ADMIN_NODE
from tests.test_admin_pages import run_node
from tests.test_request_pages import FAKE_DOM, TEMPLATES
from tests.composed_pages import page_text

PAGES = ("dashboard.html", "status.html", "admin.html", "account.html", "review.html", "sign-in.html")
VOID = {"meta", "link", "img", "input", "br", "hr", "source", "area", "base", "col", "embed", "wbr"}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


class Page(HTMLParser):
    """Every element of a template with its attributes, its text and whether it sits inside an explanation."""

    def __init__(self) -> None:
        super().__init__()
        self.stack: list[dict] = []
        self.elements: list[dict] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        classes = (attributes.get("class") or "").split()
        element = {"tag": tag, "attrs": attributes, "classes": classes, "text": "", "hidden": "hidden" in attributes,
                   "in_info": "info-text" in classes or any("info-text" in parent["classes"] for parent in self.stack)}
        self.elements.append(element)
        if tag not in VOID:
            self.stack.append(element)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag not in VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index]["tag"] == tag:
                del self.stack[index:]
                return

    def handle_data(self, data: str) -> None:
        for element in self.stack:
            element["text"] += data


def load(name: str) -> Page:
    page = Page()
    page.feed(page_text(name))
    return page


def toggles(page: Page) -> list[dict]:
    return [element for element in page.elements if "info-toggle" in element["classes"]]


def by_id(page: Page) -> dict[str, dict]:
    return {element["attrs"]["id"]: element for element in page.elements if "id" in element["attrs"]}


# page -> (id of the hidden explanation, how its text starts): every description converted for F-098 in the static pages.
CONVERTED = {
    "dashboard.html": [
        ("work-help", "Ask a question or describe work in plain English."),
        ("work-files-help", "Text and Markdown files, source code and data files"),
        ("cloud-choice-help", "Applies to work in a new project"),
        ("work-group-help", "Only groups where you can ask for work in every repository"),
        ("risk-help", "High and critical plans are recorded"),
        ("cloud-projects-help", "A project with cloud access can use cloud planning and review"),
    ],
    "status.html": [("jobs-help", "Each job tries its list in order")],
    "sign-in.html": [
        ("oidc-help", "You are sent to the identity provider"),
        ("code-help", "Your account has an authenticator."),
        ("remember-help", "Without this, you stay signed in for up to 12 hours"),
        ("setup-help", "An administrator gave you a one-time setup code"),
        ("setup-rules", "Three or four unrelated words"),
    ],
}

# page -> (how the text starts, why it stays visible): status, warnings, commands and notes that change what happens if the person goes on.
KEPT_VISIBLE = {
    "dashboard.html": [
        ("This controller needs an access token", "token entry: where the secret is kept"),
        ("Without cloud access this cannot be planned", "warning that changes what happens"),
        ("Cloud connections are on.", "status"),
        ("A direction is advice for the work that is still to come", "the direction sheet is the confirmation of a consequential action"),
        ("The planner chooses between waiting", "the direction sheet is the confirmation of a consequential action"),
        ("0 of 20,000 characters", "live count"),      # FC-31.5: the count is the message box's own (the script says 100000 on the start view; a test of the page pins that)
        ("Health, the Fleet, workers and recent events are on the", "next step: where to go"),
    ],
    "status.html": [("This controller needs an access token", "token entry")],
    "admin.html": [
        ("The emergency administrator is for when nobody can sign in any other way.", "security note with the exact command"),
        ("This is the only time the token is shown.", "warning: shown once"),
    ],
    "account.html": [
        ("Changing your password signs you out everywhere else.", "changes what happens if the person goes on"),
        ("Scan this code with an authenticator app", "next step; the key is shown only once"),
    ],
    "review.html": [("This page needs an access token", "token entry")],
    "sign-in.html": [
        ("Only choose it on a device that is yours", "security advice before choosing"),
        ("An access token belongs to a device.", "token entry: where the secret is kept"),
    ],
}

# The descriptions that pages draw in script: they must no longer be added as plain visible lines.
SCRIPT_CONVERTED = {
    "dashboard.js": ["This is the agent\\'s own account, shown as it arrives.", "A direction is read by the next step.",
                     "A skill is a folder of instructions a step may be given to read; a tool connection names a tool server."],       # FC-20.6: the project section
    "admin.js": [
        "Cloud connections are agent command-line tools and hosted APIs.",
        "A new version applies to new work, and",
        "What happens, by kind of failure, when work fails",
        "Each cluster runs agents as pods.",
    ],                                                                                  # (issue row 90: the "What are these?" and "About" folds say it in the fold itself)
}


class InfoToggleStructureTests(unittest.TestCase):
    def test_every_page_loads_the_shared_script_that_wires_the_buttons(self) -> None:
        for name in PAGES:
            with self.subTest(name):
                html = page_text(name)
                self.assertIn('<script src="/assets/theme.js"></script>', html)
                self.assertLess(html.index("/assets/theme.js"), html.index("</head>"))      # loaded before the page's own script, in the head
        script = (TEMPLATES / "theme.js").read_text()
        self.assertIn("document.addEventListener('click'", script)                           # one delegated handler, so buttons drawn later work too
        self.assertIn("window.ForgeInfo", script)
        self.assertNotIn("Storage", script)                                                                                   # the open state is never kept anywhere (FC-31.0: the script has no theme storage any more, so the whole file is checked)

    def test_every_button_names_a_hidden_explanation_and_is_labelled_for_screen_readers(self) -> None:
        seen = 0
        for name in PAGES:
            page = load(name)
            ids = by_id(page)
            controlled = []
            for button in toggles(page):
                seen += 1
                attrs = button["attrs"]
                with self.subTest(name, button=attrs.get("aria-controls")):
                    self.assertEqual("button", button["tag"])
                    self.assertEqual("button", attrs.get("type"))
                    self.assertEqual("false", attrs.get("aria-expanded"))
                    self.assertTrue((attrs.get("aria-label") or "").startswith("About "), attrs)
                    self.assertEqual("More about this", attrs.get("title"))
                    target = ids.get(attrs.get("aria-controls") or "")
                    self.assertIsNotNone(target, f"{name}: aria-controls names no element")
                    self.assertIn("info-text", target["classes"])
                    self.assertTrue(target["hidden"], "an explanation starts hidden")
                    controlled.append(attrs["aria-controls"])
            self.assertEqual(len(controlled), len(set(controlled)), f"{name}: two buttons control one explanation")
            for element in page.elements:                                                      # no explanation without a button
                if "info-text" in element["classes"]:
                    self.assertIn(element["attrs"].get("id"), controlled, f"{name}: an explanation no button opens")
        self.assertGreaterEqual(seen, 12)

    def test_a_groups_button_sits_on_its_title_line_and_the_group_keeps_its_name(self) -> None:
        # Operator, 2026-10-13: the button below the cloud choice's title left a line of empty space; it belongs after the title text.
        html = page_text("dashboard.html")
        legend = html[html.index('<fieldset id="cloud-choice"'):html.index("</legend>", html.index('<fieldset id="cloud-choice"'))]
        self.assertIn('aria-labelledby="cloud-choice-title"', legend, "the group is named by its title text alone, not by the button")
        self.assertIn('<legend><span id="cloud-choice-title">Cloud planning and review for this project</span> <button type="button" class="info-toggle"', legend)
        self.assertNotIn('<div class="info-line"><button type="button" class="info-toggle" aria-expanded="false" aria-controls="cloud-choice-help"', html)
        self.assertIn("legend button.info-toggle{vertical-align:middle", (TEMPLATES / "dashboard.css").read_text(encoding="utf-8"))

    def test_the_icon_is_inline_drawn_in_the_text_colour_and_hidden_from_screen_readers(self) -> None:
        for name in PAGES:
            html = page_text(name)
            for match in re.finditer(r'<button type="button" class="info-toggle".*?</button>', html):
                with self.subTest(name):
                    markup = match.group(0)
                    self.assertIn('<svg class="info-icon" viewBox="0 0 24 24" width="18" height="18" aria-hidden="true" focusable="false">', markup)
                    self.assertIn('stroke="currentColor"', markup)
                    self.assertIn('fill="currentColor"', markup)
                    self.assertNotIn("<img", markup)
                    self.assertNotIn("style=", markup)
        css = (TEMPLATES / "dashboard.css").read_text()
        self.assertIn("button.info-toggle{", css)
        self.assertRegex(css, r"@media \(pointer:coarse\)\{button\.info-toggle\{min-block-size:44px;min-inline-size:44px\}\}")
        self.assertIn("button.info-toggle:focus-visible{outline:3px solid", css)
        self.assertIn(".info-text[hidden]{display:none}", css)
        for token in re.findall(r"var\((--[a-z0-9-]+)\)", css[css.index("F-098"):]):
            self.assertIn(f"{token}:", css, token)                                              # only the existing colour tokens

    def test_the_converted_descriptions_are_behind_a_button_and_nowhere_else_on_the_page(self) -> None:
        for name, entries in CONVERTED.items():
            page = load(name)
            ids = by_id(page)
            html = page_text(name)
            controlled = {button["attrs"]["aria-controls"] for button in toggles(page)}
            for element_id, start in entries:
                with self.subTest(name, element=element_id):
                    element = ids[element_id]
                    self.assertIn("info-text", element["classes"])
                    self.assertNotIn("quiet", element["classes"])
                    self.assertTrue(element["hidden"])
                    self.assertTrue(element["text"].strip().startswith(start), element["text"][:80])
                    self.assertIn(element_id, controlled)
                    self.assertEqual(1, html.count(start), "the text appears once, inside the hidden explanation")
        self.assertGreaterEqual(sum(len(entries) for entries in CONVERTED.values()), 12)

    def test_status_warnings_commands_and_safety_notes_stay_visible(self) -> None:
        for name, entries in KEPT_VISIBLE.items():
            page = load(name)
            for start, why in entries:
                with self.subTest(name, start=start):
                    found = [element for element in page.elements if element["tag"] in {"p", "div", "span"} and element["text"].strip().startswith(start)]
                    self.assertTrue(found, f"{name}: {why}: the text is gone")
                    self.assertTrue(any(not element["in_info"] for element in found), f"{name}: '{start}' ({why}) must not be behind a button")

    def test_the_pages_draw_no_converted_description_as_a_plain_line(self) -> None:
        for script, starts in SCRIPT_CONVERTED.items():
            source = (TEMPLATES / script).read_text()
            self.assertIn("function infoToggle(", source)
            self.assertIn("window.ForgeInfo", source)
            for start in starts:
                with self.subTest(script, start=start):
                    self.assertIn(start, source)
                    self.assertNotIn("el('p','quiet','" + start, source)
        admin = (TEMPLATES / "admin.js").read_text()
        self.assertGreaterEqual(admin.count("infoCard("), 8)


STATIC_NODE = FAKE_DOM + r"""
Node_.prototype.closest=function(selector){const wanted=selector.replace(/^\./,'');for(let node=this;node;node=node.parent){if((' '+node.className+' ').includes(' '+wanted+' '))return node;}return null;};
doc.createElementNS=(namespace,tag)=>new Node_(tag);
doc.documentElement=new Node_('html');
const lookup=doc.getElementById.bind(doc);
doc.getElementById=function(id){
  if(ids[id])return ids[id];
  for(const root of [doc.body].concat(Object.values(ids))){let hit=null;walk(root,n=>{if(!hit&&n.id===id)hit=n;});if(hit)return hit;}
  return lookup(id);
};
function loadTheme(window){new Function('document','window',fs.readFileSync(THEME,'utf8'))(doc,window);}
function press(node){const event={target:node,preventDefault(){}};(doc.listeners.click||[]).forEach(f=>f(event));}
function fromMarkup(spec){
  const button=new Node_('button');button.className='info-toggle';
  Object.keys(spec.button).forEach(k=>button.setAttribute(k,spec.button[k]));
  const icon=new Node_('svg');button.append(icon);
  const panel=new Node_('p');panel.className='info-text';panel.setAttribute('id',spec.panel);panel.hidden=true;panel.append(text('explanation of '+spec.panel));
  doc.body.append(button,panel);
  return {button:button,icon:icon,panel:panel};
}
"""


def static_scenario(page: str) -> dict:
    specs = [{"button": {key: value for key, value in button["attrs"].items() if key != "class"}, "panel": button["attrs"]["aria-controls"]} for button in toggles(load(page))]
    return specs


class InfoToggleColourTests(unittest.TestCase):
    """ECO-D-540 item 4: every information icon is orange in every state; hover and open show only the raised circle."""

    def setUp(self) -> None:
        self.sheets = {path.name: path.read_text(encoding="utf-8") for path in sorted(TEMPLATES.glob("*.css"))}

    def rules(self):
        for name, css in self.sheets.items():
            for selector, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
                if "info-toggle" in selector:
                    yield name, selector.strip(), body

    def test_no_information_icon_rule_sets_a_colour_other_than_the_accent(self) -> None:
        seen = 0
        for name, selector, body in self.rules():
            seen += 1
            for value in re.findall(r"(?:^|;)\s*color\s*:\s*([^;}]+)", body):
                self.assertEqual("var(--accent-text)", value.strip(), f"{name}: {selector}")
        self.assertGreater(seen, 5)

    def test_hover_and_open_use_the_raised_circle_and_keep_the_colour(self) -> None:
        css = self.sheets["dashboard.css"]
        self.assertIn("button.info-toggle:hover{background:var(--raised)}", css)
        self.assertIn("button.info-toggle[aria-expanded=true]{background:var(--raised)}", css)
        for name, selector, body in self.rules():
            if ":hover" in selector or "aria-expanded" in selector:
                self.assertNotIn("color:", body.replace("background-color:", ""), f"{name}: {selector}")

    def test_high_contrast_and_forced_colours_still_draw_a_border(self) -> None:
        self.assertRegex(self.sheets["dashboard.css"], r"@media \(prefers-contrast:more\),\(forced-colors:active\)\{button\.info-toggle\{border:1px solid currentColor\}")


class InfoToggleBehaviourTests(unittest.TestCase):
    def run_static(self, page: str, body: str) -> dict:
        specs = static_scenario(page)
        prelude = f"const THEME={json.dumps(str(TEMPLATES / 'theme.js'))};const SPECS={json.dumps(specs)};\n"
        scenario = prelude + STATIC_NODE + "loadTheme(win('/'));\n(async()=>{const out={};\nconst made=SPECS.map(fromMarkup);\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();"
        return run_node(self, scenario, "theme.js")

    def test_the_work_page_description_starts_hidden_opens_on_a_click_and_closes_on_the_next(self) -> None:
        page = load("dashboard.html")
        ask = next(button for button in toggles(page) if button["attrs"]["aria-controls"] == "work-help")
        self.assertEqual("About asking or requesting work", ask["attrs"]["aria-label"])
        self.assertTrue(by_id(page)["work-help"]["hidden"])                                    # the real page: hidden before any script runs
        seen = self.run_static("dashboard.html", """
          const one=made.find(m=>m.button.getAttribute('aria-controls')==='work-help');
          const state=()=>({hidden:one.panel.hidden,expanded:one.button.getAttribute('aria-expanded')});
          out.start=state();
          out.everyStartsClosed=made.every(m=>m.panel.hidden&&m.button.getAttribute('aria-expanded')==='false');
          press(one.icon);out.afterFirst=state();       // a click on the picture inside the button counts
          press(one.button);out.afterSecond=state();
          press(one.button);out.afterThird=state();
        """)
        self.assertEqual({"hidden": True, "expanded": "false"}, seen["start"])
        self.assertEqual({"hidden": False, "expanded": "true"}, seen["afterFirst"])
        self.assertEqual({"hidden": True, "expanded": "false"}, seen["afterSecond"])
        self.assertEqual({"hidden": False, "expanded": "true"}, seen["afterThird"])
        self.assertTrue(seen["everyStartsClosed"])

    def test_every_button_on_every_page_opens_and_closes_only_its_own_explanation(self) -> None:
        for name in PAGES:
            if not toggles(load(name)):
                continue
            with self.subTest(name):
                seen = self.run_static(name, """
                  out.count=made.length;out.bad=[];
                  made.forEach((m,i)=>{
                    press(m.button);
                    const others=made.filter((o,j)=>j!==i&&!o.panel.hidden);
                    if(m.panel.hidden||m.button.getAttribute('aria-expanded')!=='true'||others.length)out.bad.push(['open',i]);
                    press(m.button);
                    if(!m.panel.hidden||m.button.getAttribute('aria-expanded')!=='false')out.bad.push(['close',i]);
                  });
                """)
                self.assertGreater(seen["count"], 0)
                self.assertEqual([], seen["bad"])

    def test_several_explanations_can_be_open_at_once_and_each_closes_on_its_own(self) -> None:
        seen = self.run_static("dashboard.html", """
          const get=id=>made.find(m=>m.button.getAttribute('aria-controls')===id);
          const risk=get('risk-help'),help=get('work-help'),files=get('work-files-help');
          press(risk.button);press(help.button);press(files.button);
          out.allOpen=[risk,help,files].map(m=>!m.panel.hidden);
          press(help.button);
          out.afterClosingOne=[risk,help,files].map(m=>!m.panel.hidden);
          out.expanded=[risk,help,files].map(m=>m.button.getAttribute('aria-expanded'));
        """)
        self.assertEqual([True, True, True], seen["allOpen"])
        self.assertEqual([True, False, True], seen["afterClosingOne"])
        self.assertEqual(["true", "false", "true"], seen["expanded"])

    def test_a_button_drawn_by_a_script_has_the_same_attributes_and_behaviour(self) -> None:
        scenario = "const THEME=" + json.dumps(str(TEMPLATES / "theme.js")) + ";\n" + STATIC_NODE + r"""
          const w=win('/');loadTheme(w);
          const made=w.ForgeInfo.toggle('the retry rules',['First line.','Second line.']);
          const other=w.ForgeInfo.toggle('something else','Other text.');
          const heading=new Node_('h3');heading.append(text('Retry rules'));
          const attached=w.ForgeInfo.attach(heading,'a heading','Attached text.');
          doc.body.append(made.button,made.text,other.button,other.text,...attached);
          const out={attrs:made.button.attrs,className:made.button.className,tag:made.button.tag,panelId:made.text.id,panelClass:made.text.className,
            panelHidden:made.text.hidden,paragraphs:made.text.children.map(c=>c.textContent),icon:made.button.children.map(c=>c.tag),
            attachedLine:attached[0].className,attachedKids:attached[0].children.map(c=>c.tag),attachedHidden:attached[1].hidden,distinct:made.id!==other.id};
          press(made.button);out.opened=[made.text.hidden,made.button.getAttribute('aria-expanded'),other.text.hidden];
          press(other.button);out.both=[made.text.hidden,other.text.hidden];
          press(made.button);out.closed=[made.text.hidden,made.button.getAttribute('aria-expanded'),other.text.hidden];
          console.log(JSON.stringify(out));process.exit(0);
        """
        seen = run_node(self, scenario, "theme.js")
        self.assertEqual("button", seen["tag"])
        self.assertEqual("info-toggle", seen["className"])
        self.assertEqual({"type": "button", "aria-expanded": "false", "aria-controls": seen["panelId"], "aria-label": "About the retry rules", "title": "More about this",
                          "data-info-key": "the retry rules"}, seen["attrs"])
        self.assertEqual("info-text", seen["panelClass"])
        self.assertTrue(seen["panelHidden"])
        self.assertEqual(["First line.", "Second line."], seen["paragraphs"])
        self.assertEqual(["svg"], seen["icon"])
        self.assertEqual("info-line", seen["attachedLine"])
        self.assertEqual(["h3", "button"], seen["attachedKids"])
        self.assertTrue(seen["attachedHidden"])
        self.assertTrue(seen["distinct"])
        self.assertEqual([False, "true", True], seen["opened"])
        self.assertEqual([False, False], seen["both"])
        self.assertEqual([True, "false", False], seen["closed"])

    def test_an_explanation_opened_in_a_section_the_page_redraws_stays_open_until_closed(self) -> None:
        scenario = "const THEME=" + json.dumps(str(TEMPLATES / "theme.js")) + ";\n" + STATIC_NODE + r"""
          const w=win('/');loadTheme(w);
          const first=w.ForgeInfo.toggle('what this step is doing','The agent account.');doc.body.append(first.button,first.text);
          press(first.button);
          const redrawn=w.ForgeInfo.toggle('what this step is doing','The agent account.');doc.body.append(redrawn.button,redrawn.text);
          const out={afterRedraw:[redrawn.text.hidden,redrawn.button.getAttribute('aria-expanded')]};
          press(redrawn.button);
          const again=w.ForgeInfo.toggle('what this step is doing','The agent account.');
          out.afterClose=[again.text.hidden,again.button.getAttribute('aria-expanded')];
          const fresh=win('/');loadTheme(fresh);const reload=fresh.ForgeInfo.toggle('what this step is doing','x');
          out.newLoad=reload.text.hidden;
          console.log(JSON.stringify(out));process.exit(0);
        """
        seen = run_node(self, scenario, "theme.js")
        self.assertEqual([False, "true"], seen["afterRedraw"], "a redraw every few seconds must not close what the person opened")
        self.assertEqual([True, "false"], seen["afterClose"])
        self.assertTrue(seen["newLoad"], "nothing is stored: a new page load starts closed")

    def test_a_description_the_admin_page_draws_works_like_one_in_the_page(self) -> None:
        marker = "new Function('document','window','fetch'"
        head, _, tail = ADMIN_NODE.rpartition(marker)                           # the admin page's own boot() is the last one defined
        patched = head + "loadTheme(w);" + marker + tail
        self.assertNotEqual(ADMIN_NODE, patched)
        prelude = "const THEME=" + json.dumps(str(TEMPLATES / "theme.js")) + ";\n"
        scenario = prelude + patched
        # the page tests' admin harness builds on the same fake DOM; add what the shared script needs
        scenario = scenario + STATIC_NODE.split("const lookup", 1)[0].replace(FAKE_DOM, "") + """
          const lookup=doc.getElementById.bind(doc);
          doc.getElementById=function(id){
            if(ids[id])return ids[id];
            for(const root of [doc.body].concat(Object.values(ids))){let hit=null;walk(root,n=>{if(!hit&&n.id===id)hit=n;});if(hit)return hit;}
            return lookup(id);};
          function loadTheme(window){new Function('document','window',fs.readFileSync(THEME,'utf8'))(doc,window);}
          function press(node){const event={target:node,preventDefault(){}};(doc.listeners.click||[]).forEach(f=>f(event));}
          (async()=>{const out={};
            const overview=Object.assign({},OVERVIEW,{limits:{readable:true,version:3,words:'A capacity pool limits several things together.',pools:[],read_only:{}}});
            boot({'/api/v1/admin/emergency/state':response(404,{}),'/api/v1/session':ADMINSESSION(ACTIVE),'/api/v1/admin/overview':overview});
            await sleep(120);
            const found=all(E('limits'),n=>(' '+n.className+' ').includes(' info-toggle '));
            out.count=found.length;
            const button=found[0];const panel=doc.getElementById(button.getAttribute('aria-controls'));
            out.label=button.getAttribute('aria-label');out.start=[panel.hidden,button.getAttribute('aria-expanded')];out.text=panel.textContent;
            press(button);out.opened=[panel.hidden,button.getAttribute('aria-expanded')];
            press(button);out.closed=[panel.hidden,button.getAttribute('aria-expanded')];
            console.log(JSON.stringify(out));process.exit(0);
          })();
        """
        seen = run_node(self, scenario, "admin.js")
        self.assertEqual(1, seen["count"])
        self.assertEqual("About capacity pools", seen["label"])
        self.assertEqual([True, "false"], seen["start"])
        self.assertIn("A capacity pool limits several things together.", seen["text"])
        self.assertEqual([False, "true"], seen["opened"])
        self.assertEqual([True, "false"], seen["closed"])


if __name__ == "__main__":
    unittest.main()
