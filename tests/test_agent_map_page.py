"""FC-22.2 (D-063): the Agent Map page, checked structurally and run under node against a fake page.

The page draws the read model of FC-22.1 and reads the saved layout of FC-22.2; it changes no work.  Here it is run with the answer of ``docs/agent-map-api.md`` (the one the document shows in full) and
checked to draw one SVG node for each node and one line for each edge (a count badge for a bundle of more than three), to draw a hidden task without a link or actions, to open its panel, to render the
list view, to put the filters in the query, to stop polling while hidden and back off after an error; the automatic layout is deterministic and the saved positions override it; dragging saves after two
seconds with the version; the keyboard reaches every node; no state is shown by colour alone; and the page is a static shell that builds nothing from markup.  Without node the scenarios skip.
"""
from __future__ import annotations

import copy
import json
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from forgecommand import agent_map
from tests import fast_fixtures
from tests.script_rules import page_script
from tests.test_request_pages import FAKE_DOM, TEMPLATES, parse
from tests.composed_pages import page_text

ROOT = Path(__file__).resolve().parents[1]
DOC = (ROOT / "docs" / "agent-map-api.md").read_text(encoding="utf-8")
FIXTURE = next(block for block in (json.loads(text) for text in re.findall(r"```json\n(.*?)\n```", DOC, re.S)) if "nodes" in block)


def run_node(case: unittest.TestCase, scenario: str, script: str) -> dict:
    """The Node run of tests.test_admin_pages, with TZ set on the process (FC-31.6g1): the pages show the viewer's own zone, so the zone is the test's own."""
    node = shutil.which("node")
    if node is None:
        case.skipTest("node is not installed")
    done = subprocess.run([node, "-e", scenario, str(TEMPLATES / script)], capture_output=True, text=True, timeout=90, env=dict(os.environ, TZ="UTC"))
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


ANON = "a task in a project not shared with you"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def page_elements() -> list[dict]:
    """Every element of agent-map.html that has an id, with what the page needs to know of it, so the fake page has exactly the elements the real one has (and a script that asks for another one fails)."""
    _html, collector = parse("agent-map.html")
    return [{"id": attrs["id"], "tag": tag, "hidden": "hidden" in attrs, "value": "current" if attrs["id"] == "map-filter" else ""} for tag, attrs in collector.tags if attrs.get("id")]


def bundle_fixture() -> dict:
    """The documented answer with four more reviews of one task, so five lines join the same two nodes (a bundle of more than three)."""
    answer = copy.deepcopy(FIXTURE)
    template = next(edge for edge in answer["edges"] if edge["kind"] == "reviewed_by" and edge["to"] == "task:T-b")
    answer["edges"].extend(dict(template) for _ in range(4))
    for edge in answer["edges"]:
        if edge["bundle"] == template["bundle"]:
            edge["bundle_count"] = 5
    return answer


MAP_NODE = FAKE_DOM + r"""
Node_.prototype.setAttribute=function(k,v){this.attrs[k]=String(v);if(k==='id')this.id=String(v);if(k==='class')this.className=String(v);};
Node_.prototype.removeAttribute=function(k){delete this.attrs[k];};
Node_.prototype.focus=function(){doc.activeElement=this;};
Node_.prototype.getBoundingClientRect=function(){return {left:0,top:0,width:1000,height:600};};
Object.defineProperty(Node_.prototype,'style',{get(){return this._style||(this._style={});}});
doc.createElementNS=(ns,tag)=>new Node_(tag);
doc.documentElement=new Node_('html');
const PAGE=%PAGE%;
PAGE.forEach(item=>{ids[item.id]=Object.assign(new Node_(item.tag),{id:item.id,hidden:item.hidden,value:item.value});});
doc.getElementById=function(id){if(!ids[id])throw new Error('the page has no element with the id '+id);return ids[id];};
const timers=[];const fetches=[];const intents=[];
function fakeSetTimeout(cb,ms){const t={cb,ms,cleared:false,fired:false};timers.push(t);return t;}
function fakeClearTimeout(t){if(t)t.cleared=true;}
const pending=()=>timers.filter(t=>!t.cleared&&!t.fired);
async function fire(ms){const t=pending().find(x=>x.ms===ms);if(!t)return false;t.fired=true;await t.cb();return true;}
function setHidden(hidden){doc.visibilityState=hidden?'hidden':'visible';(doc.listeners.visibilitychange||[]).forEach(f=>f());}
function evt(props){return Object.assign({prevented:false,preventDefault(){this.prevented=true;},stopPropagation(){}},props||{});}
function dispatch(node,type,props){const e=evt(props);(node.listeners[type]||[]).forEach(f=>f(e));return e;}
function docKey(key,props){const e=evt(Object.assign({key:key},props||{}));(doc.listeners.keydown||[]).forEach(f=>f(e));return e;}
let keyCounter=0;let intentHandler=null;
/* FC-31.6g1 (D-129): the stand-in draws times through the REAL helper, cut from shell.js */
const realWhen=(()=>{const text=fs.readFileSync('__SHELL_JS__','utf8');const found=/\/\* FC-31\.6g1 \(D-129\)[\s\S]*?\/\* end FC-31\.6g1 \*\//.exec(text);if(!found)throw new Error('the clock helper was not found in shell.js');return new Function('let serverOffset=0;'+found[0]+';return when;')();})();
const SHELL={marked:0,when:realWhen,markUpdated(){this.marked+=1;},allowed:()=>true,
  act:{buildEnvelope:(intent,target,params,digest,key)=>({intent_type:intent,target:target,params:params,idempotency_key:key}),randomKey:()=>'ui-test-'+(++keyCounter),
    sendIntent:async env=>{intents.push(JSON.parse(JSON.stringify(env)));const custom=intentHandler?intentHandler(env):null;
      return custom||{status:200,body:{outcome:'SUCCEEDED',result:{version:(env.params.expected_version||0)+1}}};}}};
const copied=[];
let W=null;let bootFetch=null;
function boot(routes,options){
  const opts=options||{};
  const window=win('/agent-map');W=window;window.ForgeShell=opts.shell===false?undefined:SHELL;
  if(opts.hash)window.location={pathname:'/agent-map',search:'',hash:opts.hash};
  window.navigator={clipboard:{writeText:async text=>{copied.push(text);}}};
  window.heard={};window.addEventListener=(type,fn)=>{(window.heard[type]=window.heard[type]||[]).push(fn);};      /* (R24-TASK-POLISH: a test changes window.location.hash and calls fire('hashchange')) */
  window.fire=type=>(window.heard[type]||[]).forEach(fn=>fn({}));
  const fetchImpl=async(url,options2)=>{
    const method=(options2&&options2.method)||'GET';fetches.push({url:url,method:method,body:options2&&options2.body?String(options2.body):null});
    const key=Object.keys(routes).filter(k=>url===k||url.startsWith(k)).sort((a,b)=>b.length-a.length)[0];
    if(!key)return response(404,{});
    const value=routes[key];const out=typeof value==='function'?value(url,method):value;
    return out&&out.json&&out.status!==undefined?out:response(200,out);};
  bootFetch=fetchImpl;      /* (a stand-in for the shell's door can send through the same recorder) */
  new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(process.argv[1],'utf8'))(doc,window,fetchImpl,fakeSetTimeout,fakeClearTimeout);
  return window;
}
const FIX=%FIXTURE%;
const LAYOUT=(positions,version)=>({schema_version:'1.0',page:'agent-map',project:null,positions:positions||{},version:version||0,updated_at:version?'2026-10-20T12:00:00+00:00':null});
const ROUTES=(extra)=>Object.assign({'/api/v1/agent-map':FIX,'/api/v1/ui-layouts':LAYOUT({},0),'/api/v1/capabilities/projects':{projects:[]}},extra||{});
const nodes=()=>all(ids['map-nodes'],n=>(n.className||'').split(' ').includes('map-node'));
const menuButtons=()=>all(ids['map-nodes'],n=>(n.className||'').split(' ').includes('map-menu-button'));
const nodeWith=text=>nodes().find(n=>(n.attrs['aria-label']||'').startsWith(text));
const menuOf=text=>menuButtons().find(n=>(n.attrs['aria-label']||'')==='Menu for '+text);
const at=n=>{const m=/translate\(([-0-9.]+) ([-0-9.]+)\)/.exec(n.attrs.transform);return {x:Number(m[1]),y:Number(m[2])};};
const view=()=>{const m=/translate\(([-0-9.]+) ([-0-9.]+)\) scale\(([-0-9.]+)\)/.exec(ids['map-viewport'].attrs.transform);return {x:Number(m[1]),y:Number(m[2]),k:Number(m[3])};};
const edgePaths=()=>all(ids['map-edges'],n=>n.tag==='path');
const badges=()=>all(ids['map-badges'],n=>(n.className||'')==='map-count');
const classes=n=>(n.className||'').split(' ');
const texts=n=>all(n,x=>x.tag==='text').map(x=>x.textContent);
const down=(node,x,y)=>dispatch(node,'pointerdown',{pointerId:1,clientX:x,clientY:y,button:0});
const move=(x,y)=>dispatch(ids['map-canvas'],'pointermove',{pointerId:1,clientX:x,clientY:y});
const up=(x,y)=>dispatch(ids['map-canvas'],'pointerup',{pointerId:1,clientX:x,clientY:y});
"""
MAP_NODE = MAP_NODE.replace("__SHELL_JS__", str(TEMPLATES / "shell.js"))


def scenario(case: unittest.TestCase, body: str) -> dict:
    script = MAP_NODE.replace("%PAGE%", json.dumps(page_elements())).replace("%FIXTURE%", json.dumps(FIXTURE))
    return run_node(case, script + "\n(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})().catch(e=>{console.error(e&&e.stack||e);process.exit(1);});", "agent-map.js")


class DrawingTests(unittest.TestCase):
    def test_one_node_for_each_node_and_one_line_for_each_edge(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          out.nodes=nodes().length;out.menus=menuButtons().length;out.paths=edgePaths().length;out.badges=badges().length;
          out.labels=nodes().map(n=>n.attrs['aria-label']);out.moves=nodes().every(n=>/^translate\\(-?[0-9.]+ -?[0-9.]+\\)$/.test(n.attrs.transform));
          out.arrows=edgePaths().every(p=>p.attrs['marker-end']==='url(#map-arrow)'&&/^M/.test(p.attrs.d));
          out.state=ids['map-state'].textContent;out.empty=ids['map-empty'].hidden;out.marked=SHELL.marked;
          out.shapes=nodes().map(n=>{const d=all(n,x=>x.className==='map-disc');return {anon:classes(n).includes('map-anon'),tags:d.map(x=>x.tag),w:Number(d[0].attrs.width),h:Number(d[0].attrs.height),circles:all(n,x=>x.tag==='circle'&&x.className==='map-disc').length};});
        """)
        self.assertEqual((len(FIXTURE["nodes"]), len(FIXTURE["nodes"]), len(FIXTURE["edges"]), 0), (seen["nodes"], seen["menus"], seen["paths"], seen["badges"]))
        self.assertTrue(seen["moves"] and seen["arrows"])
        for shape in seen["shapes"]:                                                      # (FC-33.3: a card is one rectangle: 240 wide, or the smaller plain one for a task you may not read)
            self.assertEqual((["rect"], 0), (shape["tags"], shape["circles"]))
            self.assertEqual(190 if shape["anon"] else 240, shape["w"])
            self.assertGreaterEqual(shape["h"], 53 if shape["anon"] else 88)
        self.assertEqual(1, len([shape for shape in seen["shapes"] if shape["anon"]]))
        self.assertEqual("", seen["state"])                                                   # (FC-31.6e2b: a full read leaves the status line empty; the count is not said)
        self.assertTrue(seen["empty"])
        self.assertGreaterEqual(seen["marked"], 1)
        self.assertIn("Task: Objective of T-a. Being worked on. (Running)", seen["labels"])

    def test_every_node_has_an_icon_a_label_beneath_and_a_name_a_screen_reader_can_say(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          const t=nodeWith('Task: Objective of T-a.');
          out.kinds=nodes().map(n=>classes(n).find(c=>c.startsWith('kind-')));out.icon=all(t,n=>n.className==='map-icon').length;out.texts=texts(t);
          out.roles=nodes().every(n=>n.attrs.role==='button'&&n.attrs.tabindex==='0'&&!!n.attrs['aria-label']);
        """)
        self.assertEqual({f"kind-{kind}" for kind in ("connection", "capability", "machine", "request", "plan", "task", "work_set", "attempt")}, set(seen["kinds"]))
        self.assertEqual(1, seen["icon"])
        self.assertIn("Objective of T-a", seen["texts"])
        self.assertTrue(seen["roles"])

    def test_a_bundle_of_more_than_three_is_one_line_with_a_count_badge_that_lists_the_tasks_and_their_links(self) -> None:
        script = MAP_NODE.replace("%PAGE%", json.dumps(page_elements())).replace("%FIXTURE%", json.dumps(bundle_fixture()))
        seen = run_node(self, script + r"""
          (async()=>{const out={};
            boot(ROUTES());await sleep(60);
            out.paths=edgePaths().length;out.badges=badges().length;out.badge=badges().map(b=>[b.attrs['aria-label'],texts(b)]);
            out.hiddenBefore=ids['map-bundle'].hidden;
            dispatch(badges()[0],'click');
            out.hiddenAfter=ids['map-bundle'].hidden;out.items=all(ids['map-bundle-list'],n=>n.tag==='li').length;
            out.links=all(ids['map-bundle-list'],n=>n.tag==='a').map(a=>a.attrs.href);out.text=ids['map-bundle-list'].textContent;
            docKey('Escape');out.closed=ids['map-bundle'].hidden;
            dispatch(badges()[0],'keydown',{key:'Enter'});out.byKey=ids['map-bundle'].hidden;
            console.log(JSON.stringify(out));process.exit(0);})();
        """, "agent-map.js")
        self.assertEqual((len(FIXTURE["edges"]), 1), (seen["paths"], seen["badges"]))      # (20 edges: fifteen single lines and the five-line bundle drawn as one)
        self.assertEqual([["This line stands for 5 recorded reviews of one task. Show them.", ["5"]]], seen["badge"])
        self.assertEqual((True, False, 5), (seen["hiddenBefore"], seen["hiddenAfter"], seen["items"]))
        self.assertEqual(["/review/rq-0123456789abcdef"] * 5, seen["links"])
        self.assertIn("Objective of T-b (", seen["text"])      # (the task is named; its id is not printed)
        self.assertNotIn("(T-b)", seen["text"])
        self.assertEqual((True, False), (seen["closed"], seen["byKey"]))

    def test_a_hidden_task_is_a_plain_grey_shape_with_no_link_and_no_actions(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          const h=nodeWith('Task: '+%s);
          out.classes=classes(h);out.rect=all(h,n=>n.tag==='rect').length;out.circles=all(h,n=>n.tag==='circle'&&n.className==='map-disc').length;out.icons=all(h,n=>n.className==='map-icon').length;
          out.links=all(h,n=>n.tag==='a').length;out.texts=texts(h);
          const before=fetches.length;
          down(h,100,100);up(100,100);
          out.panel={hidden:ids['map-panel'].hidden,title:ids['map-panel-title'].textContent,state:ids['map-panel-state'].textContent,link:ids['map-panel-link'].children.length,
            identity:ids['map-panel-identity'].textContent,flags:ids['map-panel-flags'].children.length};
          out.caps=fetches.slice(before).filter(f=>f.url.includes('/tasks/')).length;
          dispatch(menuOf(%s),'click');
          out.menu=ids['map-menu'].textContent;
          out.dragged=(()=>{const first=at(h);down(h,100,100);move(160,160);up(160,160);return JSON.stringify(first)===JSON.stringify(at(h));})();
          out.timers=pending().filter(t=>t.ms===2000).length;
          out.listLinks=null;
        """ % (json.dumps(ANON), json.dumps(ANON)))
        self.assertIn("map-anon", seen["classes"])
        self.assertEqual((1, 0, 0, 0), (seen["rect"], seen["circles"], seen["icons"], seen["links"]))
        self.assertTrue(any(text.startswith("a task in a project not") for text in seen["texts"]), seen["texts"])
        self.assertEqual((False, ANON, "State: Being worked on (Running)", 0, 0), (seen["panel"]["hidden"], seen["panel"]["title"], seen["panel"]["state"], seen["panel"]["link"], seen["panel"]["flags"]))
        self.assertIn("Nothing more about this task is shown to you", seen["panel"]["identity"])
        self.assertEqual(0, seen["caps"])                                                   # (nothing about it is read: it has no task id)
        self.assertEqual("Show details", seen["menu"])                                      # (no copy of an id, no placeholder for an action)
        self.assertTrue(seen["dragged"])                                                    # (its place is automatic: its id changes with every answer)
        self.assertEqual(0, seen["timers"])

    def test_every_condition_is_drawn_with_a_class_a_glyph_and_words_and_an_unknown_one_is_not_guessed(self) -> None:
        seen = scenario(self, """
          const clone=o=>JSON.parse(JSON.stringify(o));const answer=clone(FIX);
          const names=%s;
          names.forEach(name=>answer.nodes.push({id:'task:Z-'+name,kind:'task',label:'Z '+name,state:'QUEUED',words:'raw',task_id:'Z-'+name,condition:name,condition_words:'Words '+name}));
          answer.nodes.push({id:'task:Z-NEW',kind:'task',label:'Z NEW',state:'QUEUED',words:'raw',task_id:'Z-NEW',condition:'SOMETHING_NEW',condition_words:'Words NEW'});
          answer.nodes.push({id:'task:Z-NONE',kind:'task',label:'Z NONE',state:'QUEUED',words:'raw',task_id:'Z-NONE'});
          boot(ROUTES({'/api/v1/agent-map':answer}));await sleep(60);
          out.rows=nodes().filter(n=>/^Task: Z /.test(n.attrs['aria-label']||'')).map(n=>({label:n.attrs['aria-label'],classes:classes(n),
            badge:all(n,x=>x.className==='map-state-badge').map(b=>texts(b).join('')),words:all(n,x=>x.className==='map-words').map(x=>x.textContent),
            rings:all(n,x=>(x.className||'').startsWith('map-ring')).map(x=>x.className)}));
          const L=W.AgentMapLayout;out.conditions=L.CONDITIONS;out.badges=L.BADGES;
          out.fn=['RUNNING','NOPE',undefined].map(c=>L.conditionOf(c===undefined?{kind:'plan'}:{condition:c}));
        """ % json.dumps(list(agent_map.CONDITIONS_1_2)))
        self.assertEqual(set(agent_map.CONDITIONS_1_2), set(seen["conditions"]))              # (the page and the controller agree on the closed set the page asks for: schema 1.1, FC-33.3)
        self.assertEqual(set(agent_map.BADGES), set(seen["badges"]))
        self.assertEqual(["RUNNING", "UNKNOWN", None], seen["fn"])
        rows = {row["label"].split(". ")[0].removeprefix("Task: "): row for row in seen["rows"]}
        for name in agent_map.CONDITIONS_1_2:
            row = rows[f"Z {name}"]
            with self.subTest(condition=name):
                self.assertIn("cond-" + name.lower().replace("_", "-"), row["classes"])
                if seen["conditions"][name].get("icon"):                                         # (FC-33.3: Disconnected's mark is a plug drawn as a shape, not a letter)
                    self.assertEqual([[]], [[text for text in row["badge"] if text]])
                else:
                    self.assertEqual([seen["conditions"][name]["glyph"]], row["badge"])           # (a glyph in the badge, whatever the colour)
                self.assertTrue(seen["conditions"][name]["glyph"] != "")
                self.assertEqual(f"Words {name}", " ".join(row["words"]))                                 # (and the controller's words under the node)
                self.assertIn(f"Words {name}", row["label"])
                self.assertIn(f"({seen['conditions'][name]['name']})", row["label"])
        self.assertIn("cond-unknown", rows["Z NEW"]["classes"])                                   # (a value the page does not know is "not recognised", never a guess)
        self.assertEqual(["?"], rows["Z NEW"]["badge"])
        self.assertFalse([name for name in rows["Z NONE"]["classes"] if name.startswith("cond-")])      # (a node with no condition has no state look)
        self.assertEqual([], rows["Z NONE"]["badge"])

    def test_no_two_conditions_of_one_kind_of_node_look_alike_and_none_depends_on_colour(self) -> None:
        css = (TEMPLATES / "agent-map.css").read_text()
        properties: dict[str, dict[str, str]] = {}
        for selectors, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
            for name in re.findall(r"\.cond-([a-z-]+)", selectors):
                if "--cond-" in body and ".map-key" not in selectors and ".map-node" not in selectors:
                    properties.setdefault(name, {}).update(dict(re.findall(r"(--cond-[a-z]+):([^;]+)", body)))
        seen = scenario(self, "boot(ROUTES());await sleep(60);out.c=W.AgentMapLayout.CONDITIONS;")
        task_conditions = ["RUNNING", "HOLD_REQUESTED", "HELD", "BLOCKED", "STOP_REQUESTED", "STOP_UNCONFIRMED", "STOPPED", "REVIEW_REQUIRED", "NEEDS_PERSON", "WAITING", "DONE", "FAILED", "UNKNOWN"]
        agent_conditions = ["IDLE", "ACTIVE_AGENT", "UNAVAILABLE", "UNKNOWN"]
        for group in (task_conditions, agent_conditions):
            signatures = {}
            for name in group:
                slug = name.lower().replace("_", "-")
                self.assertIn(slug, properties, name)                                           # (every condition has its look, in theme tokens)
                style = seen["c"][name]
                signature = (style["glyph"], style["ring"], tuple(sorted(properties[slug].items())))
                self.assertNotIn(signature, signatures, f"{name} looks like {signatures.get(signature)}")
                signatures[signature] = name
                self.assertTrue(style["words"] and style["name"], name)                         # (words as well as a mark)
        for name, rules in properties.items():
            self.assertRegex(rules.get("--cond-colour", ""), r"^var\(--[a-z-]+\)$", name)         # (colours only from the theme)

    def test_a_corrected_plan_is_a_labelled_badge_in_words_beside_the_condition(self) -> None:
        seen = scenario(self, """
          const clone=o=>JSON.parse(JSON.stringify(o));const nodeOf=(a,id)=>a.nodes.find(n=>n.id===id);const answer=clone(FIX);
          const t=nodeOf(answer,'task:T-b');t.badge='REPLANNING';t.pending_plan={status:'PLANNING'};t.condition_words='Waiting: held by a person. A corrected plan is being prepared';
          const a=nodeOf(answer,'task:T-a');a.badge='PLAN_EXPIRED';a.pending_plan={status:'EXPIRED'};
          boot(ROUTES({'/api/v1/agent-map':answer}));await sleep(60);
          const row=(label)=>{const n=nodeWith(label);return {classes:classes(n),tags:all(n,x=>(x.className||'').startsWith('map-plan-badge')).map(b=>texts(b).join('')),label:n.attrs['aria-label']};};
          out.c=row('Task: Objective of T-c.');out.b=row('Task: Objective of T-b.');out.a=row('Task: Objective of T-a.');out.hidden=row('Task: '+%s);
          const c=nodeWith('Task: Objective of T-c.');down(c,10,10);up(10,10);out.flags=ids['map-panel-flags'].textContent;
        """ % json.dumps(ANON))
        self.assertEqual((["Review"], True), (seen["c"]["tags"], "badge-review-required" in seen["c"]["classes"]))
        self.assertEqual(["Replanning"], seen["b"]["tags"])
        self.assertEqual(["Plan expired"], seen["a"]["tags"])
        self.assertEqual([], seen["hidden"]["tags"])                                              # (a task you may not read has no plan badge)
        self.assertIn("Review required: a corrected plan is waiting for confirmation", seen["c"]["label"])
        self.assertIn("Corrected planWaiting for confirmation", seen["flags"])

    def test_the_legend_lists_every_condition_and_badge_with_its_words_on_the_page_and_in_the_list_view(self) -> None:
        html = page_text("agent-map.html")
        self.assertEqual(2, html.count("Color and Icon Mapping"))      # (FC-31.0: the legend has a new title, shows below the map, and the help "How to use the map" follows it)
        self.assertNotIn("What the colours mean", html)
        self.assertLess(html.index('id="map-stage"'), html.index('id="map-legend"'))
        self.assertLess(html.index('id="map-legend"'), html.index('id="map-help"'))
        self.assertIn("a white triangle is an attempt", html)       # (scope decision 7: the code already gives the triangle a meaning, the symbol of an attempt, so that meaning stands)
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          const rows=id=>all(ids[id],n=>n.tag==='li').map(n=>({condition:n.attrs['data-condition']||null,badge:n.attrs['data-badge']||null,text:n.textContent}));
          out.page=rows('map-legend-list');out.list=rows('map-list-legend-list');out.conditions=W.AgentMapLayout.CONDITIONS;out.badges=W.AgentMapLayout.BADGES;
        """)
        for key in ("page", "list"):
            shown = seen[key]
            self.assertEqual(list(agent_map.CONDITIONS_1_2), [row["condition"] for row in shown if row["condition"]], key)      # (FC-33.3: DISCONNECTED sits after UNAVAILABLE)
            self.assertEqual(list(agent_map.BADGES), [row["badge"] for row in shown if row["badge"]], key)
            for row in shown:
                if row["condition"]:
                    style = seen["conditions"][row["condition"]]
                    self.assertIn(style["name"], row["text"])
                    self.assertIn(style["words"], row["text"])
                    if not style.get("icon"):      # (FC-33.3: a condition drawn as an icon, the plug of Disconnected, has no letter in its swatch)
                        self.assertIn(style["glyph"], row["text"])
                elif row["badge"]:
                    self.assertIn(seen["badges"][row["badge"]]["words"], row["text"])
                else:                                                                           # (FC-33.3: the legend's last row is the white triangle, an attempt)
                    self.assertIn("An attempt", row["text"])

    def test_the_legend_and_the_help_are_closed_dropdowns_and_there_is_no_page_note(self) -> None:
        html = page_text("agent-map.html")
        for pid, title in (("map-legend", "Color and Icon Mapping"), ("map-help", "How to use the map")):
            tag = re.search(r'<details id="%s"[^>]*>' % pid, html).group(0)
            self.assertNotIn("open", tag.replace(pid, ""))
            self.assertRegex(html, r'(?s)<details id="%s"[^>]*>\s*<summary><h2 id="%s-title">%s</h2></summary>' % (pid, pid, title))
        self.assertNotIn("From the controller's saved records", html)      # issue row 75: no note at the foot of the page
        self.assertNotIn("map-page-note-text", html)

    def test_blocked_with_a_corrected_plan_keeps_its_blocked_shape_adds_the_badge_and_says_both_in_the_panel(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          const c=nodeWith('Task: Objective of T-c.');
          out.classes=classes(c);out.rings=all(c,n=>(n.className||'').startsWith('map-ring')).length;out.badge=all(c,x=>x.className==='map-state-badge').map(b=>texts(b).join(''));
          down(c,10,10);up(10,10);
          out.flags=ids['map-panel-flags'].textContent;out.state=ids['map-panel-state'].textContent;
          const a=nodeWith('Task: Objective of T-a.');down(a,10,10);up(10,10);out.flagsA=ids['map-panel-flags'].textContent;
        """)
        self.assertIn("cond-blocked", seen["classes"])
        self.assertIn("badge-review-required", seen["classes"])
        self.assertEqual(0, seen["rings"])
        self.assertEqual(["!"], seen["badge"])
        self.assertIn("Blocked or stoppedYes: The worker's result was not accepted", seen["flags"])
        self.assertIn("Needs a personYes", seen["flags"])
        self.assertIn("State: Blocked: The worker's result was not accepted. Review required: a corrected plan is waiting for confirmation (Blocked)", seen["state"])
        self.assertIn("Blocked or stoppedNo", seen["flagsA"])
        self.assertIn("Needs a personNo", seen["flagsA"])


class PanelTests(unittest.TestCase):
    def test_selecting_a_node_opens_the_panel_with_its_identity_state_link_and_times(self) -> None:
        seen = scenario(self, """
          boot(ROUTES({'/api/v1/tasks/T-a/capabilities':{schema_version:'1.0',task_id:'T-a',attempt_number:1,status:'given',skills:[{id:'s1',name:'Docs style',reason:'matches the files'}],
            connections:[{id:'c1',name:'Tool server',reason:'',loaded:false,status:'not loaded'}],unresolved:null}}));await sleep(60);
          const a=nodeWith('Task: Objective of T-a.');
          out.before=ids['map-panel'].hidden;
          down(a,10,10);up(10,10);await sleep(30);
          out.after=ids['map-panel'].hidden;out.title=ids['map-panel-title'].textContent;out.kind=ids['map-panel-kind'].textContent;out.state=ids['map-panel-state'].textContent;
          out.identity=ids['map-panel-identity'].textContent;out.activity=ids['map-panel-activity'].textContent;
          out.link=all(ids['map-panel-link'],n=>n.tag==='a').map(n=>[n.attrs.href,n.textContent]);
          out.caps=fetches.filter(f=>f.url.includes('/tasks/')).map(f=>f.url);out.capsShown=ids['map-panel-capabilities'].hidden;out.capsText=ids['map-panel-capabilities-body'].textContent;
          out.selected=classes(a).includes('map-selected');out.focus=doc.activeElement===a;      /* (FC-22.6: a pointer selection keeps the focus on the node) */
          out.buttons=all(ids['map-panel'],n=>n.tag==='button').length;
          const m=nodeWith('Machine: machine-1.');down(m,10,10);up(10,10);await sleep(30);
          out.machine=ids['map-panel-identity'].textContent;out.machineCaps=fetches.filter(f=>f.url.includes('/tasks/')).length;out.machineFlags=ids['map-panel-flags'].children.length;
          out.machineLink=ids['map-panel-link'].children.length;
        """)
        self.assertEqual((True, False, "Objective of T-a", "TASK"), (seen["before"], seen["after"], seen["title"], seen["kind"]))
        self.assertEqual("State: Being worked on (Running)", seen["state"])
        self.assertNotIn("T-a", seen["identity"].replace("Objective of T-a", ""))
        for expected in ("Projectexample/example-project", "Attempt number1"):
            self.assertIn(expected, seen["identity"])
        self.assertIn("Last updated: 2026-10-20 11:00", seen["activity"])
        self.assertEqual([["/review/rq-0123456789abcdef", "Open the review page for this task"]], seen["link"])
        self.assertEqual(["/api/v1/tasks/T-a/capabilities"], seen["caps"])
        self.assertFalse(seen["capsShown"])
        self.assertIn("Skill: Docs style (matches the files)", seen["capsText"])
        self.assertIn("Connection: Tool server (not loaded)", seen["capsText"])
        self.assertTrue(seen["selected"] and seen["focus"])
        self.assertEqual(0, seen["buttons"])                                                # (the page script draws no button in the panel; Close and the note are in the markup)
        self.assertIn("Machinemachine-1", seen["machine"])
        self.assertEqual((1, 0, 0), (seen["machineCaps"], seen["machineFlags"], seen["machineLink"]))      # (no skills read for a machine, no flags, no link)

    def test_the_sheet_checkbox_and_radios_sit_level_with_their_words_like_the_item_pick_rows(self) -> None:
        html = (TEMPLATES / "agent-map.html").read_text(encoding="utf-8")
        for box in ("map-sheet-interrupt", "map-sheet-mode-finish", "map-sheet-mode-interrupt"):
            label = re.search(rf'<label\b([^>]*)>\s*<input id="{box}"', html)
            self.assertIsNotNone(label, box)
            self.assertRegex(label.group(1), r'class="(?:[^"]* )?qualify-choice(?: [^"]*)?"', box)
        css = (TEMPLATES / "agent-map.css").read_text(encoding="utf-8")
        self.assertIn(".map-sheet label.qualify-choice{display:flex}", css)      # (the sheet's block-label rule would otherwise win)
        shared = (TEMPLATES / "dashboard.css").read_text(encoding="utf-8")
        self.assertIn(".qualify-choice{display:flex;align-items:center;gap:.6rem", shared)

    def test_the_panel_has_an_actions_section_the_script_fills_and_no_static_button_that_acts(self) -> None:
        html, collector = parse("agent-map.html")
        section = re.search(r'<section id="map-panel-actions".*?</section>', html, re.S).group(0)
        self.assertNotIn("Actions arrive in a later update.", html)                          # (FC-22.3 replaced the placeholder)
        for needed in ("map-panel-actions-note", "map-panel-actions-list", "map-panel-agents"):
            self.assertIn(f'id="{needed}"', section)
        self.assertNotRegex(section, r"<button|<a |<input|<select")                          # (the buttons are drawn by the script, only for the actions that fit)
        panel = re.search(r'<aside id="map-panel".*?</aside>', html, re.S).group(0)
        self.assertEqual(["map-panel-close"], re.findall(r'<button id="([^"]+)"', panel))      # (the one static button of the panel closes it)

    def test_escape_closes_the_menu_and_the_panel_and_a_stale_capability_answer_is_not_shown(self) -> None:
        seen = scenario(self, """
          boot(ROUTES({'/api/v1/tasks/T-a/capabilities':{schema_version:'1.0',task_id:'T-a',attempt_number:1,status:'none_yet',skills:[],connections:[],unresolved:null}}));await sleep(60);
          const a=nodeWith('Task: Objective of T-a.');
          dispatch(a,'keydown',{key:'Enter'});out.opened=ids['map-panel'].hidden;
          docKey('Escape');out.closed=ids['map-panel'].hidden;out.selected=classes(a).includes('map-selected');out.focusBack=doc.activeElement===a;
          out.caps=ids['map-panel-capabilities'].hidden;
        """)
        self.assertEqual((False, True, False, True), (seen["opened"], seen["closed"], seen["selected"], seen["focusBack"]))


class ListViewTests(unittest.TestCase):
    def test_the_list_view_is_the_same_nodes_and_connections_as_a_table_with_links_only_where_the_server_sent_one(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          dispatch(ids['map-list-toggle'],'click');
          out.pressed=ids['map-list-toggle'].attrs['aria-pressed'];out.toggle=ids['map-list-toggle'].textContent;out.list=ids['map-list'].hidden;out.stage=ids['map-stage'].hidden;
          const rows=all(ids['map-list-nodes'],n=>n.tag==='tr');const edgeRows=all(ids['map-list-edges'],n=>n.tag==='tr');
          out.nodeRows=rows.length;out.edgeRows=edgeRows.length;out.first=rows.map(r=>all(r,c=>c.tag==='td').map(c=>c.textContent));
          out.edges=edgeRows.map(r=>all(r,c=>c.tag==='td').map(c=>c.textContent));
          out.links=all(ids['map-list'],n=>n.tag==='a').map(a=>a.attrs.href);
          dispatch(ids['map-list-toggle'],'click');out.back=[ids['map-list'].hidden,ids['map-stage'].hidden,ids['map-list-toggle'].textContent];
        """)
        self.assertEqual(("true", "Map view", False, True), (seen["pressed"], seen["toggle"], seen["list"], seen["stage"]))
        self.assertEqual((len(FIXTURE["nodes"]), len(FIXTURE["edges"])), (seen["nodeRows"], seen["edgeRows"]))
        by_name = {row[1]: row for row in seen["first"]}
        self.assertEqual(["Task", "Objective of T-a", "Being worked on (Running)", "Open"], by_name["Objective of T-a"])
        self.assertEqual(["Task", ANON, "Being worked on (Running)", "None"], by_name[ANON])
        self.assertEqual("Blocked: The worker's result was not accepted. Review required: a corrected plan is waiting for confirmation (Blocked)", by_name["Objective of T-c"][2])
        self.assertIn(["Plan plan-1", "has the task", "Objective of T-a", "Open"], seen["edges"])
        self.assertIn([ANON, "runs on", "machine-1", "None"], seen["edges"])                  # (an edge of a hidden task has no link)
        self.assertTrue(all(link == "/review/rq-0123456789abcdef" for link in seen["links"]))
        self.assertEqual([True, False, "List view"], seen["back"])


class FilterAndPollingTests(unittest.TestCase):
    def test_the_filters_and_the_project_are_query_parameters_of_the_map_and_the_layout_read(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          const urls=()=>fetches.map(f=>decodeURIComponent(f.url));
          out.first=urls().filter(u=>u.startsWith('/api/v1/agent-map'));out.layout=urls().filter(u=>u.startsWith('/api/v1/ui-layouts'));
          out.sinceHidden=ids['map-since-wrap'].hidden;
          fetches.length=0;ids['map-filter'].value='completed';dispatch(ids['map-filter'],'change');await sleep(60);
          out.completed=urls().filter(u=>u.startsWith('/api/v1/agent-map'));out.sinceShown=ids['map-since-wrap'].hidden;out.since=ids['map-since'].value;out.min=ids['map-since'].attrs.min;out.max=ids['map-since'].attrs.max;
          fetches.length=0;ids['map-since'].value='2026-10-01';dispatch(ids['map-since'],'change');await sleep(60);out.picked=urls().filter(u=>u.startsWith('/api/v1/agent-map'));
          fetches.length=0;ids['map-filter'].value='history';dispatch(ids['map-filter'],'change');await sleep(60);out.history=urls().filter(u=>u.startsWith('/api/v1/agent-map'));
          fetches.length=0;ids['map-project'].value='example/example-project';dispatch(ids['map-project'],'change');await sleep(60);
          out.project=urls().filter(u=>u.startsWith('/api/v1/agent-map'));out.projectLayout=urls().filter(u=>u.startsWith('/api/v1/ui-layouts'));
          fetches.length=0;ids['map-filter'].value='current';dispatch(ids['map-filter'],'change');await sleep(60);out.current=urls().filter(u=>u.startsWith('/api/v1/agent-map'));
          out.options=all(ids['map-project'],n=>n.tag==='option').map(o=>o.value);
        """)
        self.assertEqual(["/api/v1/agent-map?filter=current&schema=1.2"], seen["first"])      # (FC-33.3: the page asks for schema 1.2)
        self.assertEqual(["/api/v1/ui-layouts?page=agent-map&project="], seen["layout"])
        self.assertTrue(seen["sinceHidden"])
        self.assertEqual(1, len(seen["completed"]))
        self.assertRegex(seen["completed"][0], r"^/api/v1/agent-map\?filter=completed&since=\d{4}-\d{2}-\d{2}T00:00:00\.000Z&schema=1\.2$")
        self.assertFalse(seen["sinceShown"])
        self.assertRegex(seen["since"], r"^\d{4}-\d{2}-\d{2}$")
        self.assertRegex(seen["min"], r"^\d{4}-\d{2}-\d{2}$")
        self.assertLess(seen["min"], seen["since"])
        self.assertLessEqual(seen["since"], seen["max"])
        self.assertEqual(["/api/v1/agent-map?filter=completed&since=2026-10-01T00:00:00.000Z&schema=1.2"], seen["picked"])
        self.assertEqual(["/api/v1/agent-map?filter=history&since=2026-10-01T00:00:00.000Z&schema=1.2"], seen["history"])
        self.assertEqual(["/api/v1/agent-map?filter=history&since=2026-10-01T00:00:00.000Z&project=example/example-project&schema=1.2"], seen["project"])
        self.assertEqual(["/api/v1/ui-layouts?page=agent-map&project=example/example-project"], seen["projectLayout"])      # (each project has its own saved layout)
        self.assertEqual(["/api/v1/agent-map?filter=current&project=example/example-project&schema=1.2"], seen["current"])
        self.assertIn("example/example-project", seen["options"])                            # (the picker lists the projects seen in the answers)

    def test_the_since_picker_is_limited_to_ninety_days_by_its_markup(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          out.min=ids['map-since'].attrs.min;out.max=ids['map-since'].attrs.max;out.today=new Date().toISOString().slice(0,10);
          out.days=Math.round((Date.parse(out.max)-Date.parse(out.min))/86400000);
        """)
        self.assertEqual(seen["today"], seen["max"])
        self.assertLessEqual(seen["days"], 90)
        self.assertGreaterEqual(seen["days"], 85)

    def test_it_polls_every_ten_seconds_pauses_when_the_tab_is_hidden_and_never_polls_faster_after_an_error(self) -> None:
        seen = scenario(self, """
          let failing=false;
          boot(ROUTES({'/api/v1/agent-map':()=>failing?response(500,{}):FIX}));await sleep(60);
          const maps=()=>fetches.filter(f=>f.url.startsWith('/api/v1/agent-map')).length;
          out.firstDelay=pending().map(t=>t.ms);out.afterFirst=maps();
          await fire(10000);await sleep(40);out.afterPoll=maps();
          setHidden(true);out.pendingWhileHidden=pending().length;
          const before=maps();setHidden(false);await sleep(40);out.afterVisible=maps()-before;out.delayAfterVisible=pending().map(t=>t.ms);
          failing=true;const delays=[];
          for(let i=0;i<6;i++){const next=pending().map(t=>t.ms)[0];delays.push(next);await fire(next);await sleep(30);}
          out.delays=delays;failing=false;
          const last=pending().map(t=>t.ms)[0];await fire(last);await sleep(30);out.recovered=pending().map(t=>t.ms);
          out.message=ids['map-state'].textContent;
        """)
        self.assertEqual([10000], seen["firstDelay"])
        self.assertEqual((1, 2), (seen["afterFirst"], seen["afterPoll"]))
        self.assertEqual(0, seen["pendingWhileHidden"])                                      # (nothing is scheduled while the tab is hidden)
        self.assertEqual(1, seen["afterVisible"])                                           # (and it reads again at once when it is shown)
        self.assertEqual([10000], seen["delayAfterVisible"])
        self.assertEqual([10000, 20000, 40000, 60000, 60000, 60000], seen["delays"])      # (a failure never makes it faster; it backs off to a minute)
        self.assertEqual([10000], seen["recovered"])

    def test_the_status_line_warns_of_a_truncated_map_words_a_failure_and_is_emptied_by_a_later_full_read(self) -> None:      # FC-31.6e2b (D-123)
        seen = scenario(self, """
          boot(ROUTES({'/api/v1/agent-map':()=>Object.assign({},FIX,{truncated:true})}));await sleep(60);
          out.truncated=ids['map-state'].textContent;
        """)
        self.assertTrue(seen["truncated"].startswith("Some work is not shown: the map holds at most 500 nodes and 2,000 connections"))
        seen = scenario(self, """
          let failing=true;
          boot(ROUTES({'/api/v1/agent-map':()=>failing?response(500,{}):FIX}));await sleep(60);
          out.failed=ids['map-state'].textContent;
          failing=false;await fire(pending().map(t=>t.ms)[0]);await sleep(60);
          out.later=ids['map-state'].textContent;
        """)
        self.assertEqual("The map could not be loaded. It will be tried again.", seen["failed"])
        self.assertEqual("", seen["later"])

    def test_errors_are_said_in_words_and_a_project_the_reader_may_not_read_is_dropped(self) -> None:
        seen = scenario(self, """
          boot(ROUTES({'/api/v1/agent-map':url=>url.includes('project=')?response(404,{error:'not_found',message:'That project is not known to you.'}):FIX}));await sleep(60);
          ids['map-project'].value='example/secret';dispatch(ids['map-project'],'change');await sleep(80);
          out.note=ids['map-note'].textContent;out.project=ids['map-project'].value;out.nodes=nodes().length;
        """)
        self.assertEqual("That project is not known to you.", seen["note"])
        self.assertEqual(("", len(FIXTURE["nodes"])), (seen["project"], seen["nodes"]))

    def test_a_sign_in_that_ended_is_said_in_words(self) -> None:
        seen = scenario(self, """
          boot(ROUTES({'/api/v1/agent-map':response(401,{})}));await sleep(60);
          out.state=ids['map-state'].textContent;out.note=ids['map-note'].textContent;
        """)
        self.assertEqual("Sign in to see the map.", seen["state"])
        self.assertIn("Sign in again", seen["note"])


class LayoutTests(unittest.TestCase):
    def test_the_automatic_layout_is_deterministic_and_in_columns_by_kind(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          const L=W.AgentMapLayout;
          const first=L.autoLayout(FIX.nodes,FIX.edges),second=L.autoLayout(FIX.nodes,FIX.edges);
          const shuffled=L.autoLayout(FIX.nodes.slice().reverse(),FIX.edges.slice().reverse());
          out.same=JSON.stringify(first)===JSON.stringify(second);out.shuffled=JSON.stringify(first)===JSON.stringify(shuffled);
          out.columns={};FIX.nodes.forEach(n=>{(out.columns[n.kind]=out.columns[n.kind]||new Set()).add(first[n.id].x);});
          Object.keys(out.columns).forEach(k=>out.columns[k]=Array.from(out.columns[k]));
          out.all=FIX.nodes.every(n=>Number.isInteger(first[n.id].x)&&Number.isInteger(first[n.id].y));
          out.onPage=nodes().map(n=>at(n));out.expected=FIX.nodes.map(n=>first[n.id]);
        """)
        self.assertTrue(seen["same"] and seen["shuffled"] and seen["all"])
        columns = seen["columns"]
        self.assertTrue(all(len(xs) == 1 for xs in columns.values()), columns)
        order = [columns[kind][0] for kind in ("connection", "request", "plan", "task", "attempt", "machine")]
        self.assertEqual(sorted(set(order)), order)                                           # (the columns run left to right in the order the contract gives)
        self.assertEqual(columns["connection"], columns["capability"])
        self.assertEqual(columns["request"], columns["work_set"])
        self.assertEqual(sorted(seen["expected"], key=lambda p: (p["x"], p["y"])), sorted(seen["onPage"], key=lambda p: (p["x"], p["y"])))

    def test_one_barycentre_pass_reduces_crossings_and_ties_are_broken_by_id(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          const L=W.AgentMapLayout;
          const mk=(kind,id)=>({id:kind+':'+id,kind:kind,label:id});
          const nodes=[mk('plan','p1'),mk('plan','p2'),mk('task','t1'),mk('task','t2'),mk('task','t3')];
          const edges=[{from:'plan:p2',to:'task:t1'},{from:'plan:p1',to:'task:t2'}];
          const p=L.autoLayout(nodes,edges);
          out.order=['task:t1','task:t2','task:t3'].sort((a,b)=>p[a].y-p[b].y);
          out.empty=Object.keys(L.autoLayout([],[])).length;
          const lone=L.autoLayout([mk('task','b'),mk('task','a'),mk('task','c')],[]);out.ties=['task:a','task:b','task:c'].map(id=>lone[id].y);
          out.unknownKind=Object.keys(L.autoLayout([{id:'strange:x',kind:'strange',label:'x'}],[])).length;
        """)
        self.assertEqual(["task:t2", "task:t1", "task:t3"], seen["order"])                     # (t2 hangs from p1, which is above p2, so it goes first; t3 has no neighbour and goes last)
        self.assertEqual(0, seen["empty"])
        self.assertEqual(sorted(seen["ties"]), seen["ties"])
        self.assertEqual(1, seen["unknownKind"])

    def test_saved_positions_override_the_automatic_ones_for_the_nodes_they_name_and_new_nodes_get_automatic_ones(self) -> None:
        seen = scenario(self, """
          boot(ROUTES({'/api/v1/ui-layouts':LAYOUT({'task:T-a':{x:900,y:700},'task:gone':{x:1,y:1},'machine:machine-1':{x:'bad',y:2}},4)}));await sleep(60);
          const L=()=>W.AgentMapLayout;const auto=L().autoLayout(FIX.nodes,FIX.edges);
          out.saved=at(nodeWith('Task: Objective of T-a.'));out.other=at(nodeWith('Task: Objective of T-b.'));out.autoB=auto['task:T-b'];
          out.badSaved=at(nodeWith('Machine: machine-1.'));out.autoMachine=auto['machine:machine-1'];
          out.merged=L().effectivePositions(FIX.nodes,auto,{'task:T-a':{x:5,y:6}})['task:T-a'];
        """)
        self.assertEqual({"x": 900, "y": 700}, seen["saved"])
        self.assertEqual(seen["autoB"], seen["other"])                                       # (a node with no saved position is placed automatically)
        self.assertEqual(seen["autoMachine"], seen["badSaved"])                              # (a saved position that is not two numbers is ignored)
        self.assertEqual({"x": 5, "y": 6}, seen["merged"])

    def test_dragging_a_node_saves_after_two_seconds_with_the_version_and_a_click_does_not_move_it(self) -> None:
        seen = scenario(self, """
          boot(ROUTES({'/api/v1/ui-layouts':LAYOUT({},3)}));await sleep(60);
          const a=nodeWith('Task: Objective of T-a.');const start=at(a);const k=view().k;
          down(a,100,100);move(103,102);out.slopMoved=JSON.stringify(at(a))!==JSON.stringify(start);up(103,102);
          out.clickSaves=intents.length;out.clickPanel=ids['map-panel'].hidden;out.timers0=pending().filter(t=>t.ms===2000).length;
          docKey('Escape');
          down(a,100,100);move(160,140);out.moving=at(a);up(160,140);
          out.afterDrag=at(a);out.panelStaysClosed=ids['map-panel'].hidden;out.immediately=intents.length;out.timers=pending().filter(t=>t.ms===2000).length;
          out.expectedMove={x:Math.round(start.x+60/k),y:Math.round(start.y+40/k)};
          down(a,0,0);move(10,0);up(10,0);out.timersAfterSecond=pending().filter(t=>t.ms===2000).length;      // (a second drag restarts the wait: still one save)
          await fire(2000);await sleep(30);
          out.saves=intents.map(i=>({intent:i.intent_type,target:i.target,params:i.params,key:i.idempotency_key}));out.note=ids['map-note'].textContent;
          down(a,0,0);move(0,20);up(0,20);await fire(2000);await sleep(30);
          out.second=intents[1]&&intents[1].params.expected_version;out.start=start;
        """)
        self.assertFalse(seen["slopMoved"])                                                  # (under four pixels is a click)
        self.assertEqual((0, False, 0), (seen["clickSaves"], seen["clickPanel"], seen["timers0"]))
        self.assertEqual(seen["expectedMove"], seen["moving"])                                # (the node follows the pointer by the zoomed distance)
        self.assertEqual((0, 1, 1), (seen["immediately"], seen["timers"], seen["timersAfterSecond"]))
        self.assertTrue(seen["panelStaysClosed"])                                            # (a drag is not a selection)
        self.assertEqual(1, len(seen["saves"]))
        save = seen["saves"][0]
        self.assertEqual(("ui.layout.save", "agent-map"), (save["intent"], save["target"]))
        self.assertEqual({"positions", "expected_version"}, set(save["params"]))              # (no project: the view of all projects)
        self.assertEqual(3, save["params"]["expected_version"])
        self.assertEqual({"task:T-a"}, set(save["params"]["positions"]))
        self.assertTrue(all(isinstance(value, int) for value in save["params"]["positions"]["task:T-a"].values()))
        self.assertTrue(save["key"].startswith("ui-test-"))
        self.assertEqual("Layout saved.", seen["note"])
        self.assertEqual(4, seen["second"])                                                 # (the version the controller answered with is the next expected_version)

    def test_a_drag_in_a_project_view_saves_for_that_project_and_never_a_hidden_id(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          ids['map-project'].value='example/example-project';dispatch(ids['map-project'],'change');await sleep(60);
          const a=nodeWith('Task: Objective of T-a.');down(a,0,0);move(30,30);up(30,30);await fire(2000);await sleep(30);
          out.params=intents[0].params;
        """)
        self.assertEqual("example/example-project", seen["params"]["project"])
        self.assertTrue(all(not key.startswith("hidden:") for key in seen["params"]["positions"]))

    def test_a_stale_save_reloads_the_layout_and_says_so_and_other_failures_are_said_in_words(self) -> None:
        seen = scenario(self, """
          let layout=LAYOUT({},1);
          boot(ROUTES({'/api/v1/ui-layouts':()=>layout}));await sleep(60);
          const a=nodeWith('Task: Objective of T-a.');
          intentHandler=env=>{layout=LAYOUT({'task:T-a':{x:11,y:22}},2);return {status:409,body:{error:'conflict',message:'Your layout changed in another window; reload to see it. (The saved layout is at version 2.)'}};};
          down(a,0,0);move(30,30);up(30,30);await fire(2000);await sleep(60);
          out.note=ids['map-note'].textContent;out.moved=at(nodeWith('Task: Objective of T-a.'));
          intentHandler=env=>({status:404,body:{error:'not_found',message:'That project is not known to you.'}});
          const b=nodeWith('Task: Objective of T-a.');down(b,0,0);move(30,30);up(30,30);await fire(2000);await sleep(60);out.notFound=ids['map-note'].textContent;
          intentHandler=env=>({status:422,body:{outcome:'FAILED',error:{type:'ConductorError',message:'The layout could not be stored.'}}});
          down(b,0,0);move(30,30);up(30,30);await fire(2000);await sleep(60);out.failed=ids['map-note'].textContent;
          intentHandler=env=>{throw new Error('offline');};
          down(b,0,0);move(30,30);up(30,30);await fire(2000);await sleep(60);out.offline=ids['map-note'].textContent;
        """)
        self.assertIn("Your layout changed in another window; reload to see it.", seen["note"])
        self.assertEqual({"x": 11, "y": 22}, seen["moved"])                                  # (the newer saved layout is the one shown)
        self.assertEqual("That project is not known to you.", seen["notFound"])
        self.assertEqual("The layout could not be stored.", seen["failed"])
        self.assertIn("did not answer", seen["offline"])

    def test_a_layout_that_could_not_be_read_is_said_and_nothing_is_saved_until_it_can_be(self) -> None:
        seen = scenario(self, """
          boot(ROUTES({'/api/v1/ui-layouts':response(500,{})}));await sleep(60);
          out.note=ids['map-note'].textContent;out.nodes=nodes().length;
          const a=nodeWith('Task: Objective of T-a.');down(a,0,0);move(30,30);up(30,30);out.timers=pending().filter(t=>t.ms===2000).length;out.after=ids['map-note'].textContent;
        """)
        self.assertIn("could not be read", seen["note"])
        self.assertEqual(len(FIXTURE["nodes"]), seen["nodes"])
        self.assertEqual(0, seen["timers"])
        self.assertIn("cannot be saved right now", seen["after"])

    def test_a_sign_in_that_may_not_save_arranges_the_map_for_the_visit_only(self) -> None:
        seen = scenario(self, """
          SHELL.allowed=()=>false;
          boot(ROUTES());await sleep(60);
          const a=nodeWith('Task: Objective of T-a.');const start=at(a);down(a,0,0);move(30,30);up(30,30);
          out.moved=JSON.stringify(at(a))!==JSON.stringify(start);out.timers=pending().filter(t=>t.ms===2000).length;out.intents=intents.length;out.note=ids['map-note'].textContent;
        """)
        self.assertTrue(seen["moved"])
        self.assertEqual((0, 0), (seen["timers"], seen["intents"]))
        self.assertIn("cannot be saved", seen["note"])

    def test_reset_layout_returns_every_node_to_its_automatic_place_and_deletes_the_saved_layout(self) -> None:
        seen = scenario(self, """
          boot(ROUTES({'/api/v1/ui-layouts':LAYOUT({'task:T-a':{x:900,y:700}},4)}));await sleep(60);
          const auto=W.AgentMapLayout.autoLayout(FIX.nodes,FIX.edges);
          out.before=at(nodeWith('Task: Objective of T-a.'));
          dispatch(ids['map-reset-layout'],'click');await sleep(60);
          out.after=at(nodeWith('Task: Objective of T-a.'));out.auto=auto['task:T-a'];
          out.sent=intents.map(i=>({intent:i.intent_type,target:i.target,params:i.params}));out.note=ids['map-note'].textContent;
          const a=nodeWith('Task: Objective of T-a.');down(a,0,0);move(30,30);up(30,30);await fire(2000);await sleep(30);
          out.nextVersion=intents[1].params.expected_version;out.nextPositions=Object.keys(intents[1].params.positions);
        """)
        self.assertEqual({"x": 900, "y": 700}, seen["before"])
        self.assertEqual(seen["auto"], seen["after"])
        self.assertEqual([{"intent": "ui.layout.reset", "target": "agent-map", "params": {}}], seen["sent"])
        self.assertEqual("The layout was reset to the automatic arrangement.", seen["note"])
        self.assertEqual((0, ["task:T-a"]), (seen["nextVersion"], seen["nextPositions"]))        # (after a reset nothing is saved: the next save starts again at version 0)


class TipWidthTests(unittest.TestCase):
    def test_the_hover_tip_keeps_its_own_width_and_moves_left_of_a_card_at_the_right_edge(self) -> None:
        """F18: the tip beside the stage's right edge was squeezed to one letter a line; it is max-content wide and placed left of the card when it would not fit."""
        css = (TEMPLATES / "agent-map.css").read_text(encoding="utf-8")
        tip = next(line for line in css.splitlines() if line.startswith(".map-tip{"))
        self.assertIn("inline-size:max-content", tip)
        self.assertIn("min-inline-size:", tip)
        script = (TEMPLATES / "agent-map.js").read_text(encoding="utf-8")
        self.assertIn("right+width>room", script)


class ViewTests(unittest.TestCase):
    def test_zoom_is_limited_to_a_quarter_and_four_times_and_fit_and_pan_move_the_view(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          out.opened=view();dispatch(ids['map-fit'],'click');out.fitted=view();      /* (FC-33.3: the map opens at its arrival zoom; Fit to view is what shows everything) */
          for(let i=0;i<40;i++)dispatch(ids['map-zoom-in'],'click');out.max=view().k;
          for(let i=0;i<80;i++)dispatch(ids['map-zoom-out'],'click');out.min=view().k;
          dispatch(ids['map-fit'],'click');out.refit=view();
          const before=view();
          dispatch(ids['map-canvas'],'pointerdown',{pointerId:2,clientX:500,clientY:500,target:ids['map-canvas']});
          dispatch(ids['map-canvas'],'pointermove',{pointerId:2,clientX:540,clientY:470});dispatch(ids['map-canvas'],'pointerup',{pointerId:2,clientX:540,clientY:470});
          out.panned={dx:Math.round((view().x-before.x)*10)/10,dy:Math.round((view().y-before.y)*10)/10,k:view().k===before.k};      /* (FC-33.3: the fitted view is no longer whole pixels, so a difference is compared to a tenth) */
          const wheelBefore=view().k;const e=dispatch(ids['map-canvas'],'wheel',{deltaY:-200,clientX:300,clientY:200});out.wheel={prevented:e.prevented,grew:view().k>wheelBefore};
          dispatch(ids['map-canvas'],'wheel',{deltaY:99999,clientX:300,clientY:200});out.wheelMin=view().k;
          dispatch(ids['map-canvas'],'wheel',{deltaY:-99999,clientX:300,clientY:200});out.wheelMax=view().k;
          out.dots=ids['map-dots'].attrs.patternTransform===ids['map-viewport'].attrs.transform;
        """)
        self.assertGreaterEqual(seen["fitted"]["k"], 0.25)
        self.assertEqual(4, seen["max"])
        self.assertEqual(0.25, seen["min"])
        self.assertEqual(seen["fitted"], seen["refit"])
        self.assertEqual({"dx": 40, "dy": -30, "k": True}, seen["panned"])
        self.assertEqual({"prevented": True, "grew": True}, seen["wheel"])
        self.assertEqual((0.25, 4), (seen["wheelMin"], seen["wheelMax"]))
        self.assertTrue(seen["dots"])                                                        # (the dots move and scale with the map)

    def test_a_node_dragged_while_zoomed_moves_by_the_zoomed_distance(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          for(let i=0;i<4;i++)dispatch(ids['map-zoom-in'],'click');
          const k=view().k;const a=nodeWith('Task: Objective of T-a.');const start=at(a);
          down(a,100,100);move(100+k*50,100);up(100+k*50,100);
          out.dx=at(a).x-start.x;out.dy=at(a).y-start.y;
        """)
        self.assertLessEqual(abs(seen["dx"] - 50), 1)
        self.assertEqual(0, seen["dy"])

    def test_a_pinch_zooms(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          const k0=view().k;const c=ids['map-canvas'];
          dispatch(c,'pointerdown',{pointerId:1,clientX:400,clientY:300,target:c});dispatch(c,'pointerdown',{pointerId:2,clientX:500,clientY:300,target:c});
          dispatch(c,'pointermove',{pointerId:2,clientX:700,clientY:300});out.grew=view().k>k0;
          dispatch(c,'pointerup',{pointerId:2});dispatch(c,'pointerup',{pointerId:1});
        """)
        self.assertTrue(seen["grew"])


class KeyboardTests(unittest.TestCase):
    def test_every_node_is_reachable_by_tab_in_column_order(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          const order=nodes().map(n=>({kind:classes(n).find(c=>c.startsWith('kind-')).slice(5),x:at(n).x,y:at(n).y,tab:n.attrs.tabindex}));
          out.order=order;out.menuTab=menuButtons().map(b=>b.attrs.tabindex);
          const kids=ids['map-nodes'].children;out.interleaved=kids.map(k=>classes(k)[0]);
        """)
        self.assertTrue(all(item["tab"] == "0" for item in seen["order"]))
        xs = [item["x"] for item in seen["order"]]
        self.assertEqual(sorted(xs), xs)                                                    # (left to right: the columns)
        for left, right in zip(seen["order"], seen["order"][1:]):
            if left["x"] == right["x"]:
                self.assertLessEqual(left["y"], right["y"])                                  # (top to bottom inside a column)
        self.assertEqual(["0"] * len(FIXTURE["nodes"]), seen["menuTab"])
        self.assertEqual(["map-node", "map-menu-button"] * len(FIXTURE["nodes"]), seen["interleaved"])      # (a node, then its menu button)

    def test_enter_and_space_open_the_details_and_the_arrow_keys_move_to_a_neighbour(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          const a=nodeWith('Task: Objective of T-a.');
          const e=dispatch(a,'keydown',{key:'Enter'});out.enter=[ids['map-panel'].hidden,e.prevented];
          docKey('Escape');
          dispatch(a,'keydown',{key:' '});out.space=ids['map-panel'].hidden;docKey('Escape');
          const here=at(a);const labelAt=n=>n.attrs['aria-label'];
          const step=key=>{dispatch(doc.activeElement||a,'keydown',{key:key});return doc.activeElement;};
          a.focus();
          const right=step('ArrowRight');out.right=[labelAt(right).split('.')[0],at(right).x>here.x];
          const back=step('ArrowLeft');out.back=at(back).x<at(right).x;
          const left=step('ArrowLeft');out.left=[labelAt(left).split('.')[0],at(left).x<here.x];
          a.focus();const down1=step('ArrowDown');out.down=[labelAt(down1).split('.')[0],at(down1).y>here.y];
          const up1=step('ArrowUp');out.up=labelAt(up1).split('.')[0];
          out.edge=(()=>{const first=nodes()[0];first.focus();const same=step('ArrowLeft');return same===first;})();
        """)
        self.assertEqual([False, True], seen["enter"])
        self.assertFalse(seen["space"])
        self.assertEqual(["Attempt: T-a attempt 1", True], seen["right"])
        self.assertTrue(seen["back"])
        self.assertTrue(seen["left"][1])
        self.assertTrue(seen["down"][1])
        self.assertEqual("Task: Objective of T-a", seen["up"])
        self.assertTrue(seen["edge"])                                                       # (no neighbour that way: the focus stays)

    def test_the_menu_button_and_a_right_click_open_the_same_menu_and_escape_closes_it(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          const a=nodeWith('Task: Objective of T-a.');const button=menuOf('Objective of T-a');
          out.closed=ids['map-menu'].hidden;
          const e=dispatch(button,'keydown',{key:'Enter'});out.byEnter={hidden:ids['map-menu'].hidden,prevented:e.prevented,expanded:button.attrs['aria-expanded'],text:ids['map-menu'].textContent,
            items:all(ids['map-menu'],n=>n.tag==='button').map(b=>[b.textContent,!!b.disabled]),role:ids['map-menu'].attrs.role,first:doc.activeElement===all(ids['map-menu'],n=>n.tag==='button')[0]};
          docKey('Escape');out.afterEscape={menu:ids['map-menu'].hidden,focus:doc.activeElement===button,expanded:button.attrs['aria-expanded']};
          const menuText=ids['map-menu'].textContent;
          const r=dispatch(a,'contextmenu',{clientX:5,clientY:5});out.byClick={hidden:ids['map-menu'].hidden,prevented:r.prevented,text:ids['map-menu'].textContent};
          docKey('Escape');
          dispatch(a,'keydown',{key:'F10',shiftKey:true});out.byF10=ids['map-menu'].hidden;docKey('Escape');
          dispatch(a,'keydown',{key:'ContextMenu'});out.byKey=ids['map-menu'].hidden;
          const items=all(ids['map-menu'],n=>n.tag==='button').filter(b=>!b.disabled);
          const last=items.length-1;
          dispatch(items[0],'keydown',{key:'ArrowDown',target:items[0]});out.moved=doc.activeElement===items[1];dispatch(items[last],'keydown',{key:'ArrowDown',target:items[last]});out.wraps=doc.activeElement===items[0];
          dispatch(items[0],'keydown',{key:'ArrowUp',target:items[0]});out.up=doc.activeElement===items[last];
          docKey('Escape');
        """)
        self.assertEqual(True, seen["closed"])
        by_enter = seen["byEnter"]
        self.assertEqual((False, True, "true", "menu"), (by_enter["hidden"], by_enter["prevented"], by_enter["expanded"], by_enter.get("role", "menu")))
        self.assertEqual([["Show details", False], ["Copy task id", False], ["Steer\u2026", False], ["Hold\u2026", False], ["Cancel the task\u2026", False], ["Stop the whole set\u2026", False]], by_enter["items"])      # (FC-22.3: the actions that fit a running step this sign-in may send; see test_agent_map_actions_page)
        self.assertTrue(by_enter["first"])
        self.assertEqual({"menu": True, "focus": True, "expanded": "false"}, seen["afterEscape"])
        self.assertEqual((False, True), (seen["byClick"]["hidden"], seen["byClick"]["prevented"]))
        self.assertEqual(by_enter["text"], seen["byClick"]["text"])                           # (the same menu)
        self.assertEqual((False, False), (seen["byF10"], seen["byKey"]))
        self.assertTrue(seen["moved"] and seen["wraps"] and seen["up"])

    MENU_WAYS = """
          let answer=FIX;
          boot(ROUTES({'/api/v1/agent-map':()=>answer}));await sleep(60);
          const button=menuOf('Objective of T-a');
          const tap=target=>(doc.listeners.pointerdown||[]).forEach(f=>f(evt({target:target,pointerId:5})));
          const stale=()=>{answer=JSON.parse(JSON.stringify(FIX));answer.nodes.find(n=>n.id==='connection:reviewer').label='Reviewer renamed';};
          const fresh=()=>!!menuOf('Reviewer renamed');
          dispatch(button,'click');out.open=!ids['map-menu'].hidden;
          stale();dispatch(ids['refresh'],'click');await sleep(60);out.heldBack=!fresh();
    """

    def test_an_outside_tap_closes_the_menu_without_taking_the_focus_and_applies_held_back_data(self) -> None:
        seen = scenario(self, self.MENU_WAYS + """
          const inside=all(ids['map-menu'],n=>n.tag==='button')[0];
          tap(inside);out.insideStays=!ids['map-menu'].hidden;tap(ids['map-menu']);out.menuStays=!ids['map-menu'].hidden;
          tap(button);out.triggerStays=!ids['map-menu'].hidden;
          const other=ids['refresh'];other.focus();      /* (outside the redrawn cards) */
          tap(ids['map-canvas']);out.closed=ids['map-menu'].hidden;out.focusKept=doc.activeElement===other;out.expanded=menuOf('Objective of T-a').attrs['aria-expanded']!=='true';
          out.applied=fresh();
        """)
        self.assertTrue(seen["open"] and seen["heldBack"])
        self.assertTrue(seen["insideStays"] and seen["menuStays"] and seen["triggerStays"])
        self.assertEqual((True, True, True), (seen["closed"], seen["focusKept"], seen["expanded"]))
        self.assertTrue(seen["applied"])

    def test_the_menu_button_pressed_again_closes_its_menu_by_click_enter_and_space_and_applies_held_back_data(self) -> None:
        seen = scenario(self, self.MENU_WAYS + """
          dispatch(button,'click');out.byClick={closed:ids['map-menu'].hidden,focus:doc.activeElement===menuOf('Objective of T-a'),expanded:menuOf('Objective of T-a').attrs['aria-expanded']!=='true'};      /* (the redraw replaced the button: the focus is on the new one) */
          out.applied=fresh();
          const again=menuOf('Objective of T-a');
          for(const key of ['Enter',' ']){
            dispatch(again,'keydown',{key:key});const was=!ids['map-menu'].hidden;
            dispatch(again,'keydown',{key:key});out['by'+(key===' '?'Space':key)]={was:was,closed:ids['map-menu'].hidden,focus:doc.activeElement===again};
          }
        """)
        self.assertTrue(seen["open"] and seen["heldBack"])
        self.assertEqual({"closed": True, "focus": True, "expanded": True}, seen["byClick"])
        self.assertTrue(seen["applied"])
        self.assertEqual({"was": True, "closed": True, "focus": True}, seen["byEnter"])
        self.assertEqual({"was": True, "closed": True, "focus": True}, seen["bySpace"])

    def test_escape_closes_the_menu_returns_the_focus_and_applies_held_back_data(self) -> None:
        seen = scenario(self, self.MENU_WAYS + """
          docKey('Escape');out.closed=ids['map-menu'].hidden;out.applied=fresh();
          out.focus=doc.activeElement===menuOf('Objective of T-a');
        """)
        self.assertTrue(seen["open"] and seen["heldBack"])
        self.assertEqual((True, True), (seen["closed"], seen["focus"]))
        self.assertTrue(seen["applied"])

    def test_opening_another_cards_menu_moves_it(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          const a=menuOf('Objective of T-a'),b=menuOf('machine-1');
          dispatch(a,'click');const first=ids['map-menu'].textContent;
          dispatch(b,'click');
          out.moved={open:!ids['map-menu'].hidden,a:a.attrs['aria-expanded'],b:b.attrs['aria-expanded'],changed:first!==ids['map-menu'].textContent};
        """)
        self.assertEqual({"open": True, "a": "false", "b": "true", "changed": True}, seen["moved"])

    def test_the_menu_is_kept_inside_the_map_at_phone_width(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          const menu=ids['map-menu'];
          Object.defineProperty(menu,'offsetWidth',{get:()=>224});Object.defineProperty(menu,'offsetHeight',{get:()=>180});
          Node_.prototype.getBoundingClientRect=function(){return {left:0,top:0,width:360,height:300};};
          let worst={maxRight:0,maxBottom:0,minLeft:1e9,minTop:1e9};
          menuButtons().forEach(b=>{dispatch(b,'click');const l=parseFloat(menu.style.left),t=parseFloat(menu.style.top);dispatch(b,'click');
            worst={maxRight:Math.max(worst.maxRight,l+224),maxBottom:Math.max(worst.maxBottom,t+180),minLeft:Math.min(worst.minLeft,l),minTop:Math.min(worst.minTop,t)};});
          out.worst=worst;
        """)
        worst = seen["worst"]
        self.assertLessEqual(worst["maxRight"], 360)
        self.assertLessEqual(worst["maxBottom"], 300)
        self.assertGreaterEqual(worst["minLeft"], 0)
        self.assertGreaterEqual(worst["minTop"], 0)

    def test_show_details_and_copy_task_id_work_and_an_action_only_opens_its_sheet_and_sends_nothing(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          dispatch(menuOf('Objective of T-a'),'click');
          const buttons=()=>all(ids['map-menu'],n=>n.tag==='button');
          dispatch(buttons()[1],'click');await sleep(20);
          out.copied=copied.slice();out.note=ids['map-note'].textContent;out.menuClosed=ids['map-menu'].hidden;
          dispatch(menuOf('Objective of T-a'),'click');
          const hold=buttons().find(b=>b.textContent==='Hold\u2026');out.holdEnabled=!hold.disabled;dispatch(hold,'click');out.menuAfter=ids['map-menu'].hidden;out.sheet=[ids['map-sheet'].hidden,ids['map-sheet-title'].textContent];
          out.posts=intents.length;docKey('Escape');out.sheetClosed=ids['map-sheet'].hidden;
          dispatch(menuOf('Objective of T-a'),'click');
          dispatch(buttons()[0],'click');out.panel=[ids['map-panel'].hidden,ids['map-panel-title'].textContent];
          out.posts2=intents.length;
        """)
        self.assertEqual(["T-a"], seen["copied"])
        self.assertEqual("Copied the task id of Objective of T-a.", seen["note"])
        self.assertTrue(seen["menuClosed"])
        self.assertTrue(seen["holdEnabled"] and seen["menuAfter"])
        self.assertEqual([False, "Hold"], seen["sheet"])
        self.assertTrue(seen["sheetClosed"])
        self.assertEqual([False, "Objective of T-a"], seen["panel"])
        self.assertEqual((0, 0), (seen["posts"], seen["posts2"]))                           # (choosing an action asks for a confirmation; nothing is sent until it is given)

    def test_the_menu_of_a_node_with_no_task_has_no_copy(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          dispatch(menuOf('machine-1'),'click');out.items=all(ids['map-menu'],n=>n.tag==='button').map(b=>b.textContent);
        """)
        self.assertNotIn("Copy task id", seen["items"])
        self.assertEqual("Show details", seen["items"][0])

    def test_a_refresh_that_arrives_while_a_menu_is_open_waits_until_it_is_closed(self) -> None:
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);
          dispatch(menuOf('Objective of T-a'),'click');const open=nodes().length;const before=fetches.length;
          await fire(10000);await sleep(40);
          out.stillOpen=!ids['map-menu'].hidden;out.fetched=fetches.length>before;
          docKey('Escape');out.nodes=nodes().length;out.open=open;
        """)
        self.assertTrue(seen["stillOpen"] and seen["fetched"])
        self.assertEqual(seen["open"], seen["nodes"])


class ShellTests(unittest.TestCase):
    SHELL_SCENARIO = FAKE_DOM + r"""
Node_.prototype.setAttribute=function(k,v){this.attrs[k]=String(v);if(k==='id')this.id=String(v);if(k==='class')this.className=String(v);};
Node_.prototype.removeAttribute=function(k){delete this.attrs[k];};
doc.documentElement=new Node_('html');
const PAGE=%PAGE%;
PAGE.forEach(item=>{ids[item.id]=Object.assign(new Node_(item.tag),{id:item.id,hidden:item.hidden});});
const replaced=[];
function run(session,token){
  const window=win('/agent-map');window.location={pathname:'/agent-map',search:'',hash:'',replace:url=>replaced.push(url)};
  store['forgecommand.token']=token;
  const fetchImpl=async(url)=>{if(url==='/api/v1/session')return session;if(url==='/api/v1/health-summary')return session.status===401?response(401,{}):response(200,{data:{level:'ok',headline:'Everything is healthy.',switches:{paused:false,workers_drain:false,emergency_stop:false},rows:[]},meta:{}});return response(404,{});};
  new Function('document','window','fetch','setTimeout','clearTimeout',fs.readFileSync(process.argv[1],'utf8'))(doc,window,fetchImpl,()=>({unref(){}}),()=>{});
}
"""

    def shell(self, body: str) -> dict:
        script = self.SHELL_SCENARIO.replace("%PAGE%", json.dumps(page_elements()))
        return run_node(self, script + "\n(async()=>{const out={};\n" + body + "\nconsole.log(JSON.stringify(out));process.exit(0);})();", "shell.js")

    def test_the_agent_map_link_is_offered_to_a_signed_in_reader_and_the_page_marks_itself_as_current(self) -> None:
        seen = self.shell("""
          ids['tab-agent-map'].hidden=true;
          run(response(200,{principal_id:'phone',scopes:['read'],actions:[]}),'fct1.x');await sleep(60);
          out.signedIn=ids['tab-agent-map'].hidden;                              // (on another page: no aria-current, so the shell decides)
          ids['tab-agent-map'].hidden=true;
          run(response(200,{principal_id:'phone',scopes:['task:cancel'],actions:[]}),'fct1.x');await sleep(60);
          out.signedOut=ids['tab-agent-map'].hidden;
          ids['tab-agent-map'].setAttribute('aria-current','page');ids['tab-agent-map'].hidden=false;
          run(response(401,{}),'');await sleep(60);
          out.current=ids['tab-agent-map'].hidden;                               // (the current page's own link is never hidden)
        """)
        self.assertFalse(seen["signedIn"])
        self.assertTrue(seen["signedOut"])
        self.assertFalse(seen["current"])

    def test_without_sign_in_the_page_leads_to_the_sign_in_page_and_back(self) -> None:
        seen = self.shell("""
          run(response(401,{}),'');await sleep(60);
          out.replaced=replaced;
        """)
        self.assertEqual(["/sign-in?next=%2Fagent-map"], seen["replaced"])

    def test_every_other_page_carries_a_link_that_stays_hidden_until_the_controller_says_the_reader_is_signed_in(self) -> None:
        for name in ("dashboard.html", "status.html", "admin.html", "review.html", "account.html", "skills.html"):
            with self.subTest(name):
                html = page_text(name)
                self.assertRegex(html, r'<a id="tab-agent-map" href="/agent-map" hidden>.*?<span class="label">Agent Map</span></a>')   # (FC-31.0: the sidebar link carries an icon)
        shell = (TEMPLATES / "shell.js").read_text()
        self.assertIn("tab-agent-map", shell)
        self.assertIn("includes('read')", shell)


class StructureTests(unittest.TestCase):
    def test_the_page_is_a_static_shell_with_the_same_header_and_safety_bar_as_the_others(self) -> None:
        html, collector = parse("agent-map.html")
        ids = {attrs["id"] for _tag, attrs in collector.tags if attrs.get("id")}
        for needed in ("safety-bar", "bar-state", "bar-health", "bar-message", "bar-sheet", "bar-confirm", "bar-cancel", "bar-reason", "updated-note", "refresh", "tab-work", "tab-status", "tab-agent-map",
                       "tab-admin", "tab-account", "menu-button", "nav-user-name", "bar-pause", "bar-resume", "bar-drain", "bar-undrain", "bar-stop", "bar-clear-stop"):
            self.assertIn(needed, ids, needed)
        self.assertEqual(["/assets/theme.js", "/assets/shell.js", "/assets/sidebar.js", "/assets/agent-map.js"], [attrs.get("src") for tag, attrs in collector.tags if tag == "script"])
        self.assertEqual({"/assets/dashboard.css", "/assets/agent-map.css"}, {attrs.get("href") for tag, attrs in collector.tags if tag == "link" and attrs.get("rel") == "stylesheet"})
        self.assertEqual(1, html.count("<main"))
        self.assertIn('lang="en"', html)
        self.assertIn('name="viewport"', html)
        self.assertRegex(html, r'<a id="tab-agent-map" href="/agent-map" aria-current="page" hidden>.*?<span class="label">Agent Map</span></a>')   # (FC-31.0: the sidebar link carries an icon; shell.js shows the link of the page you are on)
        self.assertNotRegex(html, r"<script(?![^>]*\bsrc=)[^>]*>")
        self.assertNotRegex(html.lower(), r"\bon[a-z]+\s*=")
        self.assertNotIn("<style", html.lower())
        self.assertNotIn("javascript:", html.lower())
        for tag, attrs in collector.tags:
            self.assertNotIn("style", attrs, tag)
            self.assertFalse((attrs.get("src") or "").startswith(("http:", "https:", "//")), attrs)
        self.assertEqual(["Agent Map", "Map controls", "Details", "What this line stands for", "The map as a list"], [text for text in collector.headings if text in {"Agent Map", "Map controls", "Details", "What this line stands for", "The map as a list"}])

    def test_the_canvas_has_a_name_a_description_and_a_text_alternative(self) -> None:
        html, collector = parse("agent-map.html")
        self.assertIn('<ul id="map-menu" class="map-menu" role="menu"', html)
        canvas = next(attrs for tag, attrs in collector.tags if attrs.get("id") == "map-canvas")
        self.assertEqual("group", canvas.get("role"))
        self.assertEqual("map-canvas-title", canvas.get("aria-labelledby"))
        self.assertEqual("map-canvas-desc", canvas.get("aria-describedby"))
        self.assertIn("Select List view for the same information as a table.", html)
        toggle = next(attrs for tag, attrs in collector.tags if attrs.get("id") == "map-list-toggle")
        self.assertEqual(("button", "false", "map-list"), (toggle.get("type"), toggle.get("aria-pressed"), toggle.get("aria-controls")))
        labels = {attrs.get("for") for tag, attrs in collector.tags if tag == "label"}
        for tag, attrs in collector.tags:
            if tag in {"input", "select", "textarea"} and attrs.get("type") != "hidden":
                self.assertTrue(attrs.get("id") in labels or attrs.get("aria-label"), attrs)
            if tag == "button":
                self.assertEqual("button", attrs.get("type"), attrs)
        for needed in ("map-zoom-in", "map-zoom-out", "map-fit", "map-reset-layout", "map-list-toggle"):
            self.assertTrue(any(attrs.get("id") == needed for _t, attrs in collector.tags), needed)
        self.assertEqual(2, len([1 for tag, attrs in collector.tags if attrs.get("aria-label") in {"Zoom in", "Zoom out"}]))
        self.assertEqual(2, html.count("aria-live=\"polite\" tabindex=\"-1\""))      # (the safety bar's message and this page's note)

    def test_the_script_builds_nothing_from_markup_and_has_no_inline_handlers(self) -> None:
        js = (TEMPLATES / "agent-map.js").read_text()
        for forbidden in ("eval(", "new Function", "document.write", "innerHTML", "outerHTML", "insertAdjacentHTML", "localStorage", "document.cookie", "importScripts", "WebSocket", "EventSource",
                          "XMLHttpRequest", "history.pushState", "history.replaceState", "style.cssText", "setAttribute('style'", "setAttribute(\"style\""):
            self.assertNotIn(forbidden, page_script(js), forbidden)
        self.assertEqual(1, page_script(js).count("location.hash"))                         # (read once, for the task a link asks for)
        self.assertNotRegex(js, r"location\.hash\s*=[^=]")                                 # (never written)
        self.assertNotRegex(js, r"\.on[a-z]+\s*=[^=]")                                     # (no inline handler: every listener is added with addEventListener)
        self.assertNotRegex(js, r"setAttribute\(\s*['\"]on")
        self.assertNotRegex(js, r"[?&]token=")
        self.assertIn("textContent", js)
        self.assertIn("credentials:'omit'", js)
        self.assertIn("sessionStorage", js)
        self.assertNotRegex(js, r"https?://(?!www\.w3\.org/2000/svg)")                    # (no address is built in; the SVG namespace is the only one named)
        self.assertEqual({"/api/v1/agent-map", "/api/v1/ui-layouts", "/api/v1/capabilities/projects", "/api/v1/tasks/", "/api/v1/account", "/api/v1/step-up"},
                         set(re.findall(r"'(/api/v1/[a-z/-]+/?)", js)))      # (the three reads the contract names, the step read, and, for an administrator's release of a plan, the account read and the step-up)
        self.assertEqual({"ui.layout.save", "ui.layout.reset"}, set(re.findall(r"'(ui\.[a-z.]+)'", js)))                                   # (the only things it sends)
        self.assertNotIn("fetch('/api/v1/step-up'", js)      # (R23-HIGH-RISK-HOLD: the plan release's step-up goes through the shell's door, the one POST below)
        self.assertEqual(["method:'POST'"], re.findall(r"method:\s*'(?:PUT|PATCH|DELETE|POST)'", js))                                                     # (it sends nothing itself: the shell's one door does)

    def test_each_link_the_page_follows_is_one_of_the_server_s_two_safe_paths(self) -> None:
        js = (TEMPLATES / "agent-map.js").read_text()
        self.assertIn(r"/^(\/review\/rq-[0-9a-f]{16}|\/work#needs-heading|\/work\/pj-[0-9a-f]{16}\/m-[0-9a-f]{16})$/", js)      # (FC-33.2: exactly one more path, a message of a project's thread)
        self.assertEqual(4, js.count("safeLink("), js.count("safeLink("))

    def test_the_stylesheet_uses_theme_tokens_only_and_respects_reduced_motion(self) -> None:
        css = (TEMPLATES / "agent-map.css").read_text()
        self.assertEqual([], re.findall(r"#[0-9a-fA-F]{3,8}(?![\w-])", css))
        self.assertNotRegex(css, r"url\(\s*['\"]?(?:https?:)?//")
        self.assertNotIn("@font-face", css)
        self.assertIn("prefers-reduced-motion:reduce", css)
        self.assertRegex(css, r"prefers-reduced-motion:reduce\)\{[^}]*animation:none")
        for token in ("--bg", "--surface", "--text", "--muted", "--accent-text", "--state-active", "--state-attention", "--ok", "--warn", "--bad"):
            self.assertIn(f"var({token})", css)
        self.assertEqual([], re.findall(r"\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch)\(", css))      # (no colour written out anywhere: only the theme's tokens)
        self.assertEqual([], re.findall(r"(?<![-\w])(?:red|green|blue|orange|yellow|amber|white|black|gray|grey|purple|pink)\b(?![-\w])", re.sub(r"/\*.*?\*/", "", css, flags=re.S)))
        for name in agent_map.CONDITIONS:
            self.assertIn(f".cond-{name.lower().replace('_', '-')}", css)
        for badge in agent_map.BADGES:
            self.assertIn(f"badge-{badge.lower().replace('_', '-')}", css)
        self.assertRegex(css, r"\.map-node:focus-visible")                                    # (a visible focus outline)
        self.assertRegex(css, r"\.map-menu-button:focus-visible")

    def test_no_model_or_vendor_name_is_in_the_page(self) -> None:
        names = re.compile(r"\b(claude|anthropic|opus|sonnet|haiku|codex|openai|gpt|gemini|llama|mistral|sol|terra|luna)\b", re.I)
        for name in ("agent-map.html", "agent-map.js", "agent-map.css"):
            with self.subTest(name):
                self.assertEqual([], names.findall(page_text(name)))



class ConditionMeaningTests(unittest.TestCase):
    def test_the_key_and_the_hover_tip_say_what_stopped_blocked_and_needs_a_person_mean(self) -> None:
        """P2-10 (operator, 2026-11-17): Stopped is a person's stop, Blocked cannot go on by itself and needs help (its cause shown), Needs a person waits for a decision or approval."""
        seen = scenario(self, """
          boot(ROUTES());await sleep(60);out.c=W.AgentMapLayout.CONDITIONS;
          const c=nodeWith('Task: Objective of T-c.');dispatch(c,'pointerenter');out.tip=ids['map-tip'].textContent;out.hidden=ids['map-tip'].hidden;
        """)
        conditions = seen["c"]
        self.assertEqual("A person stopped it.", conditions["STOPPED"]["means"])
        self.assertEqual("It cannot go on by itself and needs a person's help.", conditions["BLOCKED"]["means"])
        self.assertEqual("It is waiting for your decision or approval.", conditions["NEEDS_PERSON"]["means"])
        for name in ("STOPPED", "BLOCKED", "NEEDS_PERSON"):
            self.assertIn(conditions[name]["means"][1:-1], conditions[name]["words"])      # (the key says the same, after the name)
        self.assertIn("violet", conditions["BLOCKED"]["words"])
        self.assertNotIn("amber", conditions["BLOCKED"]["words"])
        self.assertFalse(seen["hidden"])
        self.assertIn("Blocked means it cannot go on by itself and needs a person's help.", seen["tip"])
        self.assertIn("The worker's result was not accepted", seen["tip"])      # (its cause is shown with it)
        status = re.sub(r"</?span[^>]*>", "", page_text("status.html"))      # (the state names carry a class, issue row 77)
        self.assertIn("Stopped means a person stopped it. Blocked means it cannot go on by itself and needs a person's help", status)
        self.assertIn("Needs a person means it is waiting for your decision or approval.", status)


if __name__ == "__main__":
    unittest.main()
