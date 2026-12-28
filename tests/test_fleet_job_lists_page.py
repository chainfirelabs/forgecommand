"""The Active Fleet card says which of its roles are also jobs, and (for a reader who may see the job lists) what is first on each list.

fleet.js runs under node against a small hand-made DOM. The card is drawn with and without the job lists, and with an endpoint that holds no job role.
A Python check keeps the role table in fleet.js equal to the one in connections.py.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import unittest

from forgecommand import connections
from tests.test_request_pages import TEMPLATES

HARNESS = r"""
const fs=require('fs');
class Node{
  constructor(tag){this.tagName=tag;this.className='';this.children=[];this.dataset={};this.attrs={};this.listeners={};this._text='';this.hidden=false;this.disabled=false;
    this.classList={add:()=>{},remove:()=>{},toggle:()=>{},contains:()=>false};this.style={};}
  append(...items){items.forEach(item=>this.children.push(typeof item==='string'?{textOf:()=>item}:item));}
  replaceChildren(...items){this.children=[];this._text='';this.append(...items);}
  appendChild(item){this.append(item);return item;}
  setAttribute(name,value){this.attrs[name]=String(value);}
  getAttribute(name){return name in this.attrs?this.attrs[name]:null;}
  removeAttribute(name){delete this.attrs[name];}
  addEventListener(kind,fn){(this.listeners[kind]=this.listeners[kind]||[]).push(fn);}
  removeEventListener(){}
  querySelector(){return null;}
  querySelectorAll(){return [];}
  remove(){}
  set textContent(value){this._text=String(value);this.children=[];}
  get textContent(){return this.textOf();}
  textOf(){return this._text+this.children.map(child=>child.textOf()).join(' ');}
  find(test,found=[]){this.children.forEach(child=>{if(child.find){if(test(child))found.push(child);child.find(test,found);}});return found;}
  click(event){(this.listeners.click||[]).forEach(fn=>fn(event));}
}
const byId={};
const doc={createElement:tag=>new Node(tag),getElementById:id=>byId[id]||(byId[id]=new Node('div')),addEventListener(){},querySelector:()=>null,querySelectorAll:()=>[]};
const win={};
global.document=doc;global.window=win;
function makeHost(extra){
  return Object.assign({say(){},cardBox:(key,title,summary)=>{const root=new Node('article'),body=new Node('div');root.append(body);return {root:root,body:body};},panelCard:()=>null,qualifications:()=>[]},extra);
}
const CLOUD={job:'x',entries:[{position:1,label:'Local one',connection_id:'conn-local'},{position:0,label:'Cloud agent',connection_id:'cloud-agent'}]};
const LOCAL_ONLY={entries:[{position:0,label:'Local one',connection_id:'conn-local'}]};
const JOBS={jobs:[
  Object.assign({},CLOUD,{job:'planner'}),Object.assign({},CLOUD,{job:'reviewer'}),Object.assign({},CLOUD,{job:'approval_recommender'}),
  Object.assign({},LOCAL_ONLY,{job:'answerer'})]};
const ENDPOINT=(id,roles)=>({endpoint_id:id,capability_id:'cap-a',tier:'1',slots:1,roles:roles});
const FLEET=endpoints=>({activation_head:{fleet_id:'fleet-a',event_type:'ACTIVATED',manifest_digest:'a'.repeat(64),deployment_profile_id:'profile-a',recorded_at:'2026-01-01T00:00:00Z',endpoints:endpoints},activation_heads:[],qualifications:[]});
function draw(extra,endpoints){
  const target=doc.getElementById('fleet');
  new Function('document','window',fs.readFileSync(process.argv[1],'utf8'))(doc,win);
  win.ForgeFleet.mount(makeHost(extra));win.ForgeFleet.renderFleet(FLEET(endpoints));
  const note=target.find(n=>n.dataset&&n.dataset.jobLists==='true');
  const links=target.find(n=>n.tagName==='a');
  return {all:target.textOf(),note:note.length?note[0].textOf():null,links:links.map(n=>({href:n.attrs.href,text:n._text,hasClick:!!(n.listeners.click||[]).length})),linkNodes:links};
}
const ALL=['implementation','test','planner','reviewer','approval_recommender','answer'];
"""


def run_scenario(case: unittest.TestCase, body: str) -> dict:
    node = shutil.which("node")
    if node is None:
        case.skipTest("node is not installed")
    done = subprocess.run([node, "-e", HARNESS + "\n" + body, os.environ.get("FLEET_JS_UNDER_TEST") or str(TEMPLATES / "fleet.js")], capture_output=True, text=True, timeout=90)
    case.assertEqual(0, done.returncode, done.stderr[-2500:])
    return json.loads(done.stdout.strip().splitlines()[-1])


class FleetJobListsNoteTests(unittest.TestCase):
    def test_with_the_job_lists_the_note_names_what_is_first_and_links_to_the_card(self) -> None:
        seen = run_scenario(self, r"""
let opened=0;
const result=draw({jobs:()=>JOBS,openJobs:()=>{opened++;}},[ENDPOINT('local-1',ALL)]);
const link=result.linkNodes.find(n=>n.attrs.href==='#jobs-panel');
let prevented=0;if(link)link.click({preventDefault:()=>{prevented++;}});
console.log(JSON.stringify({note:result.note,links:result.links,opened:opened,prevented:prevented}));""")
        note = seen["note"]
        self.assertIsNotNone(note, "no job note on the Active Fleet card")
        self.assertIn("planner, reviewer, approval_recommender and answer roles are jobs", note)
        self.assertIn("Planner: Cloud agent (cloud-agent)", note)
        self.assertIn("Reviewer: Cloud agent (cloud-agent)", note)
        self.assertIn("Approval advice: Cloud agent (cloud-agent)", note)
        self.assertIn("Answerer: Local one (conn-local)", note)
        self.assertLess(note.index("Planner: Cloud agent"), note.index("Answerer: Local one"))
        self.assertEqual([{"href": "#jobs-panel", "text": "Open Jobs and their model lists", "hasClick": True}], seen["links"])
        self.assertEqual(1, seen["opened"])
        self.assertEqual(1, seen["prevented"])

    def test_without_the_job_lists_only_the_plain_sentence_shows(self) -> None:
        for host in ("{}", "{jobs:()=>null,openJobs:()=>{}}"):
            with self.subTest(host=host):
                seen = run_scenario(self, "const result=draw(" + host + ",[ENDPOINT('local-1',ALL)]);console.log(JSON.stringify({note:result.note,links:result.links,all:result.all}));")
                self.assertIsNotNone(seen["note"])
                self.assertIn("roles are jobs", seen["note"])
                self.assertNotIn("First on each list", seen["note"])
                self.assertNotIn("cloud-agent", seen["all"])
                self.assertNotIn("conn-local", seen["all"])
                self.assertEqual([], seen["links"])

    def test_an_endpoint_with_no_job_role_gets_no_note(self) -> None:
        seen = run_scenario(self, "const result=draw({jobs:()=>JOBS,openJobs:()=>{}},[ENDPOINT('local-1',['implementation','test'])]);console.log(JSON.stringify({note:result.note,links:result.links}));")
        self.assertIsNone(seen["note"])
        self.assertEqual([], seen["links"])

    def test_one_job_role_is_named_in_the_singular(self) -> None:
        seen = run_scenario(self, "const result=draw({},[ENDPOINT('local-1',['implementation','planner'])]);console.log(JSON.stringify({note:result.note}));")
        self.assertIn("The planner role is a job.", seen["note"])


class RoleTableTests(unittest.TestCase):
    def test_fleet_js_job_roles_match_connections(self) -> None:
        source = (TEMPLATES / "fleet.js").read_text(encoding="utf-8")
        table = re.search(r"const JOB_ROLES=\{(.*?)\};", source, re.S)
        self.assertIsNotNone(table, "JOB_ROLES is missing from fleet.js")
        found = {role: (job, word) for role, job, word in re.findall(r"(\w+):\['(\w+)','([^']+)'\]", table.group(1))}
        expected = {role: (job, connections.JOB_WORDS[job]) for job, role in connections.JOB_ROLES.items()}
        self.assertEqual(expected, found)

    def test_the_status_page_opens_the_jobs_card_by_its_root_id(self) -> None:
        # The Jobs card's root is jobs-panel, not card-jobs, so ForgeCards finds it only by that id. Without it the link scrolled to a closed card.
        source = (TEMPLATES / "status.js").read_text(encoding="utf-8")
        body = re.search(r"function openJobs\(\)\{(.*?)\n", source)
        self.assertIsNotNone(body)
        self.assertIn("panelCard('jobs','jobs-panel')", body.group(1))


if __name__ == "__main__":
    unittest.main()
